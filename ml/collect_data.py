import os
import tldextract
import pandas as pd
from urllib.parse import urlparse

tranco = pd.read_csv("data/tranco.csv", header=None, names=["rank", "domain"])
print(f"Tranco: {len(tranco)} kayıt")


def gecerli_url_mi(url):
    if not isinstance(url, str) or " " in url:
        return False
    parca = urlparse(url)
    return parca.scheme in ("http", "https") and bool(parca.netloc)

if os.path.exists("data/phish_pool.csv"):
    phish_df = pd.read_csv("data/phish_pool.csv")[["url", "source"]].copy()
    phish_df["label"] = 1
    print(f"Birikimli oltalama havuzu okundu: {len(phish_df)} kayıt")
else:
    phishtank = pd.read_csv("data/phishtank.csv")
    with open("data/openphish.txt", encoding="utf-8") as dosya:
        openphish_urls = [satir.strip() for satir in dosya if satir.strip()]
    df_phishtank = pd.DataFrame({"url": phishtank["url"], "label": 1, "source": "phishtank"})
    df_openphish = pd.DataFrame({"url": openphish_urls, "label": 1, "source": "openphish"})
    phish_df = pd.concat([df_phishtank, df_openphish], ignore_index=True)
    print(f"Yerel ham dosyalar okundu: {len(phish_df)} kayıt")

ham_phish = len(phish_df)

phish_df = phish_df.dropna(subset=["url"])
phish_df["url"] = phish_df["url"].astype(str).str.strip().str.rstrip("/")

phish_df = phish_df[phish_df["url"].apply(gecerli_url_mi)]
gecerli_sonrasi = len(phish_df)

phish_df = phish_df.drop_duplicates(subset=["url"], keep="first")
temiz_phish = len(phish_df)

print("\n--- Oltalama Temizlik Özeti ---")
print(f"Ham toplam: {ham_phish}")
print(f"Geçersiz/boş çıkarılan: {ham_phish - gecerli_sonrasi}")
print(f"Tekrar eden çıkarılan: {gecerli_sonrasi - temiz_phish}")
print(f"Temiz oltalama kayıt sayısı: {temiz_phish}")
print(phish_df["source"].value_counts())

extractor = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
phish_alan_adlari = set()
phish_urller = set(phish_df["url"].str.lower().str.rstrip("/"))

for url in phish_df["url"]:
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    if host:
        phish_alan_adlari.add(host)
    ext = extractor(url)
    if ext.domain and ext.suffix:
        phish_alan_adlari.add(f"{ext.domain}.{ext.suffix}".lower())

ham_tranco = len(tranco)
tranco = tranco.dropna(subset=["domain"]).copy()
tranco["domain"] = tranco["domain"].astype(str).str.strip().str.lower()
tranco = tranco[tranco["domain"] != ""]
tranco = tranco.drop_duplicates(subset=["domain"], keep="first")

tranco["url"] = "https://" + tranco["domain"]

alan_adi_cakisan = tranco["domain"].isin(phish_alan_adlari)
url_cakisan = tranco["url"].str.lower().str.rstrip("/").isin(phish_urller)
cakisan_maske = alan_adi_cakisan | url_cakisan

cakisan_sayi = int(cakisan_maske.sum())
ornek_cakisanlar = tranco.loc[cakisan_maske, "domain"].head(10).tolist()
tranco_temiz = tranco[~cakisan_maske].copy()

print("\n--- Tranco Çapraz Kontrol Özeti ---")
print(f"Ham Tranco: {ham_tranco}")
print(f"Oltalama listeleriyle çakışan (çıkarılan): {cakisan_sayi}")
print(f"Örnek çakışan alan adları: {ornek_cakisanlar}")
print(f"Kalan temiz normal aday sayısı: {len(tranco_temiz)}")


HEDEF_SINIF_BOYUTU = 50000

if os.path.exists("data/tranco_urls.csv"):
    cc_df = pd.read_csv("data/tranco_urls.csv").dropna(subset=["url", "domain"])
    cc_df = cc_df[cc_df["domain"].isin(set(tranco_temiz["domain"]))].copy()
    cc_df["url"] = cc_df["url"].astype(str).str.strip().str.rstrip("/")
    cc_df = cc_df[cc_df["url"].apply(gecerli_url_mi)].drop_duplicates(subset=["url"])
    cc_df["label"] = 0
    cc_df["source"] = "tranco_cc"

    ana_sayfa_sayisi = len(cc_df) // 3
    kalan_tranco = tranco_temiz[~tranco_temiz["domain"].isin(set(cc_df["domain"]))]
    ana_sayfalar = kalan_tranco.sample(n=min(ana_sayfa_sayisi, len(kalan_tranco)), random_state=42).copy()
    ana_sayfalar["label"] = 0
    ana_sayfalar["source"] = "tranco"

    normal_havuz = pd.concat(
        [cc_df[["url", "label", "source"]], ana_sayfalar[["url", "label", "source"]]],
        ignore_index=True,
    )
    print(f"Gerçekçi normal havuz: {len(cc_df)} tam sayfa + {len(ana_sayfalar)} ana sayfa = {len(normal_havuz)}")
else:
    normal_havuz = tranco_temiz.copy()
    normal_havuz["label"] = 0
    normal_havuz["source"] = "tranco"
    normal_havuz = normal_havuz[["url", "label", "source"]]

sinif_boyutu = min(HEDEF_SINIF_BOYUTU, len(phish_df), len(normal_havuz))
phish_secilen = phish_df.sample(n=sinif_boyutu, random_state=42)[["url", "label", "source"]]
tranco_secilen = normal_havuz.sample(n=sinif_boyutu, random_state=42)[["url", "label", "source"]]

dataset_df = pd.concat([phish_secilen, tranco_secilen], ignore_index=True)
dataset_df = dataset_df.drop_duplicates(subset=["url"], keep="first")
dataset_df = dataset_df.sample(frac=1, random_state=42).reset_index(drop=True)

dataset_df.to_csv("data/dataset_clean.csv", index=False, encoding="utf-8")

hedef_oran = (len(dataset_df) / 100000) * 100
print("\n--- Nihai Veri Seti Özeti ---")
print(f"Toplam kayıt: {len(dataset_df)} (100.000 hedefinin %{hedef_oran:.2f}'i)")
print("Sınıf dağılımı:")
print(dataset_df["label"].value_counts())
print("Kaynak dağılımı:")
print(dataset_df["source"].value_counts())
print("Kaydedildi: data/dataset_clean.csv")