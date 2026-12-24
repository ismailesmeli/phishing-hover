import gzip
import json
import os
import random
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import pandas as pd
import requests
import tldextract

HEDEF_URL_SAYISI = 31000
ALAN_BASI_LIMIT = 8
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
BASLIKLAR = {"User-Agent": "phishing-hover-guard/0.1 (TUBITAK-2209A)"}


def gecerli_url_mi(url: str) -> bool:
    if not isinstance(url, str) or " " in url:
        return False
    parca = urlparse(url)
    return parca.scheme in ("http", "https") and bool(parca.netloc)


def surt_kok_alan(surt: str) -> str:
    """Common Crawl ters alan adı (SURT) anahtarından kök alan adını çıkarır."""
    host_kismi = surt.split(")")[0].split(":")[0]
    host = ".".join(reversed(host_kismi.split(",")))
    ext = EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return host.lower()


def temiz_tranco_yukle():
    """Oltalama listeleriyle çakışmayan temiz Tranco alan adlarını döner."""
    if os.path.exists("data/phish_pool.csv"):
        phish_urller_ham = pd.read_csv("data/phish_pool.csv")["url"].dropna().astype(str).tolist()
    else:
        phish_urller_ham = pd.read_csv("data/phishtank.csv")["url"].dropna().astype(str).tolist()
        with open("data/openphish.txt", encoding="utf-8") as f:
            phish_urller_ham.extend(s.strip() for s in f if s.strip())

    phish_alan_adlari = set()
    phish_urller = set()
    for u in phish_urller_ham:
        u = u.strip()
        if not u:
            continue
        phish_urller.add(u.lower().rstrip("/"))
        host = (urlparse(u).hostname or "").lower().removeprefix("www.")
        if host:
            phish_alan_adlari.add(host)
        ext = EXTRACTOR(u)
        if ext.domain and ext.suffix:
            phish_alan_adlari.add(f"{ext.domain}.{ext.suffix}".lower())

    tranco = pd.read_csv("data/tranco.csv", header=None, names=["rank", "domain"])
    tranco_alanlari = set(tranco["domain"].dropna().astype(str).str.strip().str.lower())
    tranco_alanlari.discard("")
    temiz_tranco = tranco_alanlari - phish_alan_adlari
    print(f"Temiz Tranco alan adı havuzu: {len(temiz_tranco)} (oltalama ile çakışan {len(tranco_alanlari) - len(temiz_tranco)} hariç)")
    return temiz_tranco, phish_urller


def idx_parca_cek(idx_url: str, baslangic: int, temiz_tranco: set, boyut: int = 65536):
    """cluster.idx diliminden yalnızca birden fazla alan adı içeren zengin blokları seçer."""
    headers = {**BASLIKLAR, "Range": f"bytes={baslangic}-{baslangic + boyut - 1}"}
    try:
        r = requests.get(idx_url, headers=headers, timeout=20)
        if r.status_code not in (200, 206):
            return [], []
        satirlar = r.text.splitlines()[1:-1]
        kayitlar = []
        for satir in satirlar:
            p = satir.split()
            if len(p) >= 5 and p[2].startswith("cdx-") and p[3].isdigit() and p[4].isdigit():
                kayitlar.append((surt_kok_alan(p[0]), p[2], int(p[3]), int(p[4])))

        oncelikli, diger = [], []
        for k in range(len(kayitlar) - 1):
            kok1, cdx, off, boy = kayitlar[k]
            kok2 = kayitlar[k + 1][0]
            if kok1 == kok2:
                continue  # Tek bir dev siteye ait blok; atla
            blok = (cdx, off, boy)
            if kok1 in temiz_tranco or kok2 in temiz_tranco:
                oncelikli.append(blok)
            else:
                diger.append(blok)
        return oncelikli, diger
    except Exception:
        return [], []


def cdx_blok_cek(base_index_url: str, blok):
    """Tek bir sıkıştırılmış CDX bloğunu indirip içindeki HTTP 200 HTML URL'lerini döner."""
    cdx_dosya, offset, length = blok
    url = f"{base_index_url}/{cdx_dosya}"
    headers = {**BASLIKLAR, "Range": f"bytes={offset}-{offset + length - 1}"}
    try:
        r = requests.get(url, headers=headers, timeout=25)
        if r.status_code not in (200, 206):
            return []
        metin = gzip.decompress(r.content).decode("utf-8", errors="ignore")
    except Exception:
        return []

    adaylar = []
    for satir in metin.splitlines():
        parcalar = satir.split(" ", 2)
        if len(parcalar) < 3:
            continue
        try:
            veri = json.loads(parcalar[2])
        except json.JSONDecodeError:
            continue
        if veri.get("status") != "200":
            continue
        mime = veri.get("mime-detected") or veri.get("mime") or ""
        if not mime.startswith("text/html"):
            continue
        aday_url = str(veri.get("url", "")).strip()
        if gecerli_url_mi(aday_url):
            adaylar.append(aday_url)
    return adaylar


def main():
    temiz_tranco, phish_urller = temiz_tranco_yukle()

    # Mevcut tranco_urls.csv varsa üstüne devam et
    secilen_kayitlar = []
    gorulen_urller = set()
    alan_sayaci = Counter()
    if os.path.exists("data/tranco_urls.csv"):
        mevcut = pd.read_csv("data/tranco_urls.csv").dropna(subset=["url", "domain"])
        for satir in mevcut.to_dict("records"):
            u = satir["url"]
            d = satir["domain"]
            if d in temiz_tranco and u not in gorulen_urller and alan_sayaci[d] < ALAN_BASI_LIMIT:
                gorulen_urller.add(u)
                alan_sayaci[d] += 1
                secilen_kayitlar.append(satir)
        print(f"Mevcut dosyadan yüklendi: {len(secilen_kayitlar)} URL ({len(alan_sayaci)} alan adı)")

    collinfo = requests.get("https://index.commoncrawl.org/collinfo.json", headers=BASLIKLAR, timeout=20).json()
    crawl_id = collinfo[0]["id"]
    base_index_url = f"https://data.commoncrawl.org/cc-index/collections/{crawl_id}/indexes"
    idx_url = f"{base_index_url}/cluster.idx"
    print(f"Kullanılan Common Crawl indeksi: {crawl_id}")

    head = requests.head(idx_url, headers={**BASLIKLAR, "Accept-Encoding": "identity"}, timeout=20)
    idx_boyut = int(head.headers["Content-Length"])
    rng = random.Random(42)
    dilim_konumlari = [rng.randint(0, max(0, idx_boyut - 65536)) for _ in range(300)]

    oncelikli_bloklar, diger_bloklar = [], []
    with ThreadPoolExecutor(max_workers=10) as havuz:
        isler = [havuz.submit(idx_parca_cek, idx_url, pos, temiz_tranco) for pos in dilim_konumlari]
        for is_ in as_completed(isler):
            onc, dig = is_.result()
            oncelikli_bloklar.extend(onc)
            diger_bloklar.extend(dig)

    oncelikli_bloklar = list(set(oncelikli_bloklar))
    diger_bloklar = list(set(diger_bloklar) - set(oncelikli_bloklar))
    rng.shuffle(oncelikli_bloklar)
    rng.shuffle(diger_bloklar)
    islenecek_bloklar = (oncelikli_bloklar + diger_bloklar)[:5000]
    print(f"Çoklu-alan-adı blok sayısı: {len(oncelikli_bloklar)} öncelikli + {len(diger_bloklar)} ek")

    son_yazdirma = (len(secilen_kayitlar) // 5000) * 5000

    with ThreadPoolExecutor(max_workers=20) as havuz:
        for i in range(0, len(islenecek_bloklar), 80):
            if len(secilen_kayitlar) >= HEDEF_URL_SAYISI:
                break
            parti = islenecek_bloklar[i:i + 80]
            isler = [havuz.submit(cdx_blok_cek, base_index_url, b) for b in parti]
            for is_ in as_completed(isler):
                for u in is_.result():
                    if u in gorulen_urller:
                        continue
                    if u.lower().rstrip("/") in phish_urller:
                        continue
                    ext = EXTRACTOR(u)
                    if not (ext.domain and ext.suffix):
                        continue
                    ana_alan = f"{ext.domain}.{ext.suffix}".lower()
                    if ana_alan not in temiz_tranco or alan_sayaci[ana_alan] >= ALAN_BASI_LIMIT:
                        continue

                    gorulen_urller.add(u)
                    alan_sayaci[ana_alan] += 1
                    secilen_kayitlar.append({
                        "url": u,
                        "domain": ana_alan,
                        "source": f"commoncrawl_{crawl_id}",
                    })
                    if len(secilen_kayitlar) >= HEDEF_URL_SAYISI:
                        break
                if len(secilen_kayitlar) >= HEDEF_URL_SAYISI:
                    break

            if len(secilen_kayitlar) - son_yazdirma >= 5000:
                son_yazdirma = (len(secilen_kayitlar) // 5000) * 5000
                pd.DataFrame(secilen_kayitlar).to_csv("data/tranco_urls.csv", index=False, encoding="utf-8")
                print(f"  Toplanan: {len(secilen_kayitlar)} / {HEDEF_URL_SAYISI} (farklı alan adı: {len(alan_sayaci)})")

    out_df = pd.DataFrame(secilen_kayitlar)
    out_df.to_csv("data/tranco_urls.csv", index=False, encoding="utf-8")

    print("\n--- Normal URL Toplama Özeti ---")
    print(f"Toplam URL            : {len(out_df)}")
    print(f"Benzersiz ana alan adı: {len(alan_sayaci)}")
    print("Kaydedildi            : data/tranco_urls.csv")


if __name__ == "__main__":
    main()