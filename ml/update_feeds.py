import io
import os
import zipfile
from datetime import date
import pandas as pd
import requests

HAVUZ_YOLU = "data/phish_pool.csv"
BUGUN = date.today().isoformat()
BASLIKLAR = {"User-Agent": "phishtank/phishing-hover-guard"}

parcalar = []

# 1) Havuz varsa onu oku; yoksa ilk kez mevcut yerel dosyalardan başlat
if os.path.exists(HAVUZ_YOLU):
    parcalar.append(pd.read_csv(HAVUZ_YOLU))
else:
    if os.path.exists("data/phishtank.csv"):
        pt_yerel = pd.read_csv("data/phishtank.csv")[["url"]].copy()
        pt_yerel["source"] = "phishtank"
        pt_yerel["first_seen"] = BUGUN
        parcalar.append(pt_yerel)
    if os.path.exists("data/openphish.txt"):
        with open("data/openphish.txt", encoding="utf-8") as f:
            op_urls = [s.strip() for s in f if s.strip()]
        parcalar.append(pd.DataFrame({"url": op_urls, "source": "openphish", "first_seen": BUGUN}))

if parcalar:
    baslangic = pd.concat(parcalar, ignore_index=True).dropna(subset=["url"])
    baslangic["url"] = baslangic["url"].astype(str).str.strip()
    baslangic = baslangic.drop_duplicates(subset=["url"], keep="first")
    parcalar = [baslangic]
    onceki_sayi = len(baslangic)
else:
    onceki_sayi = 0

# 2) Güncel OpenPhish akışını indir
try:
    yanit = requests.get("https://openphish.com/feed.txt", headers=BASLIKLAR, timeout=30)
    yanit.raise_for_status()
    yeni_op = [s.strip() for s in yanit.text.splitlines() if s.strip()]
    parcalar.append(pd.DataFrame({"url": yeni_op, "source": "openphish", "first_seen": BUGUN}))
    print(f"OpenPhish indirildi: {len(yeni_op)} satır")
except Exception as hata:
    print(f"OpenPhish güncellenemedi: {hata}")

# 3) Güncel PhishTank CSV dosyasını indir
try:
    yanit = requests.get("http://data.phishtank.com/data/online-valid.csv", headers=BASLIKLAR, timeout=60)
    yanit.raise_for_status()
    yeni_pt = pd.read_csv(io.BytesIO(yanit.content))[["url"]].copy()
    yeni_pt["source"] = "phishtank"
    yeni_pt["first_seen"] = BUGUN
    parcalar.append(yeni_pt)
    print(f"PhishTank indirildi: {len(yeni_pt)} satır")
except Exception as hata:
    print(f"PhishTank güncellenemedi (hız sınırı olabilir): {hata}")

# 4) Havuzu birleştir, tekrarları sil ve kaydet
havuz = pd.concat(parcalar, ignore_index=True).dropna(subset=["url"])
havuz["url"] = havuz["url"].astype(str).str.strip()
havuz = havuz.drop_duplicates(subset=["url"], keep="first")
havuz.to_csv(HAVUZ_YOLU, index=False, encoding="utf-8")

print(f"\nHavuz kaydedildi: {HAVUZ_YOLU}")
print(f"Önceki tekil kayıt: {onceki_sayi} | Güncel tekil kayıt: {len(havuz)} | Yeni eklenen: {len(havuz) - onceki_sayi}")

# 5) Tranco yoksa otomatik indirip zip'ten çıkar, varsa sabit tut
if not os.path.exists("data/tranco.csv"):
    print("\nTranco bulunamadı, indiriliyor...")
    yanit = requests.get("https://tranco-list.eu/top-1m.csv.zip", timeout=60)
    yanit.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(yanit.content)) as zf:
        with zf.open("top-1m.csv") as kaynak, open("data/tranco.csv", "wb") as hedef:
            hedef.write(kaynak.read())
    print("Tranco kaydedildi: data/tranco.csv")
else:
    print("Tranco zaten mevcut (tekrarlanabilirlik için sabit tutuldu).")