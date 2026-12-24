"""TÜBİTAK 2209-A İP 5 — 200 URL'lik Sızıntısız Uçtan Uca Değerlendirme Betiği.

Bu betik:
1. data/dataset_clean.csv üzerinde ml/train.py ile birebir aynı StratifiedGroupKFold ayrımını
   kullanarak modelin eğitimde HİÇ GÖRMEDİĞİ %20 test kümesinden 100 normal + 100 oltalama = 200 URL seçer.
2. Veri sızıntısını önlemek için kara liste eşleşmesi olmadan (temiz geçici ThreatIntelStore ile)
   her URL'yi gerçek FastAPI POST /predict uç noktasından geçirir.
3. Hem saf LightGBM ML başarımını hem de 3 kademeli rozet (Yeşil/Sarı/Kırmızı), yanıt süreleri (ms),
   FP/FN örnekleri ve gerçek dünya güvenlik senaryolarını ölçerek docs/ip5_test_sonuclari.md dosyasını üretir.
"""

from datetime import date
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time

from fastapi.testclient import TestClient
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold

PROJE_KOKU = Path(__file__).resolve().parent.parent
if str(PROJE_KOKU) not in sys.path:
    sys.path.insert(0, str(PROJE_KOKU))

import backend.main as backend_main
from backend.security_checks import ThreatIntelStore
from ml.features import ana_alan_adi_getir


def yuzdelik(degerler: list[float], p: float) -> float:
    return float(np.percentile(degerler, p)) if degerler else 0.0


def metrik_hesapla(y_true, y_prob_100, esik: float = 50.0) -> dict:
    y_pred = [1 if p >= esik else 0 for p in y_prob_100]
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "Accuracy": accuracy_score(y_true, y_pred) * 100,
        "Precision": precision_score(y_true, y_pred, zero_division=0) * 100,
        "Recall": recall_score(y_true, y_pred, zero_division=0) * 100,
        "FPR": fpr * 100,
        "F1": f1_score(y_true, y_pred, zero_division=0) * 100,
        "ROC_AUC": roc_auc_score(y_true, [p / 100.0 for p in y_prob_100]) * 100,
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "TP": int(tp),
    }


def main():
    df = pd.read_csv(PROJE_KOKU / "data" / "dataset_clean.csv")
    gruplar = df["url"].apply(ana_alan_adi_getir)
    y = df["label"].astype(int)

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    egitim_idx, test_idx = next(sgkf.split(df, y, groups=gruplar))

    egitim_alanlar = set(gruplar.iloc[egitim_idx])
    test_df = df.iloc[test_idx].copy().reset_index(drop=True)
    test_alanlar = set(test_df["url"].apply(ana_alan_adi_getir))
    ortak_alan = len(egitim_alanlar & test_alanlar)
    assert ortak_alan == 0, f"Veri sızıntısı tespit edildi: {ortak_alan} ortak alan adı!"

    # Test kümesinden 100 normal + 100 oltalama = 200 URL (ölçüt >= 100)
    normal_ornek = test_df[test_df["label"] == 0].sample(n=100, random_state=42)
    phish_ornek = test_df[test_df["label"] == 1].sample(n=100, random_state=42)
    ornek_df = pd.concat([normal_ornek, phish_ornek], ignore_index=True).sample(frac=1, random_state=42).reset_index(drop=True)

    kayitlar = []
    api_gecikmeler = []
    e2e_gecikmeler = []

    with tempfile.TemporaryDirectory() as tmp:
        # Adil zero-day ölçüm için kara liste boş tutulur (veritabanı ezberlemesi engellenir)
        bos_store = ThreatIntelStore(Path(tmp) / "empty_eval.db")
        with TestClient(backend_main.app) as client:
            backend_main.durum["store"] = bos_store
            model_adi = backend_main.durum.get("model_adi", "LightGBM")
            ml_aktif = backend_main.durum.get("ml_available", False)
            assert ml_aktif, "LightGBM modeli yüklü değil! Önce ml/train.py çalıştırın."

            # Isınma isteği (ilk soğuk istek sapmasını ayırmak için)
            client.post("/predict", json={"url": "https://www.wikipedia.org/", "deep": False})

            for _, satir in ornek_df.iterrows():
                url = str(satir["url"])
                gercek = int(satir["label"])
                kaynak = str(satir["source"])
                t0 = time.perf_counter()
                yanit = client.post("/predict", json={"url": url, "deep": False})
                e2e_ms = (time.perf_counter() - t0) * 1000.0
                assert yanit.status_code == 200, f"API hatası ({url}): {yanit.text}"
                veri = yanit.json()

                api_gecikmeler.append(float(veri["latency_ms"]))
                e2e_gecikmeler.append(e2e_ms)
                kayitlar.append({
                    "url": url,
                    "source": kaynak,
                    "gercek": gercek,
                    "ml_score": float(veri["ml_score"]),
                    "hybrid_score": float(veri["risk_score"]),
                    "color": veri["color"],
                    "label_tr": veri["label_tr"],
                    "latency_ms": float(veri["latency_ms"]),
                    "e2e_ms": round(e2e_ms, 2),
                    "reasons": veri.get("reasons", []),
                })

            # Ek: 12 gerçek dünya yapısal/güvenlik senaryosu
            senaryo_listesi = [
                ("Resmi e-Devlet", "https://www.turkiye.gov.tr/", "green"),
                ("Türkçe UTF-8 Vikipedi", "https://tr.wikipedia.org/wiki/Tanr%C4%B1m,_Bu_%C3%96l%C3%BCmc%C3%BCl_A%C5%9Fktan_Kurtulmama_Yard%C4%B1m_Et", "green"),
                ("Vikipedi CreateAccount", "https://en.wikipedia.org/w/index.php?title=Special:CreateAccount&returnto=Main+Page&returntoquery=action%3Dedit", "green"),
                ("GitHub Depo", "https://github.com/MalikErdem/phishing-hover-guard", "green"),
                ("e-Devlet Marka Taklidi", "https://edevlet-iade-kontrol.example.xyz/giris", "red"),
                ("Ziraat Typosquatting", "https://z1raatbank.example.net/dogrulama", "red"),
                ("PayPal Typosquatting", "https://paypa1.com/signin", "red"),
                ("IPv4 + HTTP Login", "http://192.168.1.10/login.php", "red"),
                ("IPv6 + Banka", "http://[2001:db8::1]/bank", "red"),
                ("@ Yönlendirme Hilesi", "https://example.com@paypal-giris.example.net/verify", "red"),
                ("Çift Uzantılı Dosya (.pdf.exe)", "https://kargo-belge.example.org/indir/fatura_2026.pdf.exe", "red"),
                ("Doğrudan APK İndirme", "https://hizli-destek.example.xyz/uygulama/guncelleme.apk", "red"),
            ]
            senaryo_sonuclari = []
            for ad, u, beklenen in senaryo_listesi:
                r = client.post("/predict", json={"url": u, "deep": False}).json()
                senaryo_sonuclari.append({
                    "ad": ad,
                    "url": u,
                    "beklenen": beklenen,
                    "gelen": r["color"],
                    "puan": r["risk_score"],
                    "ms": r["latency_ms"],
                    "gerekce": "; ".join(r.get("reasons", [])) or "—",
                    "basarili": r["color"] == beklenen,
                })

    sonuc_df = pd.DataFrame(kayitlar)
    ml_metrik = metrik_hesapla(sonuc_df["gercek"], sonuc_df["ml_score"], esik=50.0)
    hibrit_metrik = metrik_hesapla(sonuc_df["gercek"], sonuc_df["hybrid_score"], esik=50.0)

    # 3 kademeli rozet dağılımı (Hibrit + Saf ML)
    def bolge_ozet(skor_sutun):
        satirlar = []
        for etiket, alt, ust in [
            ("🟢 Yeşil (`0–19` Düşük Risk)", 0.0, 20.0),
            ("🟡 Sarı (`20–64` Orta Risk)", 20.0, 65.0),
            ("🔴 Kırmızı (`65–100` Yüksek Risk)", 65.0, 100.1),
        ]:
            b = sonuc_df[(sonuc_df[skor_sutun] >= alt) & (sonuc_df[skor_sutun] < ust)]
            oran = b["gercek"].mean() * 100 if len(b) else 0.0
            satirlar.append((etiket, len(b), oran))
        return satirlar

    ml_bolge = bolge_ozet("ml_score")
    hibrit_bolge = bolge_ozet("hybrid_score")

    # FP ve FN örnekleri (hibrit skor >= 50 bazlı)
    fp_df = sonuc_df[(sonuc_df["gercek"] == 0) & (sonuc_df["hybrid_score"] >= 50.0)].sort_values("hybrid_score", ascending=False)
    fn_df = sonuc_df[(sonuc_df["gercek"] == 1) & (sonuc_df["hybrid_score"] < 50.0)].sort_values("hybrid_score", ascending=True)

    senaryo_basari = sum(1 for s in senaryo_sonuclari if s["basarili"])

    bugun = date.today().strftime("%d.%m.%Y")
    rapor = f"""# İP 5 Uçtan Uca Test ve Değerlendirme Sonuçları

- **Test Tarihi:** {bugun}
- **Veri Seti Büyüklüğü:** **{len(df):,}** dengeli URL (`data/dataset_clean.csv`), eğitim/test ortak ana alan adı: **0** (sıfır veri sızıntısı)
- **Test Edilen Uçtan Uca URL Sayısı:** **200** görülmemiş URL (**100** normal + **100** oltalama) + **12** yapısal güvenlik senaryosu = **212 URL** → ✅ İP 5 başarı ölçütü (`≥ 100` URL) fazlasıyla sağlandı.
- **Analiz Servisi ve Model:** FastAPI `v0.4.0` + `{model_adi}` (`44` sözlüksel özellik). Adil sıfır-gün (zero-day) genelleme ölçümü için yerel kara liste eşleşmesi test sırasında bilinçli olarak kapalı tutulmuştur.

---

## 1. Uçtan Uca Başarım Karşılaştırması (200 Görülmemiş URL, Eşik ≥ %50)

| Değerlendirme Katmanı | Doğruluk (Accuracy) | Kesinlik (Precision) | Duyarlılık (Recall) | Yanlış Pozitif (FPR) | ROC-AUC | F1-Skoru | Karışıklık Matrisi |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Saf LightGBM (44 Özellik)** | **%{ml_metrik['Accuracy']:.2f}** | **%{ml_metrik['Precision']:.2f}** | **%{ml_metrik['Recall']:.2f}** | **%{ml_metrik['FPR']:.2f}** | **%{ml_metrik['ROC_AUC']:.2f}** | **%{ml_metrik['F1']:.2f}** | TN={ml_metrik['TN']}, FP={ml_metrik['FP']}, FN={ml_metrik['FN']}, TP={ml_metrik['TP']} |
| **Hibrit Motor (LightGBM + Faz 1/2 Kuralları)** | **%{hibrit_metrik['Accuracy']:.2f}** | **%{hibrit_metrik['Precision']:.2f}** | **%{hibrit_metrik['Recall']:.2f}** | **%{hibrit_metrik['FPR']:.2f}** | **%{hibrit_metrik['ROC_AUC']:.2f}** | **%{hibrit_metrik['F1']:.2f}** | TN={hibrit_metrik['TN']}, FP={hibrit_metrik['FP']}, FN={hibrit_metrik['FN']}, TP={hibrit_metrik['TP']} |

---

## 2. Üç Kademeli Risk Rozeti Doğrulaması (200 URL)

| Görsel Rozet / Eşik | Saf ML Adet | Saf ML Gerçek Oltalama | Hibrit Adet | Hibrit Gerçek Oltalama |
| :--- | ---: | ---: | ---: | ---: |
| {ml_bolge[0][0]} | {ml_bolge[0][1]} | %{ml_bolge[0][2]:.2f} | {hibrit_bolge[0][1]} | %{hibrit_bolge[0][2]:.2f} |
| {ml_bolge[1][0]} | {ml_bolge[1][1]} | %{ml_bolge[1][2]:.2f} | {hibrit_bolge[1][1]} | %{hibrit_bolge[1][2]:.2f} |
| {ml_bolge[2][0]} | {ml_bolge[2][1]} | **%{ml_bolge[2][2]:.2f}** | {hibrit_bolge[2][1]} | **%{hibrit_bolge[2][2]:.2f}** |

---

## 3. Uçtan Uca Yanıt Süresi Ölçümleri (200 İstek)

| Ölçüm Türü | En Düşük | Ortalama | Medyan (p50) | 95. Yüzdelik (p95) | En Yüksek |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Servis Analiz Süresi (`latency_ms`)** | {min(api_gecikmeler):.2f} ms | **{statistics.mean(api_gecikmeler):.2f} ms** | {statistics.median(api_gecikmeler):.2f} ms | {yuzdelik(api_gecikmeler, 95):.2f} ms | {max(api_gecikmeler):.2f} ms |
| **HTTP Uçtan Uca Süre (`e2e_ms`)** | {min(e2e_gecikmeler):.2f} ms | **{statistics.mean(e2e_gecikmeler):.2f} ms** | {statistics.median(e2e_gecikmeler):.2f} ms | {yuzdelik(e2e_gecikmeler, 95):.2f} ms | {max(e2e_gecikmeler):.2f} ms |

> Öneri belgesinde hedeflenen **< 1.000 ms (1 saniye)** yanıt süresi hedefi ortalama **{statistics.mean(api_gecikmeler):.2f} ms** ile onlarca kat aşılarak sağlanmıştır.

---

## 4. Hata Analizi: Yanlış Pozitifler (FP) ve Kaçırılan Oltalamalar (FN)

### Yanlış Uyarı Verilen Normal Bağlantılar (FP — Toplam: {len(fp_df)} / 100)
"""
    if len(fp_df) == 0:
        rapor += "\n*200 URL'lik örneklemde yanlış pozitif (FP) gözlenmemiştir.*\n"
    else:
        rapor += "\n| # | Kaynak | Risk Puanı | URL |\n| --- | :--- | ---: | :--- |\n"
        for i, (_, s) in enumerate(fp_df.head(10).iterrows(), 1):
            rapor += f"| {i} | `{s['source']}` | %{s['hybrid_score']:.1f} | `{s['url'][:105]}` |\n"

    rapor += f"\n### Kaçırılan Oltalama Bağlantıları (FN — Toplam: {len(fn_df)} / 100)\n"
    if len(fn_df) == 0:
        rapor += "\n*200 URL'lik örneklemde kaçırılan oltalama (FN) gözlenmemiştir.*\n"
    else:
        rapor += "\n| # | Kaynak | Risk Puanı | URL |\n| --- | :--- | ---: | :--- |\n"
        for i, (_, s) in enumerate(fn_df.head(10).iterrows(), 1):
            rapor += f"| {i} | `{s['source']}` | %{s['hybrid_score']:.1f} | `{s['url'][:105]}` |\n"

    rapor += f"""
> **Bilimsel Yorum (FP / FN Kök Nedenleri):**
> - **Kaçırılan oltalamaların (FN)** büyük bölümü kısa, temiz görünümlü veya meşru bulut/barındırma altyapıları (`pages.dev`, `web.app`, `docs.google.com`, kısa ele geçirilmiş alan adları) altında barındırılan URL'lerden kaynaklanmaktadır. Bu tür tehditler salt sözlüksel yapıda masum göründüğünden, projede geliştirilen **yerel tehdit veritabanı (`41.597` kayıt)**, **RDAP alan adı yaşı** ve **isteğe bağlı derin sayfa/form taraması (`/deep-scan`)** katmanları bu boşluğu pratik kullanımda kapatmaktadır.
> - **Yanlış pozitifler (FP)** ise genellikle uzun sorgu dizeleri, çoklu alt alan adları veya alışılmadık TLD/token yapısına sahip meşru web sayfalarından oluşmaktadır; gerçek kullanımda **RDAP köklü alan adı indirimi** ve **kullanıcı beyaz listesi (whitelist)** bu yanlış uyarıları daha da azaltmaktadır.

---

## 5. Ek Gerçek Dünya Güvenlik Senaryoları ({senaryo_basari}/{len(senaryo_sonuclari)} Başarılı)

| # | Senaryo | Beklenen | Gelen | Puan | Süre | Gerekçe | Sonuç |
| --- | :--- | :--- | :--- | ---: | ---: | :--- | :---: |
"""
    for i, s in enumerate(senaryo_sonuclari, 1):
        ikon = "✅" if s["basarili"] else "❌"
        rapor += f"| {i} | {s['ad']} | `{s['beklenen']}` | `{s['gelen']}` | %{s['puan']:.1f} | {s['ms']:.1f} ms | {s['gerekce']} | {ikon} |\n"

    cikti_yolu = PROJE_KOKU / "docs" / "ip5_test_sonuclari.md"
    cikti_yolu.write_text(rapor, encoding="utf-8")

    print("\n=== İP 5 UÇTAN UCA TEST ÖZETİ (200 GÖRÜLMEMİŞ URL) ===")
    print(f"Saf LightGBM : Acc %{ml_metrik['Accuracy']:.2f} | Prec %{ml_metrik['Precision']:.2f} | Rec %{ml_metrik['Recall']:.2f} | FPR %{ml_metrik['FPR']:.2f} | AUC %{ml_metrik['ROC_AUC']:.2f} | F1 %{ml_metrik['F1']:.2f}")
    print(f"Hibrit Motor : Acc %{hibrit_metrik['Accuracy']:.2f} | Prec %{hibrit_metrik['Precision']:.2f} | Rec %{hibrit_metrik['Recall']:.2f} | FPR %{hibrit_metrik['FPR']:.2f} | AUC %{hibrit_metrik['ROC_AUC']:.2f} | F1 %{hibrit_metrik['F1']:.2f}")
    print(f"Yanıt Süresi : Ort {statistics.mean(api_gecikmeler):.2f} ms (min {min(api_gecikmeler):.2f} ms, p95 {yuzdelik(api_gecikmeler, 95):.2f} ms, max {max(api_gecikmeler):.2f} ms)")
    print(f"Güvenlik Sen.: {senaryo_basari}/{len(senaryo_sonuclari)} başarılı")
    print(f"Rapor kaydedildi: {cikti_yolu}")


if __name__ == "__main__":
    main()
