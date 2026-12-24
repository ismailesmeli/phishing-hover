# İP 5 Uçtan Uca Test ve Değerlendirme Sonuçları

- **Test Tarihi:** 21.12.2026
- **Veri Seti Büyüklüğü:** **55,380** dengeli URL (`data/dataset_clean.csv`), eğitim/test ortak ana alan adı: **0** (sıfır veri sızıntısı)
- **Test Edilen Uçtan Uca URL Sayısı:** **200** görülmemiş URL (**100** normal + **100** oltalama) + **12** yapısal güvenlik senaryosu = **212 URL** → ✅ İP 5 başarı ölçütü (`≥ 100` URL) fazlasıyla sağlandı.
- **Analiz Servisi ve Model:** FastAPI `v0.4.0` + `LightGBM` (`44` sözlüksel özellik). Adil sıfır-gün (zero-day) genelleme ölçümü için yerel kara liste eşleşmesi test sırasında bilinçli olarak kapalı tutulmuştur.

---

## 1. Uçtan Uca Başarım Karşılaştırması (200 Görülmemiş URL, Eşik ≥ %50)

| Değerlendirme Katmanı | Doğruluk (Accuracy) | Kesinlik (Precision) | Duyarlılık (Recall) | Yanlış Pozitif (FPR) | ROC-AUC | F1-Skoru | Karışıklık Matrisi |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Saf LightGBM (44 Özellik)** | **%88.50** | **%93.26** | **%83.00** | **%6.00** | **%95.14** | **%87.83** | TN=94, FP=6, FN=17, TP=83 |
| **Hibrit Motor (LightGBM + Faz 1/2 Kuralları)** | **%88.00** | **%92.22** | **%83.00** | **%7.00** | **%94.56** | **%87.37** | TN=93, FP=7, FN=17, TP=83 |

---

## 2. Üç Kademeli Risk Rozeti Doğrulaması (200 URL)

| Görsel Rozet / Eşik | Saf ML Adet | Saf ML Gerçek Oltalama | Hibrit Adet | Hibrit Gerçek Oltalama |
| :--- | ---: | ---: | ---: | ---: |
| 🟢 Yeşil (`0–19` Düşük Risk) | 98 | %11.22 | 98 | %12.24 |
| 🟡 Sarı (`20–64` Orta Risk) | 18 | %50.00 | 17 | %47.06 |
| 🔴 Kırmızı (`65–100` Yüksek Risk) | 84 | **%95.24** | 85 | **%94.12** |

---

## 3. Uçtan Uca Yanıt Süresi Ölçümleri (200 İstek)

| Ölçüm Türü | En Düşük | Ortalama | Medyan (p50) | 95. Yüzdelik (p95) | En Yüksek |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Servis Analiz Süresi (`latency_ms`)** | 17.75 ms | **22.07 ms** | 21.23 ms | 28.92 ms | 42.59 ms |
| **HTTP Uçtan Uca Süre (`e2e_ms`)** | 21.14 ms | **25.92 ms** | 24.99 ms | 33.49 ms | 47.14 ms |

> Öneri belgesinde hedeflenen **< 1.000 ms (1 saniye)** yanıt süresi hedefi ortalama **22.07 ms** ile onlarca kat aşılarak sağlanmıştır.

---

## 4. Hata Analizi: Yanlış Pozitifler (FP) ve Kaçırılan Oltalamalar (FN)

### Yanlış Uyarı Verilen Normal Bağlantılar (FP — Toplam: 7 / 100)

| # | Kaynak | Risk Puanı | URL |
| --- | :--- | ---: | :--- |
| 1 | `tranco_cc` | %100.0 | `https://games.prod.gamebeat.cloud/games/3-peppers-of-fire?token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJv` |
| 2 | `tranco_cc` | %85.4 | `https://lapinnoir-jp.t-ark.biz/anime-attack-on-titan-figure-erwin-smith-figma-446-max-factory.html` |
| 3 | `tranco_cc` | %83.8 | `https://legat.by/knowledge` |
| 4 | `tranco` | %82.0 | `https://unionai.cloud` |
| 5 | `tranco_cc` | %75.1 | `https://globalacademysedu.com/profile/f168vision` |
| 6 | `tranco_cc` | %56.6 | `https://veronicablog.com/new-posts?4` |
| 7 | `tranco_cc` | %55.5 | `https://data.delft.nl/content/39ec4056f79f46e58854b7c1706dd1c8_0` |

### Kaçırılan Oltalama Bağlantıları (FN — Toplam: 17 / 100)

| # | Kaynak | Risk Puanı | URL |
| --- | :--- | ---: | :--- |
| 1 | `phishtank` | %2.1 | `https://sites.google.com/view/owa-office-accs/home` |
| 2 | `phishtank` | %2.1 | `https://sites.google.com/view/attonline-service/home` |
| 3 | `phishtank` | %4.1 | `https://sites.google.com/view/sovend/home` |
| 4 | `phishtank` | %4.5 | `https://sites.google.com/view/serveew/home` |
| 5 | `phishtank` | %4.5 | `https://sites.google.com/view/seerrve/home` |
| 6 | `phishtank` | %5.4 | `https://sites.google.com/view/btmv-voice-notice011/btvoicemessage?authuser=8` |
| 7 | `phishtank` | %5.8 | `https://sites.google.com/view/suportenetatendimento` |
| 8 | `phishtank` | %10.6 | `https://sites.google.com/view/chatgpt4hgfhgf/home` |
| 9 | `phishtank` | %14.6 | `https://sites.google.com/view/loukfandiloss` |
| 10 | `phishtank` | %15.3 | `https://www.google.com/share.google?q=EJd3VR6x6cLhm7VrG` |

> **Bilimsel Yorum (FP / FN Kök Nedenleri):**
> - **Kaçırılan oltalamaların (FN)** büyük bölümü kısa, temiz görünümlü veya meşru bulut/barındırma altyapıları (`pages.dev`, `web.app`, `docs.google.com`, kısa ele geçirilmiş alan adları) altında barındırılan URL'lerden kaynaklanmaktadır. Bu tür tehditler salt sözlüksel yapıda masum göründüğünden, projede geliştirilen **yerel tehdit veritabanı (`41.597` kayıt)**, **RDAP alan adı yaşı** ve **isteğe bağlı derin sayfa/form taraması (`/deep-scan`)** katmanları bu boşluğu pratik kullanımda kapatmaktadır.
> - **Yanlış pozitifler (FP)** ise genellikle uzun sorgu dizeleri, çoklu alt alan adları veya alışılmadık TLD/token yapısına sahip meşru web sayfalarından oluşmaktadır; gerçek kullanımda **RDAP köklü alan adı indirimi** ve **kullanıcı beyaz listesi (whitelist)** bu yanlış uyarıları daha da azaltmaktadır.

---

## 5. Ek Gerçek Dünya Güvenlik Senaryoları (12/12 Başarılı)

| # | Senaryo | Beklenen | Gelen | Puan | Süre | Gerekçe | Sonuç |
| --- | :--- | :--- | :--- | ---: | ---: | :--- | :---: |
| 1 | Resmi e-Devlet | `green` | `green` | %1.0 | 18.8 ms | Resmi "e-Devlet" alan adı doğrulandı | ✅ |
| 2 | Türkçe UTF-8 Vikipedi | `green` | `green` | %1.0 | 19.1 ms | Resmi "Wikipedia" alan adı doğrulandı | ✅ |
| 3 | Vikipedi CreateAccount | `green` | `green` | %14.0 | 18.7 ms | Resmi "Wikipedia" alan adı doğrulandı | ✅ |
| 4 | GitHub Depo | `green` | `green` | %1.2 | 19.4 ms | Resmi "GitHub" alan adı doğrulandı | ✅ |
| 5 | e-Devlet Marka Taklidi | `red` | `red` | %100.0 | 19.9 ms | "e-Devlet" markası alt alan adında geçiyor ama resmi alan adı değil | ✅ |
| 6 | Ziraat Typosquatting | `red` | `red` | %100.0 | 18.2 ms | "Ziraat Bankası" markası alt alan adında geçiyor ama resmi alan adı değil | ✅ |
| 7 | PayPal Typosquatting | `red` | `red` | %83.5 | 19.4 ms | "PayPal" markası alan adında geçiyor ama resmi alan adı değil; URL'de birden fazla giriş/doğrulama ifadesi var | ✅ |
| 8 | IPv4 + HTTP Login | `red` | `red` | %100.0 | 25.1 ms | Yerel/özel ağ IP adresine işaret ediyor; Şifresiz HTTP üzerinden hassas/giriş bağlantısı | ✅ |
| 9 | IPv6 + Banka | `red` | `red` | %100.0 | 29.6 ms | Yerel/özel ağ IP adresine işaret ediyor; Şifresiz HTTP üzerinden hassas/giriş bağlantısı | ✅ |
| 10 | @ Yönlendirme Hilesi | `red` | `red` | %100.0 | 17.6 ms | "PayPal" markası alt alan adında geçiyor ama resmi alan adı değil; URL içinde '@' yönlendirme hilesi var; URL'de birden fazla giriş/doğrulama ifadesi var | ✅ |
| 11 | Çift Uzantılı Dosya (.pdf.exe) | `red` | `red` | %96.0 | 23.5 ms | Çift uzantılı zararlı dosya tuzağı tespit edildi (fatura_2026.pdf.exe) | ✅ |
| 12 | Doğrudan APK İndirme | `red` | `red` | %100.0 | 22.9 ms | Doğrudan çalıştırılabilir/riskli dosya indirme bağlantısı (.apk) | ✅ |
