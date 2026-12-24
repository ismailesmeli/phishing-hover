# İP 4 Entegrasyon ve Tarayıcı Uzantısı Test Sonuçları

- **Test Tarihi:** 11.12.2026
- **Uzantı Sürümü:** 0.2.0 (Manifest V3 + `background.js` servis işçisi + `Map` önbellek)
- **Analiz Servisi:** FastAPI `0.165.2` + Uvicorn (`http://127.0.0.1:8000/predict`), Model: `LightGBM` (`44` sözlüksel özellik)

## 1. Özet Performans Ölçümleri

- **Test Edilen Farklı Bağlantı Sayısı:** **25** (`15` canlı `tr.wikipedia.org` + `10` yapısal `test_links.html` bağlantısı) → ✅ İP 4 başarı ölçütü (`≥ 20` bağlantı) sağlandı.
- **Servis Analiz Yanıt Süresi (`latency_ms`):**
  - En düşük: **1,90 ms**
  - En yüksek: **6,10 ms**
  - Ortalama: **3,73 ms**
- **Rozet Dağılımı:** **18** 🟢 Yeşil (`0–19`), **3** 🟡 Sarı (`20–64`), **4** 🔴 Kırmızı (`65–100`).
- **Önbellek (Cache) Doğrulaması:** Tekrar üzerine gelinen **6** farklı bağlantıda (`7` tekrar olayında) `[Phishing Guard | ÖNBELLEK]` yanıtı üretilmiş, FastAPI servisine tekrar istek gönderilmemiştir.

## 2. Bağlantı Bazlı Doğrulama Tablosu (25 Bağlantı)

| # | Ortam | URL | Risk Puanı | Rozet / Seviye | Yanıt Süresi | Önbellek Testi |
| --- | :--- | :--- | ---: | :--- | ---: | :--- |
| 1 | Canlı Web | `https://tr.wikipedia.org/wiki/Gammaz_Kafa` | %11,35 | 🟢 Yeşil (Düşük Risk) | 3,48 ms | ✅ Doğrulandı |
| 2 | Canlı Web | `https://tr.wikipedia.org/wiki/Simpsonlar` | %7,81 | 🟢 Yeşil (Düşük Risk) | 4,13 ms | — |
| 3 | Canlı Web | `https://tr.wikipedia.org/wiki/Al_Jean` | %32,64 | 🟡 Sarı (Orta Risk) | 3,42 ms | — |
| 4 | Canlı Web | `https://tr.wikipedia.org/wiki/Matt_Groening` | %7,14 | 🟢 Yeşil (Düşük Risk) | 4,87 ms | — |
| 5 | Canlı Web | `https://tr.wikipedia.org/wiki/Mike_Reiss` | %11,00 | 🟢 Yeşil (Düşük Risk) | 3,32 ms | — |
| 6 | Canlı Web | `https://tr.wikipedia.org/wiki/Simpsonlar'da_yinelenen_karakterler_listesi#Dolph` | %3,24 | 🟢 Yeşil (Düşük Risk) | 5,31 ms | — |
| 7 | Canlı Web | `https://tr.wikipedia.org/wiki/Simpsonlar'da_yinelenen_karakterler_listesi#Kearney_Zzyzwicz` | %4,22 | 🟢 Yeşil (Düşük Risk) | 3,71 ms | — |
| 8 | Canlı Web | `https://tr.wikipedia.org/wiki/Homer_Simpson` | %8,52 | 🟢 Yeşil (Düşük Risk) | 3,29 ms | — |
| 9 | Canlı Web | `https://tr.wikipedia.org/wiki/Edgar_Allan_Poe` | %14,18 | 🟢 Yeşil (Düşük Risk) | 1,90 ms | ✅ Doğrulandı |
| 10 | Canlı Web | `https://tr.wikipedia.org/wiki/Dmitri_Vrubel` | %8,51 | 🟢 Yeşil (Düşük Risk) | 3,54 ms | ✅ Doğrulandı |
| 11 | Canlı Web | `https://tr.wikipedia.org/wiki/Tanr%C4%B1m,_Bu_%C3%96l%C3%BCmc%C3%BCl_A%C5%9Fktan_Kurtulmama_Yard%C4%B1m_Et` | %37,45 | 🟡 Sarı (Orta Risk) | 4,51 ms | — |
| 12 | Canlı Web | `https://tr.wikipedia.org/wiki/Pink_Floyd` | %16,55 | 🟢 Yeşil (Düşük Risk) | 3,05 ms | — |
| 13 | Canlı Web | `https://tr.wikipedia.org/wiki/Ardem_Patapoutian` | %10,81 | 🟢 Yeşil (Düşük Risk) | 3,44 ms | — |
| 14 | Canlı Web | `https://tr.wikipedia.org/wiki/Polen` | %18,58 | 🟢 Yeşil (Düşük Risk) | 3,67 ms | ✅ Doğrulandı |
| 15 | Canlı Web | `https://tr.wikipedia.org/wiki/Ya%C5%9Fam_Vadisi` | %16,40 | 🟢 Yeşil (Düşük Risk) | 3,41 ms | ✅ Doğrulandı (2x) |
| 16 | Test Sayfası | `https://www.wikipedia.org/` | %2,66 | 🟢 Yeşil (Düşük Risk) | 4,77 ms | — |
| 17 | Test Sayfası | `https://tr.wikipedia.org/wiki/Oltalama` | %14,28 | 🟢 Yeşil (Düşük Risk) | 4,44 ms | — |
| 18 | Test Sayfası | `https://mail.google.com/mail/u/0/` | %14,30 | 🟢 Yeşil (Düşük Risk) | 3,70 ms | — |
| 19 | Test Sayfası | `http://192.168.1.10/login.php` | %99,55 | 🔴 Kırmızı (Yüksek Risk) | 1,97 ms | — |
| 20 | Test Sayfası | `https://example.com@paypal-giris.example.net/verify` | %98,28 | 🔴 Kırmızı (Yüksek Risk) | 6,10 ms | — |
| 21 | Test Sayfası | `https://secure-account-update.example.org/signin?user=test&token=abc123%20xyz` | %78,39 | 🔴 Kırmızı (Yüksek Risk) | 4,15 ms | ✅ Doğrulandı |
| 22 | Test Sayfası | `https://a.b.c.d.example.com/path-with-dashes_and_underscores` | %49,79 | 🟡 Sarı (Orta Risk) | 3,32 ms | — |
| 23 | Test Sayfası | `http://[2001:db8::1]/bank` | %98,58 | 🔴 Kırmızı (Yüksek Risk) | 3,38 ms | — |
| 24 | Test Sayfası | `https://github.com/` (İç içe `span`/`b`) | %3,67 | 🟢 Yeşil (Düşük Risk) | 3,03 ms | — |
| 25 | Test Sayfası | `https://www.example.com/svg-link` (SVG bağlantısı) | %2,96 | 🟢 Yeşil (Düşük Risk) | 3,32 ms | — |

## 3. Ham Chrome Konsol Çıktıları

```text
content.js:111 [Phishing Guard | API | 3.48 ms] Düşük Risk (%11.35): https://tr.wikipedia.org/wiki/Gammaz_Kafa
content.js:111 [Phishing Guard | API | 4.13 ms] Düşük Risk (%7.81): https://tr.wikipedia.org/wiki/Simpsonlar
content.js:111 [Phishing Guard | API | 3.42 ms] Orta Risk (%32.64): https://tr.wikipedia.org/wiki/Al_Jean
content.js:111 [Phishing Guard | API | 4.87 ms] Düşük Risk (%7.14): https://tr.wikipedia.org/wiki/Matt_Groening
content.js:111 [Phishing Guard | API | 3.32 ms] Düşük Risk (%11): https://tr.wikipedia.org/wiki/Mike_Reiss
content.js:111 [Phishing Guard | API | 5.31 ms] Düşük Risk (%3.24): https://tr.wikipedia.org/wiki/Simpsonlar'da_yinelenen_karakterler_listesi#Dolph
content.js:111 [Phishing Guard | API | 3.71 ms] Düşük Risk (%4.22): https://tr.wikipedia.org/wiki/Simpsonlar'da_yinelenen_karakterler_listesi#Kearney_Zzyzwicz
content.js:111 [Phishing Guard | API | 3.29 ms] Düşük Risk (%8.52): https://tr.wikipedia.org/wiki/Homer_Simpson
content.js:111 [Phishing Guard | API | 1.9 ms] Düşük Risk (%14.18): https://tr.wikipedia.org/wiki/Edgar_Allan_Poe
content.js:88 [Phishing Guard | ÖNBELLEK] Düşük Risk (%14.18): https://tr.wikipedia.org/wiki/Edgar_Allan_Poe
content.js:88 [Phishing Guard | ÖNBELLEK] Düşük Risk (%11.35): https://tr.wikipedia.org/wiki/Gammaz_Kafa
content.js:111 [Phishing Guard | API | 3.54 ms] Düşük Risk (%8.51): https://tr.wikipedia.org/wiki/Dmitri_Vrubel
content.js:88 [Phishing Guard | ÖNBELLEK] Düşük Risk (%8.51): https://tr.wikipedia.org/wiki/Dmitri_Vrubel
content.js:111 [Phishing Guard | API | 4.51 ms] Orta Risk (%37.45): https://tr.wikipedia.org/wiki/Tanr%C4%B1m,_Bu_%C3%96l%C3%BCmc%C3%BCl_A%C5%9Fktan_Kurtulmama_Yard%C4%B1m_Et
content.js:111 [Phishing Guard | API | 3.05 ms] Düşük Risk (%16.55): https://tr.wikipedia.org/wiki/Pink_Floyd
content.js:111 [Phishing Guard | API | 3.44 ms] Düşük Risk (%10.81): https://tr.wikipedia.org/wiki/Ardem_Patapoutian
content.js:111 [Phishing Guard | API | 3.67 ms] Düşük Risk (%18.58): https://tr.wikipedia.org/wiki/Polen
content.js:88 [Phishing Guard | ÖNBELLEK] Düşük Risk (%18.58): https://tr.wikipedia.org/wiki/Polen
content.js:111 [Phishing Guard | API | 3.41 ms] Düşük Risk (%16.4): https://tr.wikipedia.org/wiki/Ya%C5%9Fam_Vadisi
content.js:88 [Phishing Guard | ÖNBELLEK] Düşük Risk (%16.4): https://tr.wikipedia.org/wiki/Ya%C5%9Fam_Vadisi
content.js:88 [Phishing Guard | ÖNBELLEK] Düşük Risk (%16.4): https://tr.wikipedia.org/wiki/Ya%C5%9Fam_Vadisi

content.js:111 [Phishing Guard | API | 4.77 ms] Düşük Risk (%2.66): https://www.wikipedia.org/
content.js:111 [Phishing Guard | API | 4.44 ms] Düşük Risk (%14.28): https://tr.wikipedia.org/wiki/Oltalama
content.js:111 [Phishing Guard | API | 3.7 ms] Düşük Risk (%14.3): https://mail.google.com/mail/u/0/
content.js:111 [Phishing Guard | API | 1.97 ms] Yüksek Risk (%99.55): http://192.168.1.10/login.php
content.js:111 [Phishing Guard | API | 6.1 ms] Yüksek Risk (%98.28): https://example.com@paypal-giris.example.net/verify
content.js:111 [Phishing Guard | API | 4.15 ms] Yüksek Risk (%78.39): https://secure-account-update.example.org/signin?user=test&token=abc123%20xyz
content.js:88 [Phishing Guard | ÖNBELLEK] Yüksek Risk (%78.39): https://secure-account-update.example.org/signin?user=test&token=abc123%20xyz
content.js:111 [Phishing Guard | API | 3.32 ms] Orta Risk (%49.79): https://a.b.c.d.example.com/path-with-dashes_and_underscores
content.js:111 [Phishing Guard | API | 3.38 ms] Yüksek Risk (%98.58): http://[2001:db8::1]/bank
content.js:111 [Phishing Guard | API | 3.03 ms] Düşük Risk (%3.67): https://github.com/
content.js:111 [Phishing Guard | API | 3.32 ms] Düşük Risk (%2.96): https://www.example.com/svg-link
```
