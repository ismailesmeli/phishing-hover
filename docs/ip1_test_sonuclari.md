# İP 1 Test Sonuçları

- **Test Tarihi:** 07.12.2026
- **Chrome Sürümü:** (kullanıcı dolduracak: `chrome://version`)
- **Uzantı Sürümü:** 0.1.1

| No | URL / Durum | Beklenen | Gözlenen | Sonuç |
| --- | --- | --- | --- | --- |
| 1 | `https://www.wikipedia.org/` | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 2 | `https://tr.wikipedia.org/wiki/Oltalama` | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 3 | `https://mail.google.com/mail/u/0/` | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 4 | `http://192.168.1.10/login.php` | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 5 | `https://example.com@paypal-giris.example.net/verify` | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 6 | `https://secure-account-update.example.org/signin?user=test&token=abc123%20xyz` | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 7 | `https://a.b.c.d.example.com/path-with-dashes_and_underscores` | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 8 | `http://[2001:db8::1]/bank` | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 9 | `https://github.com/` (İç içe span/b) | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 10 | `https://www.example.com/svg-link` (SVG bağlantısı) | Algılanmalı | Konsolda algılandı | ✅ Başarılı |
| 11 | `sayfa2.html` (Göreli yol) | Algılanmamalı | Konsolda çıktı yok | ✅ Başarılı (beklendiği gibi algılanmadı) |
| 12 | `mailto:test@example.com` | Algılanmamalı | Konsolda çıktı yok | ✅ Başarılı (beklendiği gibi algılanmadı) |
| 13 | `javascript:void(0)` | Algılanmamalı | Konsolda çıktı yok | ✅ Başarılı (beklendiği gibi algılanmadı) |
| 14 | `<a>href yok</a>` | Algılanmamalı | Konsolda çıktı yok | ✅ Başarılı (beklendiği gibi algılanmadı) |
| 15 | `https://www.example.org/iframe-link` (`srcdoc` iframe) | Belirsiz / not al | Konsolda çıktı yok | ⚠️ Not: `about:srcdoc` çerçevesi `<all_urls>` ile eşleşmedi (beklenen sınırlılık) |

**Toplam algılama:** 11 (1 tekrar: #3 `www.wikipedia.org` yeniden üzerine gelindi)
**Toplam farklı algılanan URL:** 10 (ölçüt ≥ 10) → ✅ İP 1 başarı ölçütü sağlandı

## Değerlendirme

- Algılanmaması gereken 4 bağlantı (göreli yol, `mailto:`, `javascript:`, `href`siz) yanlışlıkla algılanmadı.
- Tekrar eden URL (`https://www.wikipedia.org/`) `Set` yapısı sayesinde farklı URL olarak sayılmadı; İP 4'te eklenecek önbellekleme mantığının temeli doğrulandı.
- `srcdoc` iframe sınırlılığı (`about:srcdoc`) İP 4 aşamasında gerekirse tekrar ele alınabilir.

## Konsol Çıktısı

```text
[Phishing Guard #1 | farklı: 1] Algılanan URL: https://www.wikipedia.org/
content.js:32 [Phishing Guard #2 | farklı: 2] Algılanan URL: https://tr.wikipedia.org/wiki/Oltalama
content.js:32 [Phishing Guard #3 | farklı: 2] Algılanan URL: https://www.wikipedia.org/
content.js:32 [Phishing Guard #4 | farklı: 3] Algılanan URL: https://mail.google.com/mail/u/0/
content.js:32 [Phishing Guard #5 | farklı: 4] Algılanan URL: http://192.168.1.10/login.php
content.js:32 [Phishing Guard #6 | farklı: 5] Algılanan URL: https://example.com@paypal-giris.example.net/verify
content.js:32 [Phishing Guard #7 | farklı: 6] Algılanan URL: https://secure-account-update.example.org/signin?user=test&token=abc123%20xyz
content.js:32 [Phishing Guard #8 | farklı: 7] Algılanan URL: https://a.b.c.d.example.com/path-with-dashes_and_underscores
content.js:32 [Phishing Guard #9 | farklı: 8] Algılanan URL: http://[2001:db8::1]/bank
content.js:32 [Phishing Guard #10 | farklı: 9] Algılanan URL: https://github.com/
content.js:32 [Phishing Guard #11 | farklı: 10] Algılanan URL: https://www.example.com/svg-link
```
