# TÜBİTAK 2209-A Proje Bulguları ve Rapor Notları

- **Program:** TÜBİTAK 2209-A Üniversite Öğrencileri Araştırma Projeleri Destekleme Programı (2026 Yılı 1. Dönem)
- **Proje Başlığı:** Web Tarayıcılarında Tıklama Öncesi Oltalama Tehditlerinin Fare İmleci Etkileşimi ve Makine Öğrenmesiyle Tespiti
- **Araştırma Ekibi:** Muhammed Malik Erdem, İsmail Eşmeli
- **Akademik Danışman:** Habib Doğan

> [!NOTE]
> Bu belge, her iş paketinde elde edilen gerçek deneysel ölçümleri, veri temizleme istatistiklerini, teknik kararları, bilimsel bulguları ve karşılaşılan sınırlılıkları anlık olarak kayıt altına almak için tutulmaktadır. Proje sonunda (İP 5 bitiminde) doğrudan TÜBİTAK 2209-A Sonuç Raporu ve makale/bildiri metnine temel oluşturacaktır. Yalnızca çalıştırılarak gözlemlenmiş gerçek sonuçlar eklenir.

---

## 1. İP 1 — Geliştirme Ortamı ve Temel Tarayıcı Uzantısı (Tamamlandı — 07.12.2026)

### Gerçekleştirilen Çalışmalar
- Python 3.15.2 sanal ortamı (`venv`) ve Git/GitHub iş akışı (`ip1-uzanti` → `main`) kuruldu.
- Google Chrome Manifest V3 uyumlu temel içerik betiği (`extension/content.js`, sürüm `0.1.1`) oluşturuldu.
- Gereksiz sorguları önlemek amacıyla `500 ms` fare bekleme (debounce) süresi ve daha sonra eklenecek önbellek yapısının temeli olarak `Set` tabanlı tekil URL sayımı uygulandı.

### Kapatılan Teknik Uç Durumlar
- **Metin düğümü güvenliği:** `event.target instanceof Element` kontrolüyle `document` veya metin düğümleri üzerinde `closest` çağrısından doğabilecek hatalar engellendi.
- **SVG içi bağlantılar:** SVG `<a>` etiketlerinde `href` özelliği `SVGAnimatedString` nesnesi döndürdüğünden `href.baseVal` üzerinden adres okundu ve yalnızca `http://` veya `https://` şemalı bağlantılar kabul edildi.
- **İç içe HTML öğeleri:** Bağlantı içindeki `<span>`, `<b>` gibi alt öğeler arasında gezinirken zamanlayıcının sıfırlanmaması için `mouseout` olayında `aktifBaglanti.contains(event.relatedTarget)` kontrolü eklendi.
- **Çerçeve desteği:** `extension/manifest.json` dosyasına `"all_frames": true` ve `"run_at": "document_idle"` eklendi.

### Deneysel Doğrulama ([ip1_test_sonuclari.md](ip1_test_sonuclari.md))
- `extension/test/test_links.html` üzerinden hazırlanan **15 bağlantı senaryosunda** **10/10 farklı `http`/`https` bağlantısı** doğru şekilde algılandı (İP 1 başarı ölçütü olan `≥ 10` farklı bağlantı sağlandı).
- Daha önce algılanan bir bağlantının üzerine tekrar gelindiğinde toplam algılama sayacı artarken (`11` algılama) tekil URL sayacının artmadığı (`10` tekil URL) doğrulandı.
- Kapsam dışı 4 bağlantı (`sayfa2.html` göreli dosya yolu, `mailto:`, `javascript:void(0)`, `href`siz `<a>`) beklendiği gibi yok sayıldı.

### Kaydedilen Sınırlılık
- `srcdoc` özniteliğiyle oluşturulan gömülü çerçeveler (`about:srcdoc`) Chrome'un `<all_urls>` izin deseniyle eşleşmediğinden içerik betiği bu tür çerçevelerde tetiklenmemektedir; standart `http`/`https` adresli `<iframe>` öğelerinde ise çalışmaktadır.

---

## 2. İP 2 — Veri Setinin Toplanması ve Temizlenmesi (Tamamlandı — 10.12.2026, Birikimli Havuz Aktif)

### Veri Kaynakları ve Ham Boyutlar
- **PhishTank (`online-valid.csv`, indirme: 10.12.2026):** **42.165** doğrulanmış çevrim içi oltalama kaydı.
- **OpenPhish Community Feed (`feed.txt`, indirme: 10.12.2026):** **300** güncel oltalama kaydı.
- **Tranco (`top-1m.csv`, liste tarihi: 09.12.2026):** **1.000.000** popüler alan adı (normal bağlantı adayı).

### Oltalama Sınıfı (`label = 1`) Temizlik Bulguları
- İki kaynaktan birleştirilen toplam **42.465** ham oltalama kaydı üzerinde `urllib.parse.urlparse` ile biçim doğrulaması (`http`/`https` şema kontrolü, ham boşluk ve boş olmayan `netloc` kontrolü) yapıldı:
  - Geçersiz/boş olduğu için elenen kayıt: **5**
  - `drop_duplicates` ile elenen yinelenen URL: **4**
- **Net temiz oltalama kayıt sayısı:** **42.456** (**42.158** PhishTank + **298** OpenPhish).

### Normal Aday Sınıfı (`label = 0`) Çapraz Kontrol Bulguları ve Bilimsel Yorum
- Temiz oltalama bağlantılarından `urlparse` (tam sunucu adı, `www.` öneki arındırılmış) ve `tldextract` (kayıtlı ana alan adı `domain.suffix`) kullanılarak toplam **18.250** tekil alan adı ve URL kümesi oluşturuldu.
- **1.000.000** tekil Tranco alan adıyla yapılan çapraz kontrolde **866** alan adının oltalama kayıtlarıyla çakıştığı tespit edilerek normal aday kümesinden çıkarıldı; geriye **999.134** temiz normal aday kaldı.

> [!IMPORTANT]
> **Bilimsel Bulgu — Etiket Gürültüsünün (Label Noise) Önlenmesi:**
> Çakışan **866** alan adının üst sıralarında `google.com`, `amazonaws.com`, `gstatic.com`, `googleapis.com`, `linkedin.com`, `googletagmanager.com`, `cloudfront.net`, `office.com`, `sharepoint.com` ve `live.com` gibi meşru ve yüksek trafikli bulut, içerik dağıtım (CDN), belge paylaşım ve form altyapılarının yer aldığı gözlemlenmiştir. Bu bulgu, güncel oltalama saldırılarının yalnızca sıfırdan tescil edilen alan adlarını değil, güvenilir bulut/barındırma servislerinin alt alan adlarını ve açık yönlendirmelerini de yoğun biçimde kötüye kullandığını doğrulamaktadır. Araştırma önerisinde öngörülen çapraz kontrol adımı sayesinde bu paylaşımlı ve sınıflandırılması belirsiz alan adlarının normal sınıfa (`label = 0`) alınarak makine öğrenmesi modelinde etiket gürültüsü oluşturması engellenmiştir.

### İlk Dengeli Veri Seti (`data/dataset_clean.csv` — 10.12.2026)
- Sabit rastgele tohum (`random_state=42`) kullanılarak **999.134** temiz Tranco adayı arasından yalnızca üst sıralarla sınırlı kalmayıp tüm sıralama dağılımını temsil edecek şekilde rastgele **42.456** örnek seçildi (`https://` şemasıyla) ve oltalama sınıfıyla 1:1 dengelendi.
- **Toplam kayıt:** **84.912** URL (**42.456** `label=1` + **42.456** `label=0`).
- **Kaynak dağılımı:** `42.456` Tranco, `42.158` PhishTank, `298` OpenPhish.
- **Hedef karşılama oranı:** Araştırma önerisinde hedeflenen ~100.000 URL'nin **%84,91**'ine tek anlık indirmede ulaşıldı.

### Birikimli Oltalama Havuzu (`ml/update_feeds.py`) ve İkinci Ölçüm (10.12.2026 — 16:01)
- Canlı oltalama akışlarındaki (OpenPhish'in yalnızca son 300 kaydı veren penceresi ve PhishTank çevrim içi listesi) yüksek devir hızı nedeniyle daha önce tespit edilen kayıtların kaybolmaması amacıyla `data/phish_pool.csv` birikimli havuz yapısı kuruldu (`first_seen` tarih etiketiyle).
- İlk indirmeden yaklaşık **50 dakika** sonra gerçekleştirilen ilk havuz güncellemesinde **310 yeni tekil oltalama URL'si** yakalandı (**42.461** → **42.771** ham tekil kayıt). Özellikle OpenPhish ücretsiz akışındaki tekil temiz kayıt sayısı tek güncelleme döngüsünde **298'den 595'e** (**297** yeni URL) yükselirken PhishTank tekil temiz kayıt sayısı **42.158'den 42.171'e** çıktı.
- Güncellenen havuz üzerinden `ml/collect_data.py` tekrar çalıştırıldığında elde edilen güncel sayılar:
  - **Net temiz oltalama (`label = 1`):** **42.766** (**42.171** PhishTank + **595** OpenPhish; **5** geçersiz kayıt elendi).
  - **Tranco çapraz kontrolü:** Oltalama listeleriyle çakışıp normal sınıftan çıkarılan alan adı sayısı **866'dan 869'a** yükseldi; geriye **999.131** temiz normal aday kaldı.
  - **Güncel 1:1 dengeli veri seti (`data/dataset_clean.csv`):** **85.532** URL (**42.766** `label=1` + **42.766** `label=0`), öneride hedeflenen 100.000 URL'nin **%85,53**'ü.
- **İP 2 Başarı Ölçütü Değerlendirmesi:** Kullanılabilir, temizlenmiş, kaynak/sınıf etiketli ve çapraz kontrolden geçmiş dengeli veri seti oluşturuldu; ~100.000 URL hedefine ulaşma oranı (**%85,53**) kaydedildi. İP 3 aşaması sürerken `ml/update_feeds.py` günde 1–2 kez çalıştırılarak veri seti 100.000 URL sınırına kadar büyütülebilecek yapıdadır.

---

## 3. İP 3 — URL Özelliklerinin Çıkarılması ve Modellerin Eğitilmesi (Tamamlandı — 11.12.2026)

### Kullanılan Veri Seti (Deney 1 — 11.12.2026)
- Otomatik görev (`ml/auto_update.bat`) ile büyüyen birikimli havuzdan üretilen `data/dataset_clean.csv`: **86.664** URL (**43.332** `label=1`: `42.437` PhishTank + `895` OpenPhish; **43.332** `label=0`: Tranco; `873` çakışan Tranco alan adı elendi; 100.000 hedefinin **%86,66**'sı).

### Özellik Çıkarma (`ml/features.py`)
- Yalnızca metinsel/sözlüksel **19 URL özelliği** (URL/hostname/yol uzunlukları, nokta ve tire sayıları, URL ve hostname rakam oranları, `@ _ ? = / % &` karakter sayıları, alt alan adı sayısı, IPv4/IPv6 tespiti, HTTPS bayrağı, 12 şüpheli anahtar kelime) dış ağ/WHOIS/HTML indirmesi olmadan **1,66 saniyede** çıkarıldı.
- **Eksiksiz özellik çıkarma oranı:** **%100,00** (İP 3 başarı ölçütü `≥ %95` sağlandı).
- Sondaki anlamsız `/` karakteri (`rstrip("/")`) normalize edilerek kök URL'lerde yapay uzunluk/slash farkı giderildi.

### Sızıntısız Veri Bölünmesi (`StratifiedGroupKFold`, `n_splits=5`)
- **Eğitim:** **69.331** kayıt (**%80,00**, oltalama oranı `%50,00`).
- **Test:** **17.333** kayıt (**%20,00**, oltalama oranı `%50,00`).
- **Eğitim ve test arasındaki ortak ana alan adı sayısı:** **0** (sıfır veri sızıntısı doğrulandı).

### Deney 1 Model Karşılaştırması (Ham Tranco Kök Alan Adları ile)

| Model | Eğitim Süresi | Doğruluk (Accuracy) | Kesinlik (Precision) | Duyarlılık (Recall) | Yanlış Pozitif (FPR) | F1-Skoru | Karışıklık Matrisi |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Random Forest** (`n_estimators=200`) | 0,59 sn | %99,16 | %99,87 | %98,44 | %0,13 | %99,15 | TN=8655, FP=11, FN=135, TP=8532 |
| **LightGBM** (`n_estimators=200, lr=0.05`) | 0,38 sn | %99,16 | %99,89 | %98,43 | %0,10 | **%99,16** | TN=8657, FP=9, FN=136, TP=8531 |

> [!WARNING]
> **Kritik Bilimsel Bulgu — Veri Seti Yanlılığı (Dataset Bias / Shortcut Learning):**
> Test kümesinde %99,16 F1-Skoru elde edilmesine karşın, canlı gerçek dünya URL doğrulamasında LightGBM modeli `https://wikipedia.org` (%1,0) ve `https://github.com` (%1,6) kök adreslerini **Yeşil (Düşük Risk)** olarak sınıflandırırken; `https://www.wikipedia.org/`, `https://tr.wikipedia.org/wiki/Oltalama` ve `https://github.com/MalikErdem/phishing-hover-guard` gibi gerçek normal web bağlantılarına **%100,0 Kırmızı (Yüksek Risk)** puanı vermiştir.
>
> - **Kök Neden Analizi:** Tranco listesi yalnızca çıplak kök alan adlarından oluştuğu için normal sınıfta (`label=0`) `yol_uzunluk > 0` oranı **%0,0**, `alt_alan_adi_sayisi > 0` (`www.` dahil) oranı **%0,0** ve `https_mi` oranı **%100,0** olmuştur. Buna karşılık oltalama sınıfında (`label=1`) `yol_uzunluk > 0` oranı **%75,0**, `alt_alan_adi_sayisi > 0` oranı **%64,9**'dur. Model gerçek oltalama örüntülerini öğrenmek yerine *"herhangi bir sayfa yolu veya alt alan adı içeren URL = oltalama"* kısayolunu ezberlemiştir.
> - **Ek Kontrol Deneyi:** Yol ve alt alan adı özellikleri dışlanıp yalnızca kayıtlı kök alan adı (domain-only) özellikleriyle LightGBM eğitildiğinde F1-Skoru **%24,38**'e (`Kesinlik %47,92`, `Duyarlılık %16,35`) düşmüştür; bu da güncel oltalama sinyallerinin büyük ölçüde alt alan adı ve yol yapısında taşındığını göstermektedir.
> - **Alınan Önlem (Öneri Bölüm 3.2 — B Planı):** Veri kalitesi yeniden ele alınarak **Deney 2**'ye geçilmiştir. Normal sınıf (`label=0`) yine temiz Tranco alan adlarına dayandırılmış, ancak bu alan adlarına ait gerçek tam web URL'leri (sayfa içeriği indirilmeden Common Crawl CDX URL indeksinden elde edilerek ve PhishTank/OpenPhish ile çapraz kontrolden geçirilerek) kullanılmıştır.

### Deney 2 — Yanlılığı Giderilmiş Gerçek Tam Web URL'leri ve Geliştirilmiş Sözlüksel Özellikler (11.12.2026)

- **Veri Seti Kurgusu (`ml/fetch_tranco_urls.py` + `ml/collect_data.py`):**
  - Common Crawl açık web dizininden (`CC-MAIN-2026-47`) HTML indirilmeden yalnızca temiz Tranco alan adlarına ait (`status=200`, `text/html`, alan adı başına en fazla 8 URL) **15.350** gerçek tam sayfa URL'si (**2.096** tekil alan adı) toplandı.
  - Doğal web ve oltalama yol dağılımını (~%75 alt sayfa / ~%25 ana sayfa) dengeli biçimde temsil etmek üzere farklı temiz Tranco alan adlarından **5.116** ana sayfa (`https://alanadi`) eklendi (**20.466** normal aday).
  - Birikimli oltalama havuzundan (`43.332` temiz kayıt) sabit tohumla (`random_state=42`) **20.466** oltalama kaydı (**20.031** PhishTank + **435** OpenPhish) seçilerek toplam **40.932** URL'lik 1:1 dengeli veri seti oluşturuldu.
- **Geliştirilmiş Sözlüksel Özellik Seti (`ml/features.py` — 41 Özellik):**
  - HTML/WHOIS kullanılmadan `www.` öneki şüpheli alt alan adı sayısından ayrıştırıldı (`www_var_mi` ayrı sütun); URL, sunucu adı, kök alan adı ve yol için **Shannon Entropisi**, sesli harf oranı, harf-rakam geçiş sayısı, kelime parçası (token) uzunlukları, yol derinliği, alt alan adı tire sayısı, yaygın TLD ve punycode (`xn--`) göstergeleri eklendi.
  - **40.932** kaydın tamamı için **2,07 saniyede %100,00** eksiksiz özellik tablosu üretildi.
- **Sızıntısız Veri Bölünmesi (`StratifiedGroupKFold`, `n_splits=5`):**
  - **Eğitim:** **32.745** kayıt (**%80,00**, oltalama oranı `%50,00`).
  - **Test:** **8.187** kayıt (**%20,00**, oltalama oranı `%49,99`).
  - **Ortak ana alan adı sayısı:** **0** (sıfır veri sızıntısı).

#### Deney 2 Model Karşılaştırması (Test Kümesi)

| Model | Eğitim Süresi | Doğruluk (Accuracy) | Kesinlik (Precision) | Duyarlılık (Recall) | Yanlış Pozitif (FPR) | F1-Skoru | Karışıklık Matrisi |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Random Forest** (`n_estimators=200`) | 0,56 sn | **%86,54** | %94,26 | **%77,82** | %4,74 | **%85,25** | TN=3900, FP=194, FN=908, TP=3185 |
| **LightGBM** (`n_estimators=200, lr=0.05`) | 0,36 sn | %86,27 | **%94,30** | %77,20 | **%4,67** | %84,90 | TN=3903, FP=191, FN=933, TP=3160 |

- **Seçilen Model:** F1-Skoru üstünlüğüyle (`%85,25` vs `%84,90`) **Random Forest** seçilerek `ml/best_model.joblib` olarak kaydedildi.
- **En Önemli 8 Özellik (Random Forest):** `domain_uzunluk (0,0940)`, `alt_alan_adi_sayisi (0,0921)`, `hostname_uzunluk (0,0762)`, `domain_entropi (0,0602)`, `host_entropi (0,0572)`, `url_entropi (0,0468)`, `yol_uzunluk (0,0456)`, `url_uzunluk (0,0435)`. Tek bir yapay özelliğin baskınlığı tamamen kalkmış; alan adı/yol uzunlukları ile karakter entropisi dengeli biçimde öğrenilmiştir.

#### Deney 2 Canlı Gerçek Dünya URL Doğrulaması

| Örnek URL | Risk Puanı | Risk Seviyesi / Rozet | Değerlendirme |
| :--- | ---: | :--- | :--- |
| `https://www.wikipedia.org/` | %1,5 | 🟢 Yeşil (Düşük Risk, 0–19) | Doğru (Deney 1'de %100 Kırmızıydı) |
| `https://tr.wikipedia.org/wiki/Oltalama` | %12,5 | 🟢 Yeşil (Düşük Risk, 0–19) | Doğru (Deney 1'de %100 Kırmızıydı) |
| `https://github.com/MalikErdem/phishing-hover-guard` | %5,0 | 🟢 Yeşil (Düşük Risk, 0–19) | Doğru (Deney 1'de %100 Kırmızıydı) |
| `https://secure-account-update.example.org/signin?user=test&token=123` | %62,5 | 🟡 Sarı (Orta Risk, 20–64) | Doğru (şüpheli alt alan adı ve sorgu) |
| `https://example.com@paypal-giris.example.net/verify` | %72,5 | 🔴 Kırmızı (Yüksek Risk, 65–100) | Doğru (`@` yönlendirmesi + şüpheli ifade) |
| `http://192.168.1.10/login.php` | %89,5 | 🔴 Kırmızı (Yüksek Risk, 65–100) | Doğru (IP adresi + HTTP + `login`) |

> [!TIP]
> **Bilimsel Değerlendirme (Deney 1 vs Deney 2):**
> Deney 1'de literatürde sık rastlanan çıplak kök-alan-adı kurgusuyla **%99,16** F1-Skoruna ulaşılmış ancak bunun gerçek web bağlantılarında kısayol öğrenmesi (yüksek yanlış pozitif) yarattığı deneysel olarak kanıtlanmıştır. Deney 2'de bu yanlılık giderildiğinde, modelin eğitimde hiç görmediği alan adları üzerinde **%94,26 Kesinlik**, **%4,74 Yanlış Pozitif Oranı** ve **%85,25 F1-Skoru** elde edilmiştir.

### Deney 3 — Sızıntısız Hata Analizi, Hiperparametre Optimizasyonu ve Risk Eşikleri Doğrulaması (11.12.2026)

- **Sızıntısız Hata Analizi (`ml/error_analysis.py`):**
  - Nihai %20 test kümesine hiç bakılmadan yalnızca %80 eğitim kümesinin kendi içindeki doğrulama (`validation`, `6.549` kayıt) ayrımında hatalar incelendi (`FN=388`, `FP=153`).
  - Dört somut örüntü tespit edilerek düzeltildi:
    1. **Sondaki `/` kaynaklı gizli kopyalar:** Tekrar silme öncesine `rstrip("/")` eklenerek oltalama havuzundaki **245** ve normal havuzdaki **12** gizli kopya temizlendi (**40.900** tekil dengeli URL: `20.450` `label=1` + `20.450` `label=0`).
    2. **Form ve QR yönlendirme servisleri (`jotform.com`, `flowcode.com` vb.):** Alan adı ezberlemeden salt rakamdan oluşan yol bölümlerini yakalayan `salt_rakam_yol_mi` özelliği ile form/ödeme şüpheli kelimeleri eklendi.
    3. **Anlamsız sessiz harf yığını alan adları (`bdscdr.com` vb.):** Alan adındaki en uzun ardışık sessiz harf dizisini ölçen `ardisik_unsuz_max` özelliği eklendi.
    4. **Yasal sipariş/API bağlantılarındaki standart UUID yapısı:** `8-4-4-4-12` onaltılık standart yazılım kimliklerini rastgele oltalama dizilerinden ayıran `uuid_var_mi` özelliği eklendi (**toplam 44 sözlüksel özellik**, `2,22 sn`, `%100,00` eksiksiz).
- **Eğitim Kümesi İçi Hiperparametre Optimizasyonu (`RandomizedSearchCV`, 3-katlı `StratifiedGroupKFold`):**
  - Eğitim: **32.720** kayıt (`%80,00`), Test: **8.180** kayıt (`%20,00`), ortak ana alan adı: **0**.

#### Deney 3 (Nihai) Model Karşılaştırması — Test Kümesi

| Model | En İyi Hiperparametreler | Süre | Doğruluk | Kesinlik | Duyarlılık | FPR | ROC-AUC | F1-Skoru | Karışıklık Matrisi |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Random Forest** | `n_estimators=200, max_depth=40, max_features='log2', min_samples_leaf=1` | 11,93 sn | %83,77 | %94,46 | %71,74 | %4,21 | %93,85 | %81,55 | TN=3918, FP=172, FN=1156, TP=2934 |
| **LightGBM** | `n_estimators=350, num_leaves=63, lr=0.03, min_child_samples=10, colsample_bytree=0.8, subsample=1.0` | 11,02 sn | **%87,48** | **%95,79** | **%78,41** | **%3,45** | **%94,25** | **%86,23** | TN=3949, FP=141, FN=883, TP=3207 |

- **Nihai Seçilen Model:** Tüm metriklerde üstünlük sağlayan ve diskte/bellekte Random Forest'tan **23 kat daha hafif** olan (`2,4 MB` vs `56,2 MB`) **LightGBM** modeli `ml/best_model.joblib` olarak kaydedildi.

#### Üç Kademeli Risk Eşikleri Doğrulaması (Öneri Bölüm 1.2 — Hedef 5)

| Görsel Rozet / Eşik | Test Kümesindeki Bağlantı Sayısı | Bölgedeki Gerçek Oltalama Oranı | Yorum |
| :--- | ---: | ---: | :--- |
| 🟢 **Yeşil (`0–19` Düşük Risk)** | 4.297 | **%15,22** | Bağlantıların %84,78'i gerçekten normaldir. |
| 🟡 **Sarı (`20–64` Orta Risk)** | 958 | **%61,69** | Belirsiz/şüpheli gri bölge; kullanıcıya dikkat uyarısı verir. |
| 🔴 **Kırmızı (`65–100` Yüksek Risk)** | 2.925 | **%97,26** | Kırmızı tehlike uyarısı verilen bağlantıların %97,26'sı gerçekten oltalamadır. |

- **Canlı Örnek URL Kontrolü (Deney 3 — LightGBM):**
  - `https://www.wikipedia.org/` → `%2,7` (🟢 Yeşil)
  - `https://tr.wikipedia.org/wiki/Oltalama` → `%14,3` (🟢 Yeşil)
  - `https://github.com/MalikErdem/phishing-hover-guard` → `%6,0` (🟢 Yeşil)
  - `https://secure-account-update.example.org/signin?user=test&token=123` → `%50,3` (🟡 Sarı)
  - `https://example.com@paypal-giris.example.net/verify` → `%98,3` (🔴 Kırmızı)
  - `http://192.168.1.10/login.php` → `%99,5` (🔴 Kırmızı)

#### Deney 3 Performans Görselleri (`ml/plot_results.py`)

- **ROC Eğrisi Karşılaştırması (`Random Forest %93,85` vs `LightGBM %94,25`):**
  ![ROC Eğrisi Karşılaştırması](figures/roc_karsilastirma.png)
- **LightGBM Test Kümesi Karışıklık Matrisi (`TN=3949, FP=141, FN=883, TP=3207`):**
  ![LightGBM Karışıklık Matrisi](figures/karisiklik_matrisi.png)
- **En Etkili 12 Sözlüksel URL Özelliği:**
  ![En Etkili 12 URL Özelliği](figures/ozellik_onemleri.png)

---

## 4. İP 4 — Analiz Servisi ve Tarayıcı Uzantısı Entegrasyonu (Tamamlandı — 11.12.2026)

### Mimari ve Geliştirilen Bileşenler
- **FastAPI Analiz Servisi (`backend/main.py`):**
  - `lifespan` yöneticisiyle `ml/best_model.joblib` (`LightGBM`, `2,4 MB`) servis başlangıcında belleğe bir kez yüklenerek her istekte disk okuma maliyeti ortadan kaldırıldı.
  - Ortak özellik çıkarma modülü (`ml/features.py`) doğrudan içe aktarılarak eğitim ve canlı tahmin arasında %100 özellik tutarlılığı sağlandı.
  - `POST /predict` uç noktası Pydantic doğrulamasıyla JSON formatında URL alıp `risk_score` (`0–100`), `risk_level` (`low`/`medium`/`high`), `color` (`green`/`yellow`/`red`), Türkçe etiket ve `latency_ms` değerlerini döndürecek şekilde yapılandırıldı.
- **Google Chrome Manifest V3 Uzantısı (`extension/` — Sürüm `0.2.0`):**
  - Katı İçerik Güvenlik Politikası (CSP) ve karma içerik (Mixed Content) kısıtlamaları bulunan sitelerde (`https://` → `http://127.0.0.1:8000`) kesintisiz çalışması için `extension/background.js` arka plan servis işçisi eklendi.
  - İki katmanlı `Map` önbellekleme (sekme içi `content.js` + sekmeler arası `background.js`) ve `500 ms` fare bekleme (önbellekteki bağlantılar için `150 ms`) uygulandı.
  - `extension/style.css` ile `pointer-events: none` ve ekran kenarı taşma korumalı (`rozetKonumlandir`) canlı 🟢 Yeşil / 🟡 Sarı / 🔴 Kırmızı durum rozeti tasarlandı.

### Deneysel Doğrulama ([ip4_test_sonuclari.md](ip4_test_sonuclari.md))
- **25 farklı bağlantı** (`15` canlı `tr.wikipedia.org` bağlantısı + `10` yapısal `test_links.html` bağlantısı) üzerinde hem FastAPI servisi hem Chrome görsel rozeti doğrulandı (**İP 4 başarı ölçütü olan `≥ 20` bağlantı sağlandı**).
- **Yanıt Süresi Ölçümleri:** En düşük **1,90 ms**, en yüksek **6,10 ms**, ortalama **3,73 ms** (önerideki birkaç saniye altı yanıt hedefinden yüzlerce kat hızlı).
- **Görsel Rozet Dağılımı:** **18** 🟢 Yeşil (normal Vikipedi, GitHub, Gmail, SVG bağlantıları), **3** 🟡 Sarı (çoklu alt alan adlı veya yoğun UTF-8 yüzde kodlamalı bağlantılar) ve **4** 🔴 Kırmızı (`IPv4 + login` `%99,55`, `IPv6 + bank` `%98,58`, `@ yönlendirmesi + verify` `%98,28`, `şüpheli alt alan adı + signin` `%78,39`).
- **Önbellek Doğrulaması:** Tekrar üzerine gelinen **6** farklı bağlantıda (`7` tekrar olayında) FastAPI servisine hiçbir ağ isteği gönderilmeden sonuç doğrudan yerel önbellekten (`[Phishing Guard | ÖNBELLEK]`) gösterildi.
- **Özgün Türkçe Web Gözlemi:** Canlı Vikipedi testinde çok sayıda Türkçe karakter içeren uzun başlıklarda (`Tanr%C4%B1m,_Bu_%C3%96l%C3%BCmc%C3%BCl_A%C5%9Fktan_Kurtulmama_Yard%C4%B1m_Et`) tarayıcının otomatik UTF-8 yüzde kodlaması (`%C4%B1`, `%C3%96`, `%C3%BC`, `%C5%9F` → `14` adet `%` ve onaltılık geçiş) nedeniyle risk puanının `%37,45` (🟡 Sarı) seviyesine yükseldiği, ancak yanlış 🔴 Kırmızı alarma düşmediği gözlemlendi. Bu bulgu, İngilizce dışı URL'lerde sözlüksel analiz yapılırken UTF-8 yüzde kodlamasının etkisini gösteren özgün bir tartışma noktası olarak kaydedildi.

---

## 5. İP 5 — Büyütülmüş Model (Deney 4), Uçtan Uca Test ve Değerlendirme (Tamamlandı — 21.12.2026)

### Deney 4 — Genişletilmiş Veri Seti (`55.380` URL) ile Modelin Güçlendirilmesi
- Common Crawl (`CC-MAIN-2026-51`) üzerinden **20.768** gerçek tam sayfa URL'si (`2.779` tekil alan adı) + **6.922** Tranco ana sayfası = **27.690** normal URL ile birikimli oltalama havuzundan (`41.296` temiz kayıt; `833` çakışan bulut/CDN alan adı ayıklandı) **27.690** oltalama URL'si birleştirilerek **55.380** kayıtlık 1:1 dengeli veri seti oluşturuldu.
- **Sızıntısız Veri Bölünmesi (`StratifiedGroupKFold`, `n_splits=5`):** Eğitim **44.304** (`%80`), Test **11.076** (`%20`), ortak ana alan adı: **0**.
- **Özellik Çıkarma (`44` sözlüksel özellik):** `4,31 sn`, **%100,00** eksiksiz.

| Model (Deney 4 — 11.076 Test URL'si) | Eğitim Süresi | Doğruluk | Kesinlik | Duyarlılık | FPR | ROC-AUC | F1-Skoru | Karışıklık Matrisi |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Random Forest** (`n_estimators=350, max_depth=25`) | 30,33 sn | %87,24 | **%94,65** | %78,95 | **%4,46** | %94,24 | %86,09 | TN=5291, FP=247, FN=1166, TP=4372 |
| **LightGBM** (`n_estimators=350, num_leaves=31, lr=0.08`) | 28,04 sn | **%87,32** | %93,59 | **%80,14** | %5,49 | **%94,93** | **%86,34** | TN=5234, FP=304, FN=1100, TP=4438 |

- **Üç Kademeli Risk Eşikleri Doğrulaması (`11.076` test URL'si):**
  - 🟢 **Yeşil (`0–19`):** `5.712` bağlantı → gerçek oltalama oranı **%13,99** (%86,01 normal).
  - 🟡 **Sarı (`20–64`):** `851` bağlantı → gerçek oltalama oranı **%51,47** (belirsiz gri bölge).
  - 🔴 **Kırmızı (`65–100`):** `4.513` bağlantı → gerçek oltalama oranı **%95,30**.
- Tüm performans görselleri (`docs/figures/roc_karsilastirma.png`, `karisiklik_matrisi.png`, `ozellik_onemleri.png`) Deney 4 sonuçlarıyla güncellendi.

### Uçtan Uca Değerlendirme ([ip5_test_sonuclari.md](ip5_test_sonuclari.md) — `backend/run_ip5_eval.py`)
- Eğitimde hiç görülmemiş `%20` test kümesinden rastgele seçilen **200 URL** (`100` normal + `100` oltalama, sıfır alan adı kesişimi) ve **12** gerçek dünya yapısal güvenlik senaryosu = **212 URL** gerçek FastAPI `POST /predict` servisi üzerinden uçtan uca test edildi (**İP 5 başarı ölçütü `≥ 100` URL fazlasıyla sağlandı**).
- Adil sıfır-gün (zero-day) genelleme ölçümü için yerel kara liste eşleşmesi test sırasında bilinçli olarak devre dışı bırakıldı:
  - **Saf LightGBM (`44` özellik):** Doğruluk **%88,50**, Kesinlik **%93,26**, Duyarlılık **%83,00**, FPR **%6,00**, ROC-AUC **%95,14**, F1-Skoru **%87,83** (`TN=94, FP=6, FN=17, TP=83`).
  - **Hibrit Motor (LightGBM + Faz 1/2 kuralları, kara liste kapalı):** Doğruluk **%88,00**, Kesinlik **%92,22**, Duyarlılık **%83,00**, FPR **%7,00**, ROC-AUC **%94,56**, F1-Skoru **%87,37** (`TN=93, FP=7, FN=17, TP=83`).
  - **Yanıt Süresi Ölçümü (200 istek):** Ortalama **22,07 ms** (en düşük `17,75 ms`, p95 `28,92 ms`, en yüksek `42,59 ms`) — önerideki `< 1.000 ms` hedefinin yaklaşık **45 kat altında**.
  - **Ek 12 Yapısal Güvenlik Senaryosu:** **12/12 başarılı** (resmi e-Devlet, Türkçe UTF-8 Vikipedi, `CreateAccount`, e-Devlet/Ziraat/PayPal taklitleri, IPv4/IPv6, `@` yönlendirmesi, `.pdf.exe` çift uzantı, `.apk` indirme).
- **Özgün Hata Analizi Bulgusu:** İP 5 FN incelemesinde `sites.google.com/view/...` gibi kullanıcı-içeriği (UGC) barındıran paylaşımlı bulut alt alan adlarının "resmi alan adı" indirimi almaması gerektiği deneysel olarak doğrulandı; kural güncellendiğinde hibrit ROC-AUC **%89,26'dan %94,56'ya** yükseldi.

### Proje Kapsamı Ötesi Gerçek Dünya Genişletmesi (`v0.4.0` — Hibrit Prototip)
- Onaylanan 2209-A çekirdeği bozulmadan korunarak, sistemi gerçek kullanıma yaklaştıran hibrit güvenlik katmanları eklendi: SQLite tabanlı **41.597 kayıtlı** yerel tehdit veritabanı, Türkiye + Global 35+ kurum/marka taklidi (typosquatting) motoru, SSRF korumalı kısaltılmış link çözücü, sıfır-path DNS + SSL/TLS sertifika + RDAP domain yaşı kontrolü, çift uzantılı/zararlı dosya indirme koruması, isteğe bağlı JS çalıştırmayan derin sayfa/form tarayıcısı (`POST /deep-scan`), Popup kontrol paneli, yüksek risk tıklama kalkanı ve opsiyonel Google Safe Browsing / VirusTotal API bağlantısı.

---

## 6. Sınırlılıklar, Gelecek Çalışmalar ve Sonuç Raporu

- **Nihai Rapor:** Tüm 5 iş paketinin bütünleştirilmiş akademik metni [TUBITAK_2209A_Sonuc_Raporu.md](TUBITAK_2209A_Sonuc_Raporu.md) dosyasında hazırlanmıştır.
- **Mevcut Kapsam Sınırı:** Sıfır temaslı salt sözlüksel ML katmanı, ele geçirilmiş yasal siteler veya `sites.google.com` gibi bulut hizmetleri altında barındırılan masum görünümlü oltalama sayfalarında doğal bir tavanla karşılaşmaktadır (FN örneklerinin ana kaynağı).
- **Geliştirilen Hibrit Çözüm ve v2 Hedefi:** `v0.4.0` ile ilk adımı atılan çok katmanlı mimari (yerel tehdit DB + RDAP + sıfır-path TLS + isteğe bağlı HTML/form taraması), gelecekte Docker tabanlı merkezi bulut servisi ve izole headless-browser (Playwright) görsel/logo benzerlik analiziyle tam ölçekli bir tarayıcı güvenlik platformuna dönüştürülebilir.
