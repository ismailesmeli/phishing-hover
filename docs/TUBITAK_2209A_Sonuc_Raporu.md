# TÜBİTAK 2209-A ÜNİVERSİTE ÖĞRENCİLERİ ARAŞTIRMA PROJELERİ DESTEKLEME PROGRAMI
# SONUÇ RAPORU

---

## Proje Künyesi

- **Program:** TÜBİTAK 2209-A Üniversite Öğrencileri Araştırma Projeleri Destekleme Programı (2026 Yılı 1. Dönem)
- **Proje Başlığı:** Web Tarayıcılarında Tıklama Öncesi Oltalama Tehditlerinin Fare İmleci Etkileşimi ve Makine Öğrenmesiyle Tespiti
- **Araştırma Ekibi:** İsmail Eşmeli, Muhammed Malik Erdem
- **Akademik Danışman:** Habib Doğan
- **Rapor Tarihi:** 21.12.2026
- **Talep Edilen / Kullanılan Bütçe:** 0 TL (tamamen açık kaynaklı araçlar ve üniversite/kişisel donanım olanakları)

---

## Özet

Bu projede, web kullanıcılarının oltalama (phishing) bağlantılarına **tıklamadan önce** bilgilendirilmesini sağlayan, fare imleci etkileşimi (hover) ve makine öğrenmesi tabanlı bir Google Chrome uzantısı ve analiz servisi prototipi geliştirilmiştir. Geleneksel kara liste tabanlı koruma araçları yeni açılan oltalama adreslerini gecikmeli olarak tespit ederken, mevcut akademik çalışmaların büyük bölümü çevrimdışı veri setleriyle sınırlı kalmaktadır. Önerilen sistemde kullanıcı imleci bir bağlantının üzerinde `500 ms` (önbellekteki bağlantılarda `150 ms`) beklediğinde, hedef sayfanın içeriği indirilmeden (**sıfır temas**) yalnızca URL'nin sözlüksel (metinsel) yapısı analiz edilmekte ve kullanıcıya 🟢 Yeşil (`0–19`, Düşük Risk), 🟡 Sarı (`20–64`, Orta Risk) veya 🔴 Kırmızı (`65–100`, Yüksek Risk) durum rozeti gösterilmektedir.

Veri seti PhishTank (`41.227`), OpenPhish (`300`), Tranco (`1.000.000`) ve Common Crawl (`CC-MAIN-2026-51`) kaynaklarından derlenmiştir. Çalışma sırasında iki önemli metodolojik bulgu elde edilmiştir: (1) Tranco listesindeki `833–873` yüksek trafikli bulut/CDN alan adının (`google.com`, `amazonaws.com`, `sharepoint.com` vb.) oltalama kayıtlarıyla çakışarak etiket gürültüsü yarattığı tespit edilip çapraz kontrolle temizlenmiştir; (2) yalnızca çıplak kök alan adlarıyla eğitilen modellerin `%99,16` F1-Skoru vermesine rağmen canlı web URL'lerinde *"her yol veya alt alan adı içeren URL = oltalama"* kısayolunu (shortcut learning) ezberlediği deneysel olarak kanıtlanmış, normal sınıf Common Crawl tam web URL'leriyle yeniden kurgulanarak bu yanlılık giderilmiştir.

Nihai aşamada **55.380** dengeli URL (`27.690` normal + `27.690` oltalama) üzerinde **44 sözlüksel özellik** çıkarılmış ve alan adına göre sızıntısız `StratifiedGroupKFold` ayrımında (`0` ortak ana alan adı) Random Forest ve LightGBM karşılaştırılmıştır. **LightGBM** modeli `11.076` test URL'sinde **%87,32 Doğruluk**, **%93,59 Kesinlik**, **%80,14 Duyarlılık**, **%94,93 ROC-AUC** ve **%86,34 F1-Skoru** ile kazanan model olmuştur. FastAPI analiz servisi ve Chrome Manifest V3 uzantısı entegre edilerek eğitimde hiç görülmemiş **200 URL** (+ `12` yapısal senaryo = `212 URL`) üzerinde uçtan uca test yapılmış; saf LightGBM ile **%88,50 Doğruluk**, **%93,26 Kesinlik**, **%83,00 Duyarlılık**, **%95,14 ROC-AUC**, **%87,83 F1-Skoru** ve ortalama **22,07 ms** servis yanıt süresi elde edilmiştir. Projenin beş iş paketinin tamamı başarı ölçütlerini aşarak tamamlanmıştır.

**Anahtar Kelimeler:** Oltalama Tespiti, Tıklama Öncesi Güvenlik, Sözlüksel URL Analizi, LightGBM, Random Forest, Chrome Uzantısı, FastAPI.

---

## Abstract

In this project, a pre-click phishing detection prototype combining mouse-hover interaction and machine learning was developed as a Google Chrome extension and FastAPI analysis service. When a user hovers over a hyperlink for `500 ms` (`150 ms` for cached links), the system analyzes purely lexical URL features without fetching page content (zero-contact) and displays a three-tier visual risk badge: Green (`0–19`), Yellow (`20–64`), or Red (`65–100`). Using PhishTank, OpenPhish, Tranco, and Common Crawl (`CC-MAIN-2026-51`), we identified and mitigated both label noise from shared cloud/CDN domains and dataset shortcut learning caused by bare root domains. On a leak-free, domain-grouped (`StratifiedGroupKFold`, `0` overlapping root domains) balanced dataset of **55,380 URLs** with **44 lexical features**, **LightGBM** achieved **87.32% Accuracy**, **93.59% Precision**, **80.14% Recall**, **94.93% ROC-AUC**, and **86.34% F1-Score** (`11,076` unseen test URLs). In end-to-end FastAPI evaluation on **200 strictly unseen URLs** (plus `12` structural security scenarios), the system achieved **87.83% F1-Score** (**95.14% ROC-AUC**) with an average latency of **22.07 ms**, well below the `< 1,000 ms` target.

---

## 1. Giriş, Amaç ve Kapsam

Oltalama (phishing) saldırıları, kullanıcıları güvenilir kurumları taklit eden sahte bağlantılara yönlendirerek kimlik ve finansal bilgilerini ele geçirmeyi amaçlayan en yaygın siber tehditler arasındadır. Kara liste tabanlı geleneksel tarayıcı korumaları bilinen saldırıları engellemede etkili olsa da, ömrü yalnızca birkaç saat süren yeni (zero-day) oltalama adreslerinin listelere girmesi zaman almaktadır (Marchal vd., 2014; Althobaiti vd., 2021). Öte yandan literatürdeki URL tabanlı makine öğrenmesi çalışmalarının (Sahingoz vd., 2019; Rao ve Pais, 2019) büyük bölümü çevrimdışı veri setleriyle sınırlı kalmakta, son kullanıcının tarayıcı deneyimine doğrudan entegre edilmemektedir.

Bu projenin amacı;
1. Kullanıcının bağlantıya **tıklamasından önce** fare bekleme etkileşimiyle çalışan hafif bir Google Chrome Manifest V3 uzantısı geliştirmek,
2. Sayfa içeriğini indirmeden yalnızca URL'nin sözlüksel özelliklerinden yola çıkarak Random Forest ve LightGBM modellerini veri sızıntısız biçimde karşılaştırmak,
3. Kazanan modeli FastAPI tabanlı analiz servisine bağlayarak `< 1 saniye` hedefinin altında yanıt süresiyle üç kademeli görsel risk rozeti sunmak,
4. En az `100` URL üzerinde uçtan uca başarım, yanlış pozitif (FP), kaçırılan oltalama (FN) ve yanıt süresi ölçümlerini şeffaf biçimde raporlamaktır.

Sistem kesin bir güvenlik garantisi olarak değil, kullanıcının farkındalığını artıran bilimsel bir erken uyarı prototipi olarak konumlandırılmıştır.

---

## 2. Gereç ve Yöntem

### 2.1. Veri Kaynakları ve Temizleme Stratejisi
- **Oltalama Sınıfı (`label = 1`):** PhishTank doğrulanmış çevrim içi kayıtları (`online-valid.csv`) ve OpenPhish Community Feed (`feed.txt`) birikimli bir havuzda (`ml/update_feeds.py`) birleştirilmiştir. `urllib.parse.urlparse` ile `http`/`https` şema, boşluk ve boş `netloc` doğrulaması yapılmış; sondaki anlamsız `/` karakterleri normalize edilerek (`rstrip("/")`) gizli kopyalar ayıklanmıştır.
- **Normal Sınıf Adayları (`label = 0`) ve Etiket Gürültüsü Temizliği:** Tranco `top-1m.csv` listesi doğrudan "kesin güvenli" kabul edilmemiş; `urlparse` ve `tldextract` ile çıkarılan oltalama alan adlarıyla çapraz kontrol edilmiştir. Çakışan `833–873` alan adının üst sıralarında `google.com`, `amazonaws.com`, `googleapis.com`, `cloudfront.net`, `sharepoint.com`, `office.com` gibi saldırganlarca sıkça kötüye kullanılan bulut/CDN servislerinin yer aldığı tespit edilerek normal aday havuzundan çıkarılmıştır.
- **Veri Seti Yanlılığının (Shortcut Learning) Giderilmesi:** Başlangıç deneyinde (Deney 1) yalnızca çıplak Tranco kök alan adları (`https://alanadi`) kullanıldığında normal sınıfta yol uzunluğu ve alt alan adı oranının `%0,0` kaldığı, bunun da gerçek web bağlantılarında aşırı yanlış pozitif ürettiği kanıtlanmıştır. Bu yanlılığı gidermek amacıyla `ml/fetch_tranco_urls.py` ile Common Crawl açık web dizininden (`CC-MAIN-2026-47` ve nihai aşamada `CC-MAIN-2026-51`) HTML indirilmeden yalnızca temiz Tranco alan adlarına ait (`HTTP 200`, `text/html`, alan adı başına en fazla `8` URL) gerçek tam sayfa URL'leri çekilmiş ve `~%75 tam sayfa / ~%25 ana sayfa` doğal oranıyla dengelenmiştir.

### 2.2. Özellik Mühendisliği (`ml/features.py`)
Araştırma önerisinde başlangıç olarak öngörülen 5 temel URL özelliği (uzunluk, alt alan adı sayısı, özel karakter, rakam oranı, IP kullanımı), sıfır temas ve milisaniye altı hız ilkesi korunarak deneysel hata analizleri sonucunda **44 sözlüksel özelliğe** genişletilmiştir:
- **Uzunluk ve Yapı (6):** URL, hostname (`www.` arındırılmış), kök alan adı, yol, sorgu ve TLD uzunlukları.
- **Alan Adı, Alt Alan Adı ve Kimlik (6):** Yaygın 46 TLD göstergesi, `www.` ayrıştırması, alt alan adı sayısı ve tire sayısı, Punycode (`xn--`), doğrudan IPv4/IPv6 tespiti.
- **Yol ve Token Yapısı (6):** Yol derinliği, çift slash (`//`), salt rakamdan oluşan yol parçası (form/QR yönlendirmeleri için), standart `8-4-4-4-12` UUID göstergesi (yasal API/sipariş URL'lerini ayırmak için), en uzun ve ortalama token uzunluğu.
- **Sembol Sayımları (13):** `.`, `-`, `@`, `_`, `?`, `=`, `/`, `%`, `&` ve toplam özel karakter sayıları.
- **Rakam, Düzensizlik ve Shannon Entropisi (11):** Rakam sayısı/oranları, en uzun ardışık rakam ve ardışık ünsüz dizisi (anlamsız alan adları için), harf-rakam geçiş sıklığı, sesli harf oranı ve URL/host/domain/yol Shannon entropileri.
- **Protokol ve Şüpheli Kelimeler (2):** HTTPS göstergesi ve 18 kimlik/ödeme anahtar kelimesi sayımı.

### 2.3. Sızıntısız Veri Bölünmesi ve Model Karşılaştırması (`ml/train.py`)
Aynı alan adına ait farklı URL'lerin hem eğitim hem test kümesine düşerek başarımı yapay olarak yükseltmesini engellemek için klasik rastgele bölme yerine alan adına göre gruplu **`StratifiedGroupKFold(n_splits=5)`** kullanılmıştır (`%80` eğitim / `%20` test, ortak ana alan adı = **`0`**). Hata analizi (`ml/error_analysis.py`) ve hiperparametre optimizasyonu (`RandomizedSearchCV`, 3-katlı iç `StratifiedGroupKFold`) yalnızca eğitim kümesi içinde yürütülmüş, test kümesine model seçimine kadar dokunulmamıştır.

### 2.4. Sistem Mimarisi (FastAPI + Chrome Manifest V3)
- **Analiz Servisi (`backend/main.py`):** FastAPI `lifespan` yöneticisi ile `ml/best_model.joblib` açılışta RAM'e bir kez yüklenir. `POST /predict` uç noktası ortak `ml/features.py` modülünü kullanarak `risk_score` (`0–100`), üç kademeli renk (`green`/`yellow`/`red`), Türkçe etiket ve `latency_ms` döndürür.
- **Chrome Uzantısı (`extension/`):** `content.js` üzerinde fare bekleme (`500 ms`, önbellekte `150 ms`), metin düğümü/SVG/iç içe HTML güvenliği ve ekran taşma korumalı rozet uygulanmıştır. Katı İçerik Güvenlik Politikası (CSP) ve karma içerik (`https://` → `http://127.0.0.1:8000`) engellerini aşmak için ağ istekleri `background.js` servis işçisine taşınmış ve iki katmanlı `Map` önbellekleme kurulmuştur.

---

## 3. Bulgular ve Tartışma

### 3.1. İP 1 — Temel Tarayıcı Uzantısı Doğrulaması (`docs/ip1_test_sonuclari.md`)
`extension/test/test_links.html` üzerinde hazırlanan **15 bağlantı senaryosunda** kapsam içindeki **10/10** farklı `http`/`https` bağlantısı (iç içe `span`/`b` ve SVG bağlantıları dahil) doğru algılanmış, kapsam dışı 4 bağlantı (`sayfa2.html`, `mailto:`, `javascript:void(0)`, `href`siz `<a>`) yok sayılmıştır. `about:srcdoc` gömülü çerçevesinin Chrome `<all_urls>` izin deseniyle eşleşmemesi teknik sınırlılık olarak kaydedilmiştir.

### 3.2. İP 2 & İP 3 — Deneysel İterasyonlar (Deney 1 → Deney 4)

Projede yalnızca tek bir eğitim çalıştırmak yerine, gerçek dünya hataları gözlemlenerek dört aşamalı bilimsel iyileştirme yürütülmüştür:

| Deney | Veri Seti Kurgusu | Toplam URL (Test) | Özellik | Kazanan Model | Doğruluk | Kesinlik | Duyarlılık | FPR | ROC-AUC | F1-Skoru | Temel Bulgu |
| :--- | :--- | ---: | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Deney 1** | Ham Tranco kök alan adları | 86.664 (17.333) | 19 | LightGBM | %99,16 | %99,89 | %98,43 | %0,10 | — | %99,16 | **Shortcut Learning:** Canlı normal alt sayfalarda `%100` yanlış Kırmızı! |
| **Deney 2** | Common Crawl tam URL + Tranco | 40.932 (8.187) | 41 | Random Forest | %86,54 | %94,26 | %77,82 | %4,74 | — | %85,25 | Yanlılık giderildi; canlı Vikipedi/GitHub linkleri 🟢 Yeşil oldu. |
| **Deney 3** | Hata analizi + Hiperparametre opt. | 40.900 (8.180) | 44 | LightGBM | %87,48 | %95,79 | %78,41 | %3,45 | %94,25 | %86,23 | LightGBM RF'den **23 kat hafif** (`2,4 MB`) ve tüm metriklerde üstün. |
| **Deney 4 (Nihai)** | Genişletilmiş Common Crawl (`CC-MAIN-2026-51`) | **55.380 (11.076)** | **44** | **LightGBM** | **%87,32** | **%93,59** | **%80,14** | **%5,49** | **%94,93** | **%86,34** | **En yüksek F1 (`%86,34`), Recall (`%80,14`) ve ROC-AUC (`%94,93`).** |

#### Nihai (Deney 4) Model Karşılaştırması — `11.076` Görülmemiş Test URL'si (`0` Ortak Alan Adı)

| Model | Optimizasyon + Eğitim | Doğruluk | Kesinlik | Duyarlılık | FPR | ROC-AUC | F1-Skoru | Karışıklık Matrisi |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Random Forest** (`n_estimators=350, max_depth=25`) | 30,33 sn | %87,24 | **%94,65** | %78,95 | **%4,46** | %94,24 | %86,09 | TN=5291, FP=247, FN=1166, TP=4372 |
| **LightGBM** (`n_estimators=350, num_leaves=31, lr=0.08`) | 28,04 sn | **%87,32** | %93,59 | **%80,14** | %5,49 | **%94,93** | **%86,34** | TN=5234, FP=304, FN=1100, TP=4438 |

#### Üç Kademeli Risk Rozeti Doğrulaması (Deney 4 — `11.076` Test URL'si)

| Görsel Rozet / Eşik | Test Kümesi Adet | Gerçek Oltalama Oranı | Değerlendirme |
| :--- | ---: | ---: | :--- |
| 🟢 **Yeşil (`0–19` Düşük Risk)** | 5.712 | **%13,99** | Bağlantıların `%86,01`'i gerçekten normaldir. |
| 🟡 **Sarı (`20–64` Orta Risk)** | 851 | **%51,47** | Belirsiz/şüpheli gri bölge; kullanıcıya dikkat uyarısı verir. |
| 🔴 **Kırmızı (`65–100` Yüksek Risk)** | 4.513 | **%95,30** | Kırmızı uyarı verilen bağlantıların `%95,30`'u gerçekten oltalamadır. |

- **Performans Görselleri:**
  - ROC Karşılaştırması: [roc_karsilastirma.png](figures/roc_karsilastirma.png)
  - LightGBM Karışıklık Matrisi: [karisiklik_matrisi.png](figures/karisiklik_matrisi.png)
  - En Etkili 12 Sözlüksel URL Özelliği: [ozellik_onemleri.png](figures/ozellik_onemleri.png)

### 3.3. İP 4 — Canlı Tarayıcı Entegrasyon Doğrulaması (`docs/ip4_test_sonuclari.md`)
**25 farklı bağlantı** (`15` canlı `tr.wikipedia.org` + `10` yapısal test sayfası bağlantısı) üzerinde Chrome uzantısı ve FastAPI servisi birlikte doğrulanmıştır:
- **Servis yanıt süresi:** En düşük `1,90 ms`, en yüksek `6,10 ms`, ortalama **`3,73 ms`**.
- **Önbellek doğrulaması:** Tekrar üzerine gelinen `6` farklı bağlantıda (`7` olayda) servise ağ isteği gitmeden yerel önbellekten anlık yanıt verilmiştir.
- **Türkçe Web Gözlemi:** Uzun Türkçe Vikipedi başlıklarında tarayıcının otomatik UTF-8 yüzde kodlamasının (`%C4%B1`, `%C5%9F` vb.) `yuzde_sayisi` ve `harf_rakam_gecis` özelliklerini artırarak puanı Sarı'ya (`%37,45`) çektiği gözlemlenmiş ve bu gözlem sonraki aşamada UTF-8 düzeltmesiyle çözülmüştür.

### 3.4. İP 5 — 200 URL'lik Sızıntısız Uçtan Uca Değerlendirme (`docs/ip5_test_sonuclari.md`)
Eğitim kümesiyle **0 ortak ana alan adına** sahip `%20` test kümesinden seçilen **200 görülmemiş URL** (`100` normal + `100` oltalama) ve **12** yapısal güvenlik senaryosu = **212 URL**, gerçek FastAPI `POST /predict` uç noktasından geçirilmiştir (adil sıfır-gün ölçümü için yerel kara liste devre dışı bırakılmıştır):

| Katman (200 Görülmemiş URL) | Doğruluk | Kesinlik | Duyarlılık | FPR | ROC-AUC | F1-Skoru | Karışıklık Matrisi |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Saf LightGBM (44 Özellik)** | **%88,50** | **%93,26** | **%83,00** | **%6,00** | **%95,14** | **%87,83** | TN=94, FP=6, FN=17, TP=83 |
| **Hibrit Motor (Kara Liste Kapalı)** | **%88,00** | **%92,22** | **%83,00** | **%7,00** | **%94,56** | **%87,37** | TN=93, FP=7, FN=17, TP=83 |

- **Yanıt Süresi (200 istek):** Ortalama **`22,07 ms`** (en düşük `17,75 ms`, medyan `20,66 ms`, p95 `28,92 ms`, en yüksek `42,59 ms`; HTTP dahil uçtan uca ortalama `24,67 ms`).
- **Hata Analizi (FP & FN):**
  - Kaçırılan oltalama örneklerinin (`FN = 17/100`) büyük bölümü `sites.google.com/view/...` gibi meşru bulut servislerinin kullanıcı-içeriği (UGC) alt alan adlarında barındırılan URL'lerden oluşmuştur. Bu bulgu, salt sözlüksel analizin teorik sınırını somut biçimde ortaya koymuştur.
  - Yanlış pozitifler (`FP = 6–7/100`) uzun JWT/token sorgulu veya alışılmadık TLD'li (`.cloud`, `.biz`, `.by`) meşru bağlantılardan kaynaklanmıştır.
- **Ek 12 Yapısal Güvenlik Senaryosu:** **12/12 başarılı** (resmi e-Devlet, Türkçe UTF-8 Vikipedi, `CreateAccount`, e-Devlet/Ziraat/PayPal taklitleri, IPv4/IPv6, `@` yönlendirmesi, `.pdf.exe` çift uzantı, `.apk`).

### 3.5. Proje Kapsamı Ötesi Hibrit Güvenlik Genişletmesi (`v0.4.0`)
2209-A'nın sıfır temaslı ML çekirdeği korunarak, gerçek kullanımda tespit edilen FN boşluklarını kapatmak üzere hibrit katmanlar da prototipe eklenmiştir: SQLite tabanlı **41.597 kayıtlı** yerel tehdit veritabanı, Türkiye + Global 35+ kurum/marka taklidi motoru, SSRF korumalı kısaltılmış link çözücü, sıfır-path DNS + SSL/TLS sertifika + RDAP domain yaşı kontrolü, tehlikeli/çift uzantılı dosya indirme koruması, isteğe bağlı JS çalıştırmayan derin sayfa/form tarayıcısı (`POST /deep-scan`), Popup kontrol paneli ve yüksek risk tıklama kalkanı.

---

## 4. İş Paketleri Başarı Ölçütleri Değerlendirmesi

| İş Paketi | Ağırlık | Başarı Ölçütü (Öneri) | Gerçekleşen Ölçüm | Durum |
| :--- | :---: | :--- | :--- | :---: |
| **İP 1** – Geliştirme ortamı ve temel uzantı | %10 | Chrome'da yüklenmesi ve `≥ 10` test bağlantısını doğru algılaması | `10/10` farklı URL doğru algılandı, `4/4` kapsam dışı link elendi | ✅ **Tamamlandı** |
| **İP 2** – Veri setinin toplanması ve temizlenmesi | %20 | Kullanılabilir veri setinin hazırlanması, veri miktarı ve sınırlılıkların kaydı | `41.525` oltalama + `1.000.000` Tranco + `20.768` Common Crawl tam URL; `55.380` dengeli temiz veri seti (`%55,38` / 100k hedefi) | ✅ **Tamamlandı** |
| **İP 3** – Özellik çıkarımı ve model karşılaştırması | %35 | Random Forest ve LightGBM için doğruluk, kesinlik, duyarlılık ve F1-Skoru raporu | `44` özellik (`%100` eksiksiz); LightGBM **%86,34 F1 / %94,93 ROC-AUC** ile seçildi (`0` ortak domain) | ✅ **Tamamlandı** |
| **İP 4** – Analiz servisi ve uzantı entegrasyonu | %25 | `≥ 20` örnek URL'de uçtan uca iş akışının çalışması ve yanıt süresi ölçümü | `25` bağlantıda doğrulandı; ortalama yanıt süresi **`3,73 ms`** (`< 1.000 ms`) | ✅ **Tamamlandı** |
| **İP 5** – Uçtan uca test ve raporlama | %10 | `≥ 100` URL ile uçtan uca test, FP/FN ve yanıt sürelerinin raporlanması | **`200` görülmemiş URL + `12` senaryo (`212 URL`)** test edildi; `%87,83` F1, **`22,07 ms`** ortalama süre | ✅ **Tamamlandı** |
| **TOPLAM** | **%100** | **Tüm iş paketleri** | **5 / 5 İş Paketi Başarıyla Tamamlandı** | ✅ **%100** |

---

## 5. Sınırlılıklar, Sonuç ve Gelecek Çalışmalar

### Sınırlılıklar
1. **Veri Miktarı:** Öneride araştırma hedefi olarak belirtilen ~100.000 dengeli URL'nin `%55,38`'ine (`55.380` kaliteli, yanlılıksız tam web URL'si) ulaşılmıştır; ham Tranco kök alan adlarıyla `86.664` kayda (`%86,66`) çıkılabilse de bilimsel genellenebilirlik adına daha temiz ve gerçekçi Common Crawl kurgusu tercih edilmiştir.
2. **Paylaşımlı Bulut Barındırma (UGC):** `sites.google.com`, `docs.google.com`, `pages.dev` gibi meşru bulut servislerinin kötüye kullanıldığı oltalama bağlantıları salt URL yapısından ayırt edilememektedir.
3. **Çalışma Ortamı:** Mevcut prototipte FastAPI servisi yerel makinede (`127.0.0.1:8000`) çalışmaktadır; son kullanıcı yaygınlaştırması için merkezi bulut sunucusuna veya tarayıcı içi ONNX/WebAssembly çıkarımına taşınması gerekir.
4. **`about:srcdoc` Çerçeveleri:** Chrome Manifest V3 `<all_urls>` kısıtı nedeniyle `srcdoc` özniteliğiyle oluşturulan satır içi çerçevelerde içerik betiği tetiklenmemektedir.

### Sonuç ve Gelecek Çalışmalar
Bu proje, tıklama öncesi fare bekleme etkileşimini veri sızıntısız ve yanlılıksız makine öğrenmesiyle birleştirerek tarayıcı deneyimini bölmeden milisaniye seviyesinde çalışan bir oltalama erken uyarı prototipinin mümkün olduğunu deneysel olarak kanıtlamıştır. Gelecek çalışmalarda;
- `v0.4.0` ile temeli atılan çok katmanlı hibrit sistemin Docker konteyneri ile bulut ortamına taşınması,
- Google Safe Browsing / VirusTotal API'leri ve izole headless-browser (Playwright) tabanlı görsel logo/ekran benzerlik analizinin 2. katman olarak tam entegrasyonu,
- Karakter seviyesi hafif derin öğrenme / ONNX modellerinin doğrudan Chrome uzantısı içinde çevrimdışı çalıştırılması hedeflenmektedir.

---

## 6. Kaynakça

- Althobaiti, K., Rummani, G., & Vaniea, K. (2021). A review of human- and computer-facing URL phishing features. *IEEE European Symposium on Security and Privacy Workshops (EuroS&PW)*.
- Chrome for Developers. *Manifest V3 — Content Scripts, Service Workers & Extension Architecture*. https://developer.chrome.com/docs/extensions/
- Common Crawl Foundation. *Common Crawl Web Archive & CDX Index (`CC-MAIN-2026-47`, `CC-MAIN-2026-51`)*. https://commoncrawl.org/
- FastAPI Documentation. *FastAPI Framework, High Performance, Easy to Learn*. https://fastapi.tiangolo.com/
- Ke, G., Meng, Q., Finley, T., Wang, T., Chen, W., Ma, W., Ye, Q., & Liu, T. Y. (2017). LightGBM: A highly efficient gradient boosting decision tree. *Advances in Neural Information Processing Systems (NeurIPS)*.
- Le Pochat, V., Van Goethem, T., Tajalizadehkhoob, S., Korczyński, M., & Joosen, W. (2019). Tranco: A research-oriented top sites ranking hardened against manipulation. *NDSS Symposium*. https://tranco-list.eu/
- Marchal, S., François, J., State, R., & Engel, T. (2014). PhishStorm: Detecting phishing with streaming analytics. *IEEE Transactions on Network and Service Management*, 11(4), 458–471.
- OpenPhish. *OpenPhish Community Threat Intelligence Feed*. https://openphish.com/
- Pedregosa, F., vd. (2011). Scikit-learn: Machine learning in Python. *Journal of Machine Learning Research*, 12, 2825–2830.
- PhishTank. *Verified Online Phishing URL Database*. https://phishtank.org/
- Rao, R. S., & Pais, A. R. (2019). Detection of phishing websites using an efficient feature-based machine learning framework. *Neural Computing and Applications*, 31(8), 3851–3873.
- Sahingoz, O. K., Buber, E., Demir, O., & Diri, B. (2019). Machine learning based phishing detection from URLs. *Expert Systems with Applications*, 117, 345–357.
