# 🛡️ Phishing Hover Guard (v0.4.0)

**Web Tarayıcılarında Tıklama Öncesi Oltalama Tehditlerinin Fare İmleci Etkileşimi ve Makine Öğrenmesiyle Tespiti**  
*(TÜBİTAK 2209-A Araştırma Projesi + Gerçek Zamanlı Hibrit Güvenlik Katmanı)*

Kullanıcı bir bağlantıya **tıklamadan önce** fare imlecini üzerinde kısa süre (`500 ms`) beklettiğinde URL'yi analiz ederek **🟢 Düşük / 🟡 Orta / 🔴 Yüksek Risk** rozeti gösteren, yüksek riskli bağlantılarda **tıklama kalkanı** açan ve sağ tıkla **güvenli derin sayfa taraması** yapabilen Google Chrome (Manifest V3) uzantısı ve FastAPI analiz servisi.

---

## ✨ Özellikler

- **44 Sözlüksel Özellikli LightGBM Yapay Zekâ Modeli (`ml/best_model.joblib`):** `55.380` dengeli ve sızıntısız URL ile eğitilmiştir (`%87,32` Doğruluk, `%93,59` Kesinlik, `%94,93` ROC-AUC, `%86,34` F1-Skoru).
- **2 Aşamalı Hızlı + Canlı Analiz:**
  - *Aşama 1 (~15–25 ms):* LightGBM + Yerel SQLite Tehdit Veritabanı + Türkiye & Global 35+ Marka Taklidi (e-Devlet, Ziraat, İş Bankası, Garanti, PTT, PayPal, Google vb.) + Tehlikeli/Çift Uzantılı Dosya İndirme Koruması (`.exe`, `.apk`, `.pdf.exe`).
  - *Aşama 2 (Arka Planda Canlı Doğrulama):* RDAP alan adı yaşı, sıfır-path DNS + SSL/TLS sertifika doğrulaması, SSRF korumalı kısaltılmış link çözücü (`bit.ly`, `tinyurl.com`, `t.co` vb.) ve opsiyonel Google Safe Browsing / VirusTotal API entegrasyonu.
- **Chrome Uzantısı (`v0.4.0`):**
  - Canlı gerekçeli risk rozeti + iki katmanlı önbellek.
  - **Yüksek Risk Tıklama Kalkanı:** 🔴 Kırmızı linklere tıklandığında sayfa açılmadan önce uyarı penceresi.
  - **Sağ Tık → "🛡️ Bağlantıyı Derin Tara":** JS çalıştırmadan, çerez göndermeden şifre/kart/TC Kimlik formu ve içerik marka taklidi analizi (`POST /deep-scan`).
  - **Popup Kontrol Paneli:** Servis durumu, oturum istatistikleri, manuel URL tarayıcı, son tarananlar geçmişi, tek tıkla tehdit veritabanı güncelleme ve **Güvendiğim Siteler (Whitelist)**.

---

## 🚀 3 Adımda Hızlı Kurulum (Windows)

> **Gereksinim:** Python `3.10+` ve Google Chrome. Eğitilmiş `ml/best_model.joblib` modeli repoya dahildir; ayrıca model eğitimi gerekmez.

### 1. Projeyi İndir
```powershell
git clone https://github.com/ismailesmeli/phishing-hover.git
cd phishing-hover
```
*(Alternatif: GitHub sayfasından **Code → Download ZIP** indirip klasöre çıkar.)*

### 2. Backend Servisini Başlat
Klasör içindeki **`baslat.bat`** dosyasına çift tıkla.  
*(İlk açılışta otomatik olarak sanal ortam kurar, paketleri yükler, canlı tehdit veritabanını indirir ve `http://127.0.0.1:8000` servisini başlatır.)*

<details>
<summary>Manuel PowerShell kurulumu (isterseniz)</summary>

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python backend/update_threat_db.py
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
</details>

### 3. Chrome Uzantısını Yükle
1. Chrome adres çubuğuna `chrome://extensions` yaz.
2. Sağ üstten **Geliştirici modu**'nu aç.
3. **Paketlenmemiş öğe yükle** butonuna bas ve proje içindeki **`extension`** klasörünü seç.
4. *(Yerel test sayfası için)* Uzantının **Ayrıntılar** kısmından **"Dosya URL'lerine erişime izin ver"** seçeneğini aç.
5. Sağ üstteki yeşil kalkan ikonuna tıkla → **`🟢 Servis Aktif`** ve **`ML: LightGBM`** görünüyorsa kullanıma hazırsın!

---

## ⚙️ Opsiyonel: Google Safe Browsing / VirusTotal / URLhaus API

Sistem hiçbir API anahtarı olmadan tam çalışır. İsterseniz [.env.example](.env.example) dosyasını `.env` olarak kopyalayıp ücretsiz anahtarlarınızı girebilirsiniz:
- `GOOGLE_SAFE_BROWSING_API_KEY`
- `VIRUSTOTAL_API_KEY`
- `URLHAUS_AUTH_KEY`

---

## 🧪 Testler ve Modeli Yeniden Eğitme

```powershell
# Güvenlik motoru ve FastAPI otomatik testleri
python backend/test_security.py

# TÜBİTAK İP 5 — 200 görülmemiş URL uçtan uca değerlendirme
python backend/run_ip5_eval.py

# İsteğe bağlı: Veri setini sıfırdan güncelleyip modeli yeniden eğitmek için
python ml/update_feeds.py
python ml/fetch_tranco_urls.py
python ml/collect_data.py
python ml/train.py
python ml/plot_results.py
```

---

## 📁 Proje Yapısı

```text
├── backend/
│   ├── main.py              # FastAPI servisi (/health, /predict, /deep-scan, /feeds/update)
│   ├── security_checks.py   # SQLite tehdit DB, marka taklidi, RDAP, TLS, redirect, HTML derin tarama
│   ├── update_threat_db.py  # Canlı tehdit akışı güncelleyici
│   ├── test_security.py     # Otomatik güvenlik & API testleri
│   └── run_ip5_eval.py      # 200 URL'lik sızıntısız İP 5 değerlendirme betiği
├── extension/               # Google Chrome Manifest V3 uzantısı (v0.4.0)
│   ├── manifest.json
│   ├── background.js        # Service worker, ortak önbellek, sağ tık derin tarama
│   ├── content.js           # 2 aşamalı hover rozeti, yüksek risk tıklama kalkanı
│   ├── popup.html/js/css    # Kontrol paneli, manuel tarayıcı, istatistik, whitelist
│   ├── icons/               # Özel kalkan ikon seti
│   └── test/test_links.html # 23 senaryoluk test sayfası
├── ml/
│   ├── features.py          # 44 sözlüksel URL özelliği
│   ├── best_model.joblib    # Eğitilmiş LightGBM modeli (~1.16 MB)
│   ├── train.py             # Random Forest vs LightGBM (StratifiedGroupKFold)
│   ├── collect_data.py      # Çapraz kontrollü dengeli veri seti oluşturucu
│   ├── fetch_tranco_urls.py # Common Crawl tam sayfa URL toplayıcı
│   └── update_feeds.py      # PhishTank + OpenPhish + Tranco güncelleyici
├── docs/                    # TÜBİTAK 2209-A test raporları, grafikler ve sonuç raporu
├── baslat.bat               # Windows tek tık kurulum ve başlatıcı
├── requirements.txt
└── .env.example
```

---

## 👥 Ekip
- **Araştırmacılar:** İsmail Eşmeli, Muhammed Malik Erdem
- **Akademik Danışman:** Habib Doğan
