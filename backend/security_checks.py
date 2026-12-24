"""Phishing Hover Guard - Faz 1 Gerçek Güvenlik Kontrolleri Motoru.

Bu modül mevcut 44 sözlüksel URL özelliğine ek olarak gerçek zamanlı güvenlik katmanları sunar:
1. SQLite tabanlı lokal tehdit istihbaratı (OpenPhish, URLhaus, yerel phish_pool) ve kalıcı önbellek
2. Türkiye + Global marka taklidi (typosquatting & homograph) dedektörü
3. SSRF korumalı, yalnızca bilinen kısaltıcılarda çalışan HTTP HEAD yönlendirme çözücü
4. Sıfır-path DNS + TLS/SSL sertifika doğrulaması (URL yolu/token gönderilmez)
5. RDAP üzerinden alan adı yaşı (domain age) sorgulaması (hedef siteye dokunmaz)
6. Hibrit risk birleştirme ve Türkçe açıklanabilir gerekçe üretimi
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import time
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

import certifi
import requests
import tldextract

PROJE_KOKU = Path(__file__).resolve().parent.parent
DB_YOLU = PROJE_KOKU / "data" / "threat_intel.db"
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Paylaşımlı bulut/barındırma alan adları: domain bazlı değil yalnızca tam URL bazlı engellenir
PAYLASIMLI_DOMAINLER = {
    "google.com", "docs.google.com", "drive.google.com", "sites.google.com",
    "forms.gle", "googleapis.com", "googleusercontent.com", "firebaseapp.com",
    "web.app", "amazonaws.com", "cloudfront.net", "azurewebsites.net",
    "sharepoint.com", "office.com", "live.com", "onedrive.com",
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app",
    "netlify.app", "herokuapp.com", "blogspot.com", "wordpress.com",
    "wixsite.com", "weebly.com", "canva.com", "notion.site", "jotform.com",
    "dropbox.com", "box.com", "t.me", "discord.com",
}

# Yalnızca bilinen URL kısaltıcı domainlerde HEAD redirect çözümlemesi yapılır
# (Rastgele sitelere veya kişiye özel e-posta token linklerine asla istek atılmaz)
URL_KISALTICILAR = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly",
    "s.id", "lnkd.in", "clck.ru", "qr.ae", "bit.do", "short.io", "soo.gd",
    "t.ly", "kisa.link", "kisalt.com",
}

# Türkiye + Global hedef alınan kritik markalar ve resmi kök alan adları
MARKA_LISTESI: list[dict[str, Any]] = [
    # Türkiye — Kamu & Finans & E-Ticaret & Telekom
    {"ad": "e-Devlet", "resmi": {"turkiye.gov.tr"}, "anahtarlar": ("edevlet", "e-devlet", "turkiyegov", "turkiye-gov")},
    {"ad": "Ziraat Bankası", "resmi": {"ziraatbank.com.tr", "ziraatkatilim.com.tr"}, "anahtarlar": ("ziraatbank", "ziraatbankasi", "ziraat")},
    {"ad": "İş Bankası", "resmi": {"isbank.com.tr", "maximum.com.tr"}, "anahtarlar": ("isbank", "isbankasi")},
    {"ad": "Garanti BBVA", "resmi": {"garantibbva.com.tr", "garanti.com.tr"}, "anahtarlar": ("garantibbva", "garantibank")},
    {"ad": "Akbank", "resmi": {"akbank.com"}, "anahtarlar": ("akbank",)},
    {"ad": "Yapı Kredi", "resmi": {"yapikredi.com.tr"}, "anahtarlar": ("yapikredi", "yapi-kredi")},
    {"ad": "VakıfBank", "resmi": {"vakifbank.com.tr", "vakifkatilim.com.tr"}, "anahtarlar": ("vakifbank",)},
    {"ad": "Halkbank", "resmi": {"halkbank.com.tr"}, "anahtarlar": ("halkbank",)},
    {"ad": "QNB / Enpara", "resmi": {"qnb.com.tr", "qnbfinansbank.com", "enpara.com"}, "anahtarlar": ("qnbfinansbank", "enpara", "finansbank")},
    {"ad": "DenizBank", "resmi": {"denizbank.com"}, "anahtarlar": ("denizbank",)},
    {"ad": "PTT", "resmi": {"ptt.gov.tr", "pttavm.com", "pttkep.gov.tr"}, "anahtarlar": ("pttkargo", "ptt-kargo", "pttavm", "ptt")},
    {"ad": "GİB / Vergi Dairesi", "resmi": {"gib.gov.tr"}, "anahtarlar": ("ivdgib", "gibgov", "vergidaire")},
    {"ad": "e-Nabız / MHRS", "resmi": {"enabiz.gov.tr", "mhrs.gov.tr", "saglik.gov.tr"}, "anahtarlar": ("enabiz", "e-nabiz", "mhrs")},
    {"ad": "Trendyol", "resmi": {"trendyol.com"}, "anahtarlar": ("trendyol",)},
    {"ad": "Hepsiburada", "resmi": {"hepsiburada.com"}, "anahtarlar": ("hepsiburada",)},
    {"ad": "Sahibinden", "resmi": {"sahibinden.com"}, "anahtarlar": ("sahibinden",)},
    {"ad": "Turkcell", "resmi": {"turkcell.com.tr"}, "anahtarlar": ("turkcell",)},
    {"ad": "Türk Telekom", "resmi": {"turktelekom.com.tr"}, "anahtarlar": ("turktelekom", "turk-telekom")},
    {"ad": "Vodafone", "resmi": {"vodafone.com.tr", "vodafone.com"}, "anahtarlar": ("vodafone",)},
    {"ad": "Türk Hava Yolları", "resmi": {"turkishairlines.com", "thy.com"}, "anahtarlar": ("turkishairlines",)},
    # Global — Teknoloji, Ödeme & Sosyal Medya
    {"ad": "Google", "resmi": {"google.com", "google.com.tr", "gmail.com", "googleapis.com", "youtube.com"}, "anahtarlar": ("google", "gmail")},
    {"ad": "Microsoft", "resmi": {"microsoft.com", "live.com", "office.com", "outlook.com", "msn.com"}, "anahtarlar": ("microsoft", "outlook", "onedrive", "office365")},
    {"ad": "Apple", "resmi": {"apple.com", "icloud.com"}, "anahtarlar": ("appleid", "icloud", "apple")},
    {"ad": "PayPal", "resmi": {"paypal.com"}, "anahtarlar": ("paypal",)},
    {"ad": "Amazon", "resmi": {"amazon.com", "amazon.com.tr", "amzn.to"}, "anahtarlar": ("amazon",)},
    {"ad": "Instagram", "resmi": {"instagram.com"}, "anahtarlar": ("instagram",)},
    {"ad": "Facebook", "resmi": {"facebook.com", "fb.com", "meta.com"}, "anahtarlar": ("facebook",)},
    {"ad": "WhatsApp", "resmi": {"whatsapp.com"}, "anahtarlar": ("whatsapp",)},
    {"ad": "Netflix", "resmi": {"netflix.com"}, "anahtarlar": ("netflix",)},
    {"ad": "GitHub", "resmi": {"github.com", "github.io"}, "anahtarlar": ("github",)},
    {"ad": "LinkedIn", "resmi": {"linkedin.com"}, "anahtarlar": ("linkedin",)},
    {"ad": "Binance", "resmi": {"binance.com", "trbinance.com"}, "anahtarlar": ("binance",)},
    {"ad": "Steam", "resmi": {"steampowered.com", "steamcommunity.com"}, "anahtarlar": ("steampowered", "steamcommunity")},
    {"ad": "DHL", "resmi": {"dhl.com", "dhl.com.tr"}, "anahtarlar": ("dhlkargo", "dhl-express", "dhl")},
    {"ad": "Wikipedia", "resmi": {"wikipedia.org", "wikimedia.org"}, "anahtarlar": ("wikipedia",)},
]

KIMLIK_YEM_KELIMELERI = (
    "login", "signin", "verify", "confirm", "update", "secure", "account",
    "password", "wallet", "giris", "dogrula", "dogrulama", "iade", "odeme",
    "kart", "sifre", "destek", "fatura", "kargo", "teslimat", "guvenlik",
)

TURKCE_UTF8_KODLAR = (
    "%c3%a7", "%c3%87", "%c4%9f", "%c4%9e", "%c4%b1", "%c4%b0",
    "%c3%b6", "%c3%96", "%c5%9f", "%c5%9e", "%c3%bc", "%c3%9c",
)

USER_AGENT = "PhishingHoverGuard/0.4 (Security-Check)"

YUKSEK_RISK_UZANTILAR = (
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta",
    ".lnk", ".pif", ".apk", ".iso", ".img", ".jar", ".wsf", ".dll",
)
BELGE_YEM_UZANTILAR = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt")
ARSIV_UZANTILAR = (".zip", ".rar", ".7z", ".cab")
ARSIV_YEM_KELIMELER = (
    "fatura", "invoice", "dekont", "belge", "kargo", "icra", "tebligat",
    "sozlesme", "odeme", "makbuz", "siparis", "ekstre", "bakiye",
)
HASSAS_FORM_ALANLARI = (
    "card", "ccnum", "credit", "cvv", "cvc", "iban", "tckn", "tc_kimlik",
    "tckimlik", "kimlik", "otp", "smscode", "sms_code", "pin", "sifre",
    "parola", "kartno", "kart_no", "sonkullanma",
)


def load_dotenv_if_present(env_yolu: Path | None = None) -> None:
    """Harici paket gerekmeden proje kökündeki .env dosyasını ortam değişkenlerine yükler."""
    hedef = env_yolu or (PROJE_KOKU / ".env")
    if not hedef.exists():
        return
    try:
        for satir in hedef.read_text(encoding="utf-8").splitlines():
            temiz = satir.strip()
            if not temiz or temiz.startswith("#") or "=" not in temiz:
                continue
            anahtar, deger = temiz.split("=", 1)
            anahtar = anahtar.strip()
            deger = deger.strip().strip('"').strip("'")
            if anahtar:
                os.environ.setdefault(anahtar, deger)
    except Exception:
        pass


load_dotenv_if_present()


def url_normalize_et(url: str) -> str:
    return str(url).strip().rstrip("/")


def kok_alan_adi_getir(url_veya_host: str) -> str:
    temiz = str(url_veya_host).strip().lower()
    ext = EXTRACTOR(temiz)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    if "://" in temiz:
        return (urlparse(temiz).hostname or "").lower().removeprefix("www.")
    return temiz.removeprefix("www.")


def ozel_veya_yerel_ip_mi(ip_str: str) -> bool:
    """SSRF koruması için yerel/özel/loopback/rezerve IP'leri yakalar."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _leet_varyantlar(metin: str) -> list[str]:
    """'1' karakteri hem 'l' (paypa1) hem 'i' (z1raat, m1crosoft) yerine geçebilir."""
    temel = metin.lower().replace("rn", "m").replace("vv", "w")
    t_l = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})
    t_i = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})
    v1 = temel.translate(t_l)
    v2 = temel.translate(t_i)
    return [v1] if v1 == v2 else [v1, v2]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    onceki = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        simdi = [i]
        for j, cb in enumerate(b, 1):
            maliyet = 0 if ca == cb else 1
            simdi.append(min(simdi[j - 1] + 1, onceki[j] + 1, onceki[j - 1] + maliyet))
        onceki = simdi
    return onceki[-1]


# =====================================================================
# 1. SQLite Tehdit İstihbaratı ve Kalıcı Önbellek
# =====================================================================
class ThreatIntelStore:
    def __init__(self, db_yolu: Path = DB_YOLU):
        self.db_yolu = Path(db_yolu)
        self.db_yolu.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _baglan(self):
        conn = sqlite3.connect(self.db_yolu, timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._baglan() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS threats (
                    url_key TEXT PRIMARY KEY,
                    domain TEXT NOT NULL,
                    source TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_domain ON threats(domain)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_cache (
                    cache_key TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                )
                """
            )

    def lookup_threat(self, url: str) -> dict[str, Any]:
        url_key = url_normalize_et(url).lower()
        domain = kok_alan_adi_getir(url)
        with self._baglan() as conn:
            row = conn.execute(
                "SELECT source, threat_type, updated_at FROM threats WHERE url_key = ?",
                (url_key,),
            ).fetchone()
            if row:
                return {
                    "matched": True,
                    "match_type": "exact_url",
                    "source": row[0],
                    "threat_type": row[1],
                    "updated_at": row[2],
                }

            # Paylaşımlı bulut/barındırma domainleri asla domain bazında engellenmez
            if domain and domain not in PAYLASIMLI_DOMAINLER:
                rows = conn.execute(
                    "SELECT source, threat_type, COUNT(*) FROM threats WHERE domain = ? GROUP BY source, threat_type",
                    (domain,),
                ).fetchall()
                toplam = sum(r[2] for r in rows)
                if toplam >= 1:
                    kaynaklar = sorted({r[0] for r in rows})
                    return {
                        "matched": True,
                        "match_type": "domain",
                        "source": ", ".join(kaynaklar),
                        "threat_type": rows[0][1],
                        "hit_count": toplam,
                    }

        return {"matched": False}

    def get_cache(self, cache_key: str) -> dict[str, Any] | None:
        simdi = int(time.time())
        with self._baglan() as conn:
            row = conn.execute(
                "SELECT payload_json, expires_at FROM domain_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            if row[1] < simdi:
                return None
            try:
                return json.loads(row[0])
            except json.JSONDecodeError:
                return None

    def set_cache(self, cache_key: str, category: str, payload: dict[str, Any], ttl_sn: int) -> None:
        bitis = int(time.time()) + ttl_sn
        with self._baglan() as conn:
            conn.execute(
                """
                INSERT INTO domain_cache(cache_key, category, payload_json, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    category = excluded.category,
                    payload_json = excluded.payload_json,
                    expires_at = excluded.expires_at
                """,
                (cache_key, category, json.dumps(payload, ensure_ascii=False), bitis),
            )

    def upsert_threats(self, kayitlar: list[tuple[str, str, str, str]]) -> int:
        """(url, domain, source, threat_type) listesini SQLite'a toplu yazar."""
        if not kayitlar:
            return 0
        simdi = int(time.time())
        hazir = [(url_normalize_et(u).lower(), d.lower(), s, t, simdi) for u, d, s, t in kayitlar if u]
        with self._baglan() as conn:
            conn.executemany(
                """
                INSERT INTO threats(url_key, domain, source, threat_type, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(url_key) DO UPDATE SET
                    source = excluded.source,
                    threat_type = excluded.threat_type,
                    updated_at = excluded.updated_at
                """,
                hazir,
            )
        return len(hazir)

    def import_local_pool(self) -> int:
        """Varsa projedeki data/phish_pool.csv dosyasını SQLite'a aktarır."""
        havuz_yolu = PROJE_KOKU / "data" / "phish_pool.csv"
        if not havuz_yolu.exists():
            return 0
        import csv

        kayitlar: list[tuple[str, str, str, str]] = []
        with open(havuz_yolu, encoding="utf-8", newline="") as f:
            okuyucu = csv.DictReader(f)
            for satir in okuyucu:
                u = (satir.get("url") or "").strip()
                if u.lower().startswith(("http://", "https://")):
                    kayitlar.append((u, kok_alan_adi_getir(u), satir.get("source") or "phish_pool", "phishing"))
        return self.upsert_threats(kayitlar)

    def sync_live_feeds(self, timeout_sn: int = 15) -> dict[str, Any]:
        """Canlı OpenPhish, Phishing.Database (bugün aktif) ve (anahtar varsa) URLhaus akışlarını indirir."""
        ozet: dict[str, Any] = {"local_pool": 0, "openphish": 0, "phishing_db": 0, "urlhaus": 0, "errors": []}
        ozet["local_pool"] = self.import_local_pool()

        # 1) OpenPhish Community Feed (ücretsiz, API key gerekmez)
        try:
            r = requests.get("https://openphish.com/feed.txt", headers={"User-Agent": USER_AGENT}, timeout=timeout_sn)
            r.raise_for_status()
            satirlar = [s.strip() for s in r.text.splitlines() if s.strip().lower().startswith(("http://", "https://"))]
            kayitlar = [(u, kok_alan_adi_getir(u), "openphish", "phishing") for u in satirlar]
            ozet["openphish"] = self.upsert_threats(kayitlar)
        except Exception as e:
            ozet["errors"].append(f"OpenPhish: {e}")

        # 2) Phishing.Database — Bugün Aktif Oltalama Bağlantıları (ücretsiz, API key gerekmez)
        try:
            r = requests.get(
                "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE-today.txt",
                headers={"User-Agent": USER_AGENT},
                timeout=timeout_sn,
            )
            r.raise_for_status()
            satirlar = [
                s.strip()
                for s in r.text.splitlines()
                if s.strip() and not s.startswith("#") and s.strip().lower().startswith(("http://", "https://"))
            ]
            kayitlar = [(u, kok_alan_adi_getir(u), "phishing_db", "phishing") for u in satirlar]
            ozet["phishing_db"] = self.upsert_threats(kayitlar)
        except Exception as e:
            ozet["errors"].append(f"Phishing.Database: {e}")

        # 3) URLhaus (abuse.ch — ücretsiz Auth-Key gerektirir: URLHAUS_AUTH_KEY ortam değişkeni)
        urlhaus_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
        if urlhaus_key:
            try:
                r = requests.post(
                    "https://urlhaus-api.abuse.ch/v1/urls/recent/",
                    headers={"User-Agent": USER_AGENT, "Auth-Key": urlhaus_key},
                    timeout=timeout_sn,
                )
                r.raise_for_status()
                veri = r.json()
                kayitlar = []
                for item in veri.get("urls", []):
                    u = (item.get("url") or "").strip()
                    if u.lower().startswith(("http://", "https://")) and item.get("url_status") == "online":
                        kayitlar.append((u, kok_alan_adi_getir(u), "urlhaus", "malware"))
                ozet["urlhaus"] = self.upsert_threats(kayitlar)
            except Exception as e:
                ozet["errors"].append(f"URLhaus: {e}")

        ozet["total_threats"] = self.stats()["threat_count"]
        return ozet

    def stats(self) -> dict[str, Any]:
        with self._baglan() as conn:
            threat_count = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
            cache_count = conn.execute("SELECT COUNT(*) FROM domain_cache").fetchone()[0]
            kaynaklar = dict(conn.execute("SELECT source, COUNT(*) FROM threats GROUP BY source").fetchall())
        return {
            "threat_count": threat_count,
            "cache_count": cache_count,
            "sources": kaynaklar,
        }


# =====================================================================
# 2. Marka Taklidi (Typosquatting / Homograph) Dedektörü
# =====================================================================
def check_brand_impersonation(url: str) -> dict[str, Any]:
    parca = urlparse(url.strip())
    hostname = (parca.hostname or "").lower().removeprefix("www.")
    kok_domain = kok_alan_adi_getir(url)
    ext = EXTRACTOR(url)
    domain_govde = (ext.domain or "").lower()
    alt_alan = (ext.subdomain or "").lower().removeprefix("www.")
    yol_ve_sorgu = unquote(f"{parca.path or ''} {parca.query or ''}").lower()

    # Punycode / IDN çözümü
    punycode_var = "xn--" in hostname
    cozulmus_host = hostname
    if punycode_var:
        try:
            cozulmus_host = hostname.encode("ascii").decode("idna").lower()
        except Exception:
            cozulmus_host = hostname

    # 1) Önce resmi alan adı mı kontrol et
    for marka in MARKA_LISTESI:
        if kok_domain in marka["resmi"]:
            return {
                "is_official": True,
                "impersonated": False,
                "brand": marka["ad"],
                "reason": None,
                "punycode": punycode_var,
            }

    host_parcalari = [t for t in re.split(r"[.\-_]+", cozulmus_host) if t]
    host_parcalari_leet = {v for t in host_parcalari for v in _leet_varyantlar(t)}
    host_birlesikler = [re.sub(r"[^a-z0-9]", "", v) for v in _leet_varyantlar(cozulmus_host)]
    alt_alan_birlesikler = [re.sub(r"[^a-z0-9]", "", v) for v in _leet_varyantlar(alt_alan)]

    # 2) Hostname içinde marka adı geçiyor ama resmi domain değil (ör. paypal-giris.example.net, edevlet-iade.xyz, z1raatbank.example.net)
    for marka in MARKA_LISTESI:
        for anahtar in marka["anahtarlar"]:
            anahtar_temiz = re.sub(r"[^a-z0-9]", "", anahtar.lower())
            # Kısa anahtarlar (ptt, dhl, gib gibi <=4 karakter) yalnızca tam token eşleşmesiyle kontrol edilir
            if len(anahtar_temiz) <= 4:
                eslesme = (anahtar_temiz in host_parcalari) or (anahtar_temiz in host_parcalari_leet)
            else:
                eslesme = any(anahtar_temiz in hb for hb in host_birlesikler)

            if eslesme:
                konum = "alt alan adında" if any(anahtar_temiz in ab for ab in alt_alan_birlesikler) else "alan adında"
                return {
                    "is_official": False,
                    "impersonated": True,
                    "match_kind": "keyword_in_host",
                    "brand": marka["ad"],
                    "reason": f'"{marka["ad"]}" markası {konum} geçiyor ama resmi alan adı değil',
                    "punycode": punycode_var,
                }

    # 3) Typosquatting (Levenshtein mesafesi — domain ve alt alan adı parçalarında, ör. paypa1.com, g00gle.com, ziraatbakn.com)
    aday_parcalar = {v for parca_str in ([domain_govde] + host_parcalari) if len(parca_str) >= 5 for v in _leet_varyantlar(parca_str)}
    for aday in aday_parcalar:
        for marka in MARKA_LISTESI:
            for anahtar in marka["anahtarlar"]:
                anahtar_temiz = re.sub(r"[^a-z0-9]", "", anahtar.lower())
                if len(anahtar_temiz) < 5:
                    continue
                mesafe = _levenshtein(aday, anahtar_temiz)
                esik = 1 if len(anahtar_temiz) < 8 else 2
                if 0 < mesafe <= esik:
                    return {
                        "is_official": False,
                        "impersonated": True,
                        "match_kind": "typosquatting",
                        "brand": marka["ad"],
                        "distance": mesafe,
                        "reason": f'Alan adı "{marka["ad"]}" markasına aşırı benziyor (typosquatting)',
                        "punycode": punycode_var,
                    }

    # 4) Yolda marka adı + kimlik/ödeme yemi (ör. sketchy.xyz/ziraat/giris)
    yem_var = any(k in yol_ve_sorgu for k in KIMLIK_YEM_KELIMELERI)
    if yem_var and kok_domain not in PAYLASIMLI_DOMAINLER:
        yol_parcalari = set(re.split(r"[/.\-_?=&\s]+", yol_ve_sorgu))
        for marka in MARKA_LISTESI:
            for anahtar in marka["anahtarlar"]:
                anahtar_temiz = re.sub(r"[^a-z0-9]", "", anahtar.lower())
                if len(anahtar_temiz) >= 5 and anahtar_temiz in yol_parcalari:
                    return {
                        "is_official": False,
                        "impersonated": True,
                        "match_kind": "brand_in_path_lure",
                        "brand": marka["ad"],
                        "reason": f'URL yolu "{marka["ad"]}" için giriş/doğrulama taklidi içeriyor',
                        "punycode": punycode_var,
                    }

    return {
        "is_official": False,
        "impersonated": False,
        "brand": None,
        "reason": None,
        "punycode": punycode_var,
    }


# =====================================================================
# 3. SSRF Korumalı Kısaltılmış Link / Yönlendirme Çözücü
# =====================================================================
def is_shortener_url(url: str) -> bool:
    return kok_alan_adi_getir(url) in URL_KISALTICILAR


def _host_ssrf_kontrol(hostname: str) -> tuple[bool, list[str]]:
    """Hostname yerel/özel IP'ye çözülüyorsa (True, ips) döner."""
    if not hostname:
        return True, []
    try:
        if ozel_veya_yerel_ip_mi(hostname):
            return True, [hostname]
    except Exception:
        pass
    try:
        bilgiler = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        ipler = sorted({b[4][0] for b in bilgiler})
        for ip in ipler:
            if ozel_veya_yerel_ip_mi(ip):
                return True, ipler
        return False, ipler
    except Exception:
        return False, []


def resolve_short_url(url: str, store: ThreatIntelStore, max_hop: int = 5, timeout_sn: float = 2.5) -> dict[str, Any]:
    if not is_shortener_url(url):
        return {"is_shortener": False, "resolved": False, "final_url": url, "hops": 0, "ssrf_blocked": False}

    cache_key = f"redirect:{url_normalize_et(url)}"
    cached = store.get_cache(cache_key)
    if cached:
        cached["from_cache"] = True
        return cached

    mevcut = url
    zincir = [url]
    ssrf_engellendi = False
    hata_mesaji = None

    for _ in range(max_hop):
        parca = urlparse(mevcut)
        if parca.scheme.lower() not in ("http", "https"):
            break
        host = parca.hostname or ""
        ozel_mi, _ = _host_ssrf_kontrol(host)
        if ozel_mi:
            ssrf_engellendi = True
            break

        try:
            yanit = requests.head(
                mevcut,
                allow_redirects=False,
                timeout=timeout_sn,
                headers={"User-Agent": USER_AGENT},
            )
            if yanit.status_code == 405:
                # HEAD desteklemeyen kısaltıcılar için gövde okumadan yalnızca başlık al
                with requests.get(
                    mevcut,
                    allow_redirects=False,
                    timeout=timeout_sn,
                    stream=True,
                    headers={"User-Agent": USER_AGENT},
                ) as g:
                    yanit = g
            konum = yanit.headers.get("Location")
            if yanit.status_code in (301, 302, 303, 307, 308) and konum:
                sonraki = urljoin(mevcut, konum.strip())
                if sonraki in zincir:
                    break
                zincir.append(sonraki)
                mevcut = sonraki
            else:
                break
        except Exception as e:
            hata_mesaji = str(e)
            break

    sonuc = {
        "is_shortener": True,
        "resolved": len(zincir) > 1,
        "final_url": mevcut,
        "hops": len(zincir) - 1,
        "chain": zincir,
        "ssrf_blocked": ssrf_engellendi,
        "error": hata_mesaji,
        "from_cache": False,
    }
    store.set_cache(cache_key, "redirect", sonuc, ttl_sn=6 * 3600)
    return sonuc


# =====================================================================
# 4. Sıfır-Path DNS + TLS/SSL Sertifika Kontrolü
# =====================================================================
def check_dns_and_tls(url: str, store: ThreatIntelStore, timeout_sn: float = 2.0) -> dict[str, Any]:
    parca = urlparse(url.strip())
    hostname = (parca.hostname or "").lower()
    scheme = (parca.scheme or "http").lower()

    if not hostname:
        return {"dns_resolved": False, "private_ip": False, "tls_checked": False}

    # Doğrudan IP adresi kontrolü
    try:
        ip_obj = ipaddress.ip_address(hostname)
        return {
            "dns_resolved": True,
            "is_ip_literal": True,
            "ips": [str(ip_obj)],
            "private_ip": ozel_veya_yerel_ip_mi(str(ip_obj)),
            "tls_checked": False,
            "from_cache": False,
        }
    except ValueError:
        pass

    cache_key = f"dnstls:{scheme}:{hostname}"
    cached = store.get_cache(cache_key)
    if cached:
        cached["from_cache"] = True
        return cached

    sonuc: dict[str, Any] = {
        "dns_resolved": False,
        "is_ip_literal": False,
        "ips": [],
        "private_ip": False,
        "tls_checked": False,
        "tls_valid": None,
        "tls_cert_age_days": None,
        "tls_issuer": None,
        "tls_error": None,
        "from_cache": False,
    }

    # A) DNS Çözümleme
    try:
        bilgiler = socket.getaddrinfo(hostname, 443 if scheme == "https" else 80, proto=socket.IPPROTO_TCP)
        ipler = sorted({b[4][0] for b in bilgiler})
        sonuc["dns_resolved"] = len(ipler) > 0
        sonuc["ips"] = ipler[:5]
        sonuc["private_ip"] = any(ozel_veya_yerel_ip_mi(ip) for ip in ipler)
    except socket.gaierror as e:
        sonuc["dns_error"] = str(e)
        store.set_cache(cache_key, "dnstls", sonuc, ttl_sn=30 * 60)
        return sonuc

    # B) Sıfır-Path TLS El Sıkışması (sadece hostname:443 — URL path/query gönderilmez!)
    if scheme == "https" and not sonuc["private_ip"]:
        sonuc["tls_checked"] = True
        ctx = ssl.create_default_context(cafile=certifi.where())
        try:
            with socket.create_connection((hostname, 443), timeout=timeout_sn) as ham_soket:
                with ctx.wrap_socket(ham_soket, server_hostname=hostname) as tls_soket:
                    cert = tls_soket.getpeercert()
                    sonuc["tls_valid"] = True
                    if cert:
                        not_before = cert.get("notBefore")
                        if not_before:
                            dt = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            sonuc["tls_cert_age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
                        issuer_dict = dict(x[0] for x in cert.get("issuer", ()) if x)
                        sonuc["tls_issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName")
        except ssl.SSLCertVerificationError as e:
            sonuc["tls_valid"] = False
            sonuc["tls_error"] = f"Sertifika doğrulama hatası: {e.verify_message}"
        except ssl.SSLError as e:
            sonuc["tls_valid"] = False
            sonuc["tls_error"] = f"SSL hatası: {e}"
        except Exception as e:
            sonuc["tls_valid"] = None
            sonuc["tls_error"] = str(e)

    store.set_cache(cache_key, "dnstls", sonuc, ttl_sn=6 * 3600)
    return sonuc


# =====================================================================
# 5. RDAP Alan Adı Yaşı Sorgusu (Hedef siteye hiç dokunmaz)
# =====================================================================
def check_rdap_domain_age(url: str, store: ThreatIntelStore, timeout_sn: float = 2.5) -> dict[str, Any]:
    kok_domain = kok_alan_adi_getir(url)
    if not kok_domain or "." not in kok_domain:
        return {"checked": False, "domain_age_days": None}

    try:
        ipaddress.ip_address(kok_domain)
        return {"checked": False, "domain_age_days": None}
    except ValueError:
        pass

    cache_key = f"rdap:{kok_domain}"
    cached = store.get_cache(cache_key)
    if cached:
        cached["from_cache"] = True
        return cached

    sonuc: dict[str, Any] = {
        "checked": True,
        "domain": kok_domain,
        "domain_age_days": None,
        "registered_at": None,
        "error": None,
        "from_cache": False,
    }

    try:
        r = requests.get(
            f"https://rdap.org/domain/{kok_domain}",
            headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"},
            timeout=timeout_sn,
        )
        if r.status_code == 200:
            veri = r.json()
            olaylar = veri.get("events", [])
            kayit_tarihi = None
            for olay in olaylar:
                aksiyon = str(olay.get("eventAction", "")).lower()
                if aksiyon in ("registration", "registered"):
                    kayit_tarihi = olay.get("eventDate")
                    break
            if kayit_tarihi:
                temiz_tarih = kayit_tarihi.replace("Z", "+00:00")
                dt = datetime.fromisoformat(temiz_tarih)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                sonuc["registered_at"] = dt.date().isoformat()
                sonuc["domain_age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
        else:
            sonuc["error"] = f"RDAP HTTP {r.status_code}"
    except Exception as e:
        sonuc["error"] = str(e)

    # Başarılı sorgu 24 saat, başarısız/desteklenmeyen TLD 2 saat önbellekte kalır
    ttl = 24 * 3600 if sonuc["domain_age_days"] is not None else 2 * 3600
    store.set_cache(cache_key, "rdap", sonuc, ttl_sn=ttl)
    return sonuc


# =====================================================================
# 5B. Tehlikeli Dosya İndirme & Çift Uzantı Koruması
# =====================================================================
def check_dangerous_download(url: str) -> dict[str, Any]:
    """URL yolunda veya sorgusunda çalıştırılabilir/zararlı dosya indirmesi ve çift uzantı hilesini tespit eder."""
    parca = urlparse(url.strip())
    yol = unquote(parca.path or "").lower()
    sorgu = unquote(parca.query or "").lower()
    dosya_adi = yol.rsplit("/", 1)[-1] if "/" in yol else yol

    # Sorgu parametresinde dosya adı geçiyorsa onu da incele (ör. ?file=fatura.pdf.exe)
    aday_adlar = [dosya_adi]
    for eslesme in re.findall(r"[a-z0-9_\-\.]+\.[a-z0-9]{2,5}", sorgu):
        aday_adlar.append(eslesme)

    for ad in aday_adlar:
        if not ad:
            continue
        for uzanti in YUKSEK_RISK_UZANTILAR:
            if ad.endswith(uzanti):
                govde = ad[: -len(uzanti)]
                cift_uzanti = any(govde.endswith(b) for b in BELGE_YEM_UZANTILAR)
                return {
                    "risky_download": True,
                    "severity": "critical" if cift_uzanti else "high",
                    "extension": uzanti,
                    "double_extension": cift_uzanti,
                    "filename": ad,
                    "reason": (
                        f"Çift uzantılı zararlı dosya tuzağı tespit edildi ({ad})"
                        if cift_uzanti
                        else f"Doğrudan çalıştırılabilir/riskli dosya indirme bağlantısı ({uzanti})"
                    ),
                }
        for arsiv in ARSIV_UZANTILAR:
            if ad.endswith(arsiv) and any(k in (yol + " " + sorgu) for k in ARSIV_YEM_KELIMELER):
                return {
                    "risky_download": True,
                    "severity": "medium",
                    "extension": arsiv,
                    "double_extension": False,
                    "filename": ad,
                    "reason": f"Fatura/belge görünümlü sıkıştırılmış dosya indirmesi ({ad})",
                }

    return {
        "risky_download": False,
        "severity": None,
        "extension": None,
        "double_extension": False,
        "filename": None,
        "reason": None,
    }


# =====================================================================
# 5C. Opsiyonel Harici Tehdit API'leri (Google Safe Browsing v4 + VirusTotal v3)
# =====================================================================
def check_google_safe_browsing(url: str, store: ThreatIntelStore, timeout_sn: float = 2.5) -> dict[str, Any]:
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {"enabled": False, "matched": False}

    cache_key = f"gsb:{url_normalize_et(url)}"
    cached = store.get_cache(cache_key)
    if cached:
        cached["from_cache"] = True
        return cached

    sonuc: dict[str, Any] = {"enabled": True, "matched": False, "threat_types": [], "error": None, "from_cache": False}
    try:
        r = requests.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
            json={
                "client": {"clientId": "phishing-hover-guard", "clientVersion": "0.4.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            },
            timeout=timeout_sn,
        )
        if r.status_code == 200:
            eslesmeler = r.json().get("matches", [])
            if eslesmeler:
                sonuc["matched"] = True
                sonuc["threat_types"] = sorted({m.get("threatType", "THREAT") for m in eslesmeler})
        else:
            sonuc["error"] = f"GSB HTTP {r.status_code}"
    except Exception as e:
        sonuc["error"] = str(e)

    store.set_cache(cache_key, "gsb", sonuc, ttl_sn=6 * 3600)
    return sonuc


def check_virustotal(url: str, store: ThreatIntelStore, timeout_sn: float = 2.5) -> dict[str, Any]:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {"enabled": False, "matched": False}

    cache_key = f"vt:{url_normalize_et(url)}"
    cached = store.get_cache(cache_key)
    if cached:
        cached["from_cache"] = True
        return cached

    sonuc: dict[str, Any] = {
        "enabled": True,
        "matched": False,
        "malicious": 0,
        "suspicious": 0,
        "error": None,
        "from_cache": False,
    }
    try:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        r = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key, "User-Agent": USER_AGENT},
            timeout=timeout_sn,
        )
        if r.status_code == 200:
            istatistik = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            mal = int(istatistik.get("malicious", 0))
            sus = int(istatistik.get("suspicious", 0))
            sonuc["malicious"] = mal
            sonuc["suspicious"] = sus
            sonuc["matched"] = (mal >= 2) or (mal >= 1 and sus >= 2)
        elif r.status_code == 404:
            sonuc["not_found"] = True
        else:
            sonuc["error"] = f"VT HTTP {r.status_code}"
    except Exception as e:
        sonuc["error"] = str(e)

    store.set_cache(cache_key, "vt", sonuc, ttl_sn=6 * 3600)
    return sonuc


# =====================================================================
# 5D. İsteğe Bağlı Güvenli HTML/Form Derin Sayfa İnceleyici (JS Çalıştırmaz)
# =====================================================================
class _GuvenliHtmlAnalizci(HTMLParser):
    def __init__(self, sayfa_url: str):
        super().__init__()
        self.sayfa_url = sayfa_url
        self.sayfa_kok = kok_alan_adi_getir(sayfa_url)
        self._in_title = False
        self._in_heading = False
        self.title_parcalar: list[str] = []
        self.heading_parcalar: list[str] = []
        self.form_sayisi = 0
        self.sifre_alani_sayisi = 0
        self.hassas_alanlar: set[str] = set()
        self.dis_form_hedefleri: list[str] = []
        self.meta_refresh_hedef: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "title":
            self._in_title = True
        elif t in ("h1", "h2"):
            self._in_heading = True
        elif t == "form":
            self.form_sayisi += 1
            action = attr_map.get("action", "").strip()
            if action and not action.startswith(("#", "javascript:")):
                tam_hedef = urljoin(self.sayfa_url, action)
                hedef_kok = kok_alan_adi_getir(tam_hedef)
                if hedef_kok and self.sayfa_kok and hedef_kok != self.sayfa_kok:
                    self.dis_form_hedefleri.append(hedef_kok)
        elif t == "input":
            tip = attr_map.get("type", "").lower()
            birlesik = " ".join(
                [
                    attr_map.get("name", ""),
                    attr_map.get("id", ""),
                    attr_map.get("placeholder", ""),
                    attr_map.get("autocomplete", ""),
                ]
            ).lower()
            if tip == "password":
                self.sifre_alani_sayisi += 1
            for kelime in HASSAS_FORM_ALANLARI:
                if kelime in birlesik:
                    self.hassas_alanlar.add(kelime)
        elif t == "meta":
            if attr_map.get("http-equiv", "").lower() == "refresh":
                icerik = attr_map.get("content", "")
                eslesme = re.search(r"url\s*=\s*['\"]?([^'\"\s;>]+)", icerik, re.IGNORECASE)
                if eslesme:
                    self.meta_refresh_hedef = urljoin(self.sayfa_url, eslesme.group(1).strip())

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t in ("h1", "h2"):
            self._in_heading = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parcalar.append(data)
        elif self._in_heading and len(self.heading_parcalar) < 12:
            self.heading_parcalar.append(data)


def analyze_html_content(html_text: str, page_url: str) -> dict[str, Any]:
    """İndirilen ham HTML metnini JS çalıştırmadan analiz eder (form, şifre, marka taklidi, meta-refresh)."""
    analizci = _GuvenliHtmlAnalizci(page_url)
    try:
        analizci.feed(html_text)
    except Exception:
        pass

    baslik = re.sub(r"\s+", " ", "".join(analizci.title_parcalar)).strip()[:140]
    basliklar_metin = re.sub(r"\s+", " ", " ".join(analizci.heading_parcalar)).strip()[:240]
    inceleme_metni = f"{baslik} {basliklar_metin}".lower()
    inceleme_temiz = re.sub(r"[^a-z0-9çğıöşü\s]", " ", inceleme_metni)
    kok_domain = kok_alan_adi_getir(page_url)

    # Sayfa başlığında / H1-H2'de ünlü bir marka adı geçiyor ama alan adı resmi değil mi?
    icerik_marka_taklidi = None
    for marka in MARKA_LISTESI:
        if kok_domain in marka["resmi"]:
            icerik_marka_taklidi = None
            break
        ad_kucuk = marka["ad"].lower()
        if ad_kucuk in inceleme_metni or any(
            (len(k) >= 5 and k in inceleme_temiz.replace(" ", "")) for k in marka["anahtarlar"]
        ):
            # Vikipedi, GitHub vb. resmi bilgi sitelerinde marka adının başlıkta geçmesi normaldir
            if kok_domain not in {"wikipedia.org", "wikimedia.org", "github.com", "youtube.com", "reddit.com"}:
                icerik_marka_taklidi = marka["ad"]
                break

    dis_hedefler = sorted(set(analizci.dis_form_hedefleri))
    meta_farkli_domain = False
    if analizci.meta_refresh_hedef:
        meta_kok = kok_alan_adi_getir(analizci.meta_refresh_hedef)
        meta_farkli_domain = bool(meta_kok and kok_domain and meta_kok != kok_domain)

    risk_artis = 0.0
    bulgular: list[str] = []

    if dis_hedefler and (analizci.sifre_alani_sayisi > 0 or analizci.hassas_alanlar):
        risk_artis += 45.0
        bulgular.append(f"Form veriyi farklı bir alan adına gönderiyor ({dis_hedefler[0]})")
    elif dis_hedefler:
        risk_artis += 15.0
        bulgular.append(f"Sayfadaki form dış bir alan adına bağlı ({dis_hedefler[0]})")

    if icerik_marka_taklidi and (analizci.sifre_alani_sayisi > 0 or analizci.hassas_alanlar):
        risk_artis += 45.0
        bulgular.append(f'Sayfa içeriği "{icerik_marka_taklidi}" giriş/doğrulama ekranını taklit ediyor')
    elif icerik_marka_taklidi:
        risk_artis += 20.0
        bulgular.append(f'Sayfa başlığı "{icerik_marka_taklidi}" markasını kullanıyor (resmi alan adı değil)')

    if analizci.sifre_alani_sayisi > 0 and kok_domain not in {d for m in MARKA_LISTESI for d in m["resmi"]}:
        risk_artis += 12.0
        bulgular.append("Sayfada şifre giriş formu tespit edildi")

    if analizci.hassas_alanlar and kok_domain not in {d for m in MARKA_LISTESI for d in m["resmi"]}:
        risk_artis += 18.0
        bulgular.append("Sayfada kart / TC Kimlik / doğrulama kodu formu tespit edildi")

    if meta_farkli_domain:
        risk_artis += 18.0
        bulgular.append("Sayfa gizli meta-refresh ile başka bir siteye yönlendiriyor")

    return {
        "scanned": True,
        "title": baslik or None,
        "form_count": analizci.form_sayisi,
        "password_fields": analizci.sifre_alani_sayisi,
        "sensitive_fields": sorted(analizci.hassas_alanlar),
        "cross_domain_form_targets": dis_hedefler,
        "content_brand_spoof": icerik_marka_taklidi,
        "meta_refresh_target": analizci.meta_refresh_hedef if meta_farkli_domain else None,
        "risk_boost": risk_artis,
        "findings": bulgular,
    }


def deep_scan_page(url: str, store: ThreatIntelStore, max_bytes: int = 262_144, timeout_sn: float = 4.0) -> dict[str, Any]:
    """Kullanıcı açıkça istediğinde sayfayı SSRF-korumalı, çerezsiz ve JS çalıştırmadan inceler."""
    cache_key = f"deepscan:{url_normalize_et(url)}"
    cached = store.get_cache(cache_key)
    if cached:
        cached["from_cache"] = True
        return cached

    mevcut = url
    zincir = [url]
    for _ in range(4):
        parca = urlparse(mevcut)
        if parca.scheme.lower() not in ("http", "https"):
            return {"scanned": False, "error": "Yalnızca http/https adresleri taranabilir.", "risk_boost": 0.0, "findings": []}
        ozel_mi, _ = _host_ssrf_kontrol(parca.hostname or "")
        if ozel_mi:
            return {
                "scanned": False,
                "ssrf_blocked": True,
                "error": "Yerel/özel ağ adresine derin tarama güvenlik gereği engellendi.",
                "risk_boost": 35.0,
                "findings": ["Yerel/özel ağ adresine yönlendirme engellendi (SSRF koruması)"],
            }
        try:
            with requests.get(
                mevcut,
                allow_redirects=False,
                timeout=timeout_sn,
                stream=True,
                headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"},
            ) as r:
                konum = r.headers.get("Location")
                if r.status_code in (301, 302, 303, 307, 308) and konum:
                    sonraki = urljoin(mevcut, konum.strip())
                    if sonraki in zincir:
                        break
                    zincir.append(sonraki)
                    mevcut = sonraki
                    continue

                icerik_tipi = (r.headers.get("Content-Type") or "").lower()
                if "html" not in icerik_tipi:
                    sonuc = {
                        "scanned": True,
                        "final_url": mevcut,
                        "status_code": r.status_code,
                        "content_type": icerik_tipi.split(";")[0].strip() or "unknown",
                        "title": None,
                        "risk_boost": 0.0,
                        "findings": [f"HTML sayfası değil (İçerik türü: {icerik_tipi.split(';')[0].strip() or 'bilinmiyor'})"],
                        "from_cache": False,
                    }
                    store.set_cache(cache_key, "deepscan", sonuc, ttl_sn=3600)
                    return sonuc

                parcalar = []
                okunan = 0
                for blok in r.iter_content(chunk_size=16384):
                    if not blok:
                        break
                    parcalar.append(blok)
                    okunan += len(blok)
                    if okunan >= max_bytes:
                        break
                ham_html = b"".join(parcalar).decode(r.encoding or "utf-8", errors="replace")
                sonuc = analyze_html_content(ham_html, mevcut)
                sonuc["final_url"] = mevcut
                sonuc["status_code"] = r.status_code
                sonuc["redirect_hops"] = len(zincir) - 1
                sonuc["from_cache"] = False
                store.set_cache(cache_key, "deepscan", sonuc, ttl_sn=3600)
                return sonuc
        except Exception as e:
            return {"scanned": False, "final_url": mevcut, "error": str(e), "risk_boost": 0.0, "findings": []}

    return {"scanned": False, "final_url": mevcut, "error": "Çok fazla yönlendirme.", "risk_boost": 15.0, "findings": ["Aşırı yönlendirme zinciri tespit edildi"]}


# =====================================================================
# 6. Hibrit Karar Motoru (ML + Faz 1 & Faz 2 Gerçek Güvenlik Kontrolleri)
# =====================================================================
def _turkce_utf8_kodlu_mu(url: str) -> bool:
    kucuk = url.lower()
    return any(kod in kucuk for kod in TURKCE_UTF8_KODLAR)


def heuristic_lexical_score(ozellikler: dict[str, Any]) -> float:
    """ML model dosyası yoksa yedek sözlüksel puanlama üretir (0-100)."""
    puan = 8.0
    if ozellikler.get("ip_adresi_mi"):
        puan += 45.0
    if ozellikler.get("at_sayisi", 0) > 0:
        puan += 45.0
    if ozellikler.get("punycode_mi"):
        puan += 30.0
    if not ozellikler.get("https_mi"):
        puan += 15.0
    if not ozellikler.get("yaygin_uzanti_mi"):
        puan += 14.0
    puan += min(ozellikler.get("alt_alan_adi_sayisi", 0) * 10.0, 28.0)
    puan += min(ozellikler.get("supheli_kelime_sayisi", 0) * 12.0, 36.0)
    if ozellikler.get("url_uzunluk", 0) > 80:
        puan += 10.0
    if ozellikler.get("domain_entropi", 0) > 3.7:
        puan += 10.0
    if ozellikler.get("ardisik_unsuz_max", 0) >= 5:
        puan += 12.0
    if ozellikler.get("salt_rakam_yol_mi"):
        puan += 10.0
    if ozellikler.get("uuid_var_mi"):
        puan -= 8.0
    return round(max(1.0, min(99.0, puan)), 2)


def run_security_pipeline(
    url: str,
    ml_score: float | None,
    ozellikler: dict[str, Any],
    store: ThreatIntelStore,
    deep: bool = False,
    score_url_fn: Any = None,
) -> dict[str, Any]:
    """Faz 1 güvenlik kontrollerini çalıştırıp ML skoruyla birleştirir."""
    hedef_url = url
    redirect_info: dict[str, Any] = {
        "is_shortener": is_shortener_url(url),
        "resolved": False,
        "final_url": url,
        "hops": 0,
        "ssrf_blocked": False,
    }

    # Önbellekte daha önce çözülmüş redirect varsa fast modda bile kullan
    if redirect_info["is_shortener"]:
        cached_redir = store.get_cache(f"redirect:{url_normalize_et(url)}")
        if cached_redir:
            redirect_info = cached_redir
            redirect_info["from_cache"] = True
            hedef_url = redirect_info.get("final_url") or url
        elif deep:
            redirect_info = resolve_short_url(url, store)
            hedef_url = redirect_info.get("final_url") or url

    # Yönlendirme farklı bir hedef URL'ye ulaştıysa 44 özellik + ML tahminini o gerçek hedef için yeniden hesapla
    if hedef_url != url and score_url_fn is not None and not redirect_info.get("ssrf_blocked"):
        try:
            ozellikler, ml_score = score_url_fn(hedef_url)
        except Exception:
            pass

    # Hızlı yerel kontroller (< 2 ms)
    threat_orig = store.lookup_threat(url)
    threat_final = store.lookup_threat(hedef_url) if hedef_url != url else threat_orig
    threat_info = threat_orig if threat_orig.get("matched") else threat_final

    brand_info = check_brand_impersonation(hedef_url)
    download_info = check_dangerous_download(hedef_url)

    # DNS / TLS / RDAP / Harici API'ler: önce önbellekten bak; deep=True ise eksikleri paralel sorgula
    parca_hedef = urlparse(hedef_url)
    host_hedef = (parca_hedef.hostname or "").lower()
    scheme_hedef = (parca_hedef.scheme or "http").lower()
    kok_hedef = kok_alan_adi_getir(hedef_url)

    dns_tls_info = store.get_cache(f"dnstls:{scheme_hedef}:{host_hedef}") if host_hedef else None
    rdap_info = store.get_cache(f"rdap:{kok_hedef}") if kok_hedef else None
    gsb_info = store.get_cache(f"gsb:{url_normalize_et(hedef_url)}")
    vt_info = store.get_cache(f"vt:{url_normalize_et(hedef_url)}")

    if dns_tls_info:
        dns_tls_info["from_cache"] = True
    if rdap_info:
        rdap_info["from_cache"] = True
    if gsb_info:
        gsb_info["from_cache"] = True
    if vt_info:
        vt_info["from_cache"] = True

    if deep:
        with ThreadPoolExecutor(max_workers=4) as havuz:
            f_dnstls = havuz.submit(check_dns_and_tls, hedef_url, store) if dns_tls_info is None else None
            f_rdap = havuz.submit(check_rdap_domain_age, hedef_url, store) if rdap_info is None else None
            f_gsb = havuz.submit(check_google_safe_browsing, hedef_url, store) if gsb_info is None else None
            f_vt = havuz.submit(check_virustotal, hedef_url, store) if vt_info is None else None
            if f_dnstls is not None:
                dns_tls_info = f_dnstls.result()
            if f_rdap is not None:
                rdap_info = f_rdap.result()
            if f_gsb is not None:
                gsb_info = f_gsb.result()
            if f_vt is not None:
                vt_info = f_vt.result()
    else:
        # IP literal ise ağa çıkmadan yerel olarak değerlendir
        try:
            ip_obj = ipaddress.ip_address(host_hedef)
            dns_tls_info = {
                "dns_resolved": True,
                "is_ip_literal": True,
                "ips": [str(ip_obj)],
                "private_ip": ozel_veya_yerel_ip_mi(str(ip_obj)),
                "tls_checked": False,
                "from_cache": False,
            }
        except ValueError:
            pass

    # ---------------- Hibrit Puanlama & Türkçe Gerekçe Üretimi ----------------
    taban_puan = float(ml_score) if ml_score is not None else heuristic_lexical_score(ozellikler)
    puan = taban_puan
    gerekceler: list[str] = []

    # 1) Bilinen Kara Liste & Harici Tehdit İstihbaratı Eşleşmeleri (en kesin sinyaller)
    if threat_info.get("matched"):
        kaynak = threat_info.get("source", "tehdit listesi")
        tip = "zararlı yazılım" if threat_info.get("threat_type") == "malware" else "oltalama"
        if threat_info.get("match_type") == "exact_url":
            puan = max(puan, 98.0)
            gerekceler.append(f"Bilinen {tip} veritabanında kayıtlı ({kaynak})")
        else:
            puan = max(puan, 84.0)
            gerekceler.append(f"Alan adı daha önce {tip} listesinde raporlanmış ({kaynak})")

    if gsb_info and gsb_info.get("matched"):
        puan = max(puan, 98.0)
        tipler = ", ".join(gsb_info.get("threat_types", [])) or "TEHDİT"
        gerekceler.append(f"Google Safe Browsing tehdit olarak işaretledi ({tipler})")

    if vt_info and vt_info.get("matched"):
        puan = max(puan, 95.0)
        gerekceler.append(f"VirusTotal: {vt_info.get('malicious', 0)} güvenlik motoru zararlı buldu")

    # 1B) Tehlikeli İndirme / Çift Uzantı Koruması
    if download_info.get("risky_download"):
        if download_info.get("severity") == "critical":
            puan = max(puan, 96.0)
        elif download_info.get("severity") == "high":
            if brand_info.get("is_official"):
                puan = max(puan, 28.0)
            else:
                puan = max(puan + 38.0, 76.0)
        else:
            puan = max(puan + 20.0, 48.0)
        if download_info.get("reason"):
            gerekceler.append(download_info["reason"])

    # 2) Yönlendirme / Kısaltılmış Link
    if redirect_info.get("ssrf_blocked"):
        puan = max(puan, 92.0)
        gerekceler.append("Kısaltılmış link yerel/özel ağ adresine yönlendiriyor")
    elif redirect_info.get("resolved") and hedef_url != url:
        hedef_ozet = hedef_url if len(hedef_url) <= 55 else hedef_url[:52] + "..."
        gerekceler.append(f"Kısaltılmış link → {hedef_ozet}")
    elif redirect_info.get("is_shortener") and not deep:
        gerekceler.append("Kısaltılmış bağlantı (gerçek hedef çözümleniyor...)")

    # 3) Marka Taklidi / Resmi Alan Adı
    # Paylaşımlı kullanıcı-içeriği alt alan adları (sites.google.com, docs.google.com, github.io vb.)
    # saldırganlarca sıkça kötüye kullanıldığı için asla "Resmi alan adı indirimi" almaz!
    paylasimli_ugc_mi = (
        host_hedef in PAYLASIMLI_DOMAINLER
        or host_hedef.startswith(("sites.google.", "docs.google.", "drive.google.", "storage.googleapis."))
        or kok_hedef in {"github.io", "gitlab.io", "pages.dev", "web.app", "firebaseapp.com", "blogspot.com"}
    )
    if brand_info.get("impersonated"):
        puan = max(puan + 32.0, 82.0)
        if brand_info.get("reason"):
            gerekceler.append(brand_info["reason"])
    elif (
        brand_info.get("is_official")
        and not paylasimli_ugc_mi
        and not threat_info.get("matched")
        and not download_info.get("risky_download")
        and ozellikler.get("at_sayisi", 0) == 0
    ):
        # Resmi alan adı (örn. en.wikipedia.org/CreateAccount, turkiye.gov.tr, github.com/login)
        if kok_hedef not in PAYLASIMLI_DOMAINLER and ozellikler.get("https_mi"):
            puan = round(max(1.0, min(puan * 0.35, 14.0)), 2)
        elif _turkce_utf8_kodlu_mu(hedef_url):
            puan = min(puan, 14.0)
        else:
            puan = max(1.0, puan - 15.0)
        gerekceler.append(f'Resmi "{brand_info["brand"]}" alan adı doğrulandı')

    # 4) RDAP Alan Adı Yaşı
    if rdap_info and rdap_info.get("domain_age_days") is not None:
        yas = rdap_info["domain_age_days"]
        if yas <= 14:
            puan = max(puan + 30.0, 72.0)
            gerekceler.append(f"Alan adı yalnızca {yas} gün önce açılmış (çok yeni)")
        elif yas <= 30:
            puan += 22.0
            gerekceler.append(f"Alan adı {yas} günlük (yeni tescil)")
        elif yas <= 90:
            puan += 10.0
            gerekceler.append(f"Alan adı 3 aydan yeni ({yas} günlük)")
        elif yas >= 730 and not brand_info.get("impersonated") and not threat_info.get("matched"):
            puan = max(1.0, puan - 10.0)
            yil = yas // 365
            gerekceler.append(f"Köklü alan adı ({yil}+ yıllık)")

    # 5) DNS ve TLS Sertifikası
    if dns_tls_info:
        if dns_tls_info.get("private_ip"):
            puan = max(puan + 25.0, 75.0)
            gerekceler.append("Yerel/özel ağ IP adresine işaret ediyor")
        elif dns_tls_info.get("dns_resolved") is False:
            puan += 12.0
            gerekceler.append("Alan adı DNS'te çözümlenemedi (aktif değil)")

        if dns_tls_info.get("tls_checked") and dns_tls_info.get("tls_valid") is False:
            puan = max(puan + 28.0, 70.0)
            gerekceler.append("SSL/TLS sertifikası geçersiz veya güvenilir değil")
        elif (
            dns_tls_info.get("tls_valid") is True
            and dns_tls_info.get("tls_cert_age_days") is not None
            and dns_tls_info["tls_cert_age_days"] <= 7
            and rdap_info
            and rdap_info.get("domain_age_days") is not None
            and rdap_info["domain_age_days"] <= 30
        ):
            puan += 8.0
            gerekceler.append(f"SSL sertifikası çok yeni ({dns_tls_info['tls_cert_age_days']} günlük)")

    # 6) Şeffaf Sözlüksel Gerekçeler (Kullanıcıya NEDEN bilgisi)
    if ozellikler.get("at_sayisi", 0) > 0:
        puan = max(puan, 88.0)
        gerekceler.append("URL içinde '@' yönlendirme hilesi var")
    if ozellikler.get("ip_adresi_mi") and not any("IP adresine" in g for g in gerekceler):
        puan = max(puan, 80.0)
        gerekceler.append("Alan adı yerine doğrudan IP adresi kullanılmış")
    if ozellikler.get("punycode_mi"):
        puan = max(puan + 20.0, 68.0)
        gerekceler.append("Sahte/benzer karakterli (Punycode) alan adı")
    if not ozellikler.get("https_mi"):
        if ozellikler.get("supheli_kelime_sayisi", 0) > 0:
            puan += 12.0
            gerekceler.append("Şifresiz HTTP üzerinden hassas/giriş bağlantısı")
        elif puan >= 20.0:
            gerekceler.append("Şifresiz HTTP bağlantısı")
    if ozellikler.get("alt_alan_adi_sayisi", 0) >= 3 and not brand_info.get("is_official"):
        gerekceler.append(f"Çok katmanlı alt alan adı ({ozellikler['alt_alan_adi_sayisi']} seviye)")
    if ozellikler.get("supheli_kelime_sayisi", 0) >= 2 and not brand_info.get("is_official"):
        gerekceler.append("URL'de birden fazla giriş/doğrulama ifadesi var")

    # Türkçe UTF-8 yüzde kodlamalı normal linklerde aşırı Sarı uyarısını yumuşat
    if (
        _turkce_utf8_kodlu_mu(hedef_url)
        and not threat_info.get("matched")
        and not brand_info.get("impersonated")
        and ozellikler.get("at_sayisi", 0) == 0
        and ozellikler.get("ip_adresi_mi", 0) == 0
        and 20.0 <= puan < 50.0
    ):
        puan = round(puan * 0.65, 2)

    puan = round(max(0.0, min(100.0, puan)), 2)

    # 2. aşama (canlı ağ kontrolü) önerilmeli mi?
    ag_eksik = (dns_tls_info is None) or (rdap_info is None) or (redirect_info.get("is_shortener") and not redirect_info.get("resolved"))
    deep_oner = (
        not deep
        and ag_eksik
        and not threat_info.get("matched")
        and not (brand_info.get("is_official") and not redirect_info.get("is_shortener"))
        and not bool(ozellikler.get("ip_adresi_mi"))
    )

    # En önemli 3 gerekçeyi döndür (rozet sade ve okunaklı kalsın)
    benzersiz_gerekceler = list(dict.fromkeys(gerekceler))[:3]

    return {
        "final_score": puan,
        "ml_score": round(ml_score, 2) if ml_score is not None else None,
        "final_url": hedef_url,
        "reasons": benzersiz_gerekceler,
        "deep_check_recommended": deep_oner,
        "checks": {
            "threat_intel": threat_info,
            "brand": brand_info,
            "download": download_info,
            "redirect": redirect_info,
            "dns_tls": dns_tls_info,
            "rdap": rdap_info,
            "google_safe_browsing": gsb_info,
            "virustotal": vt_info,
        },
    }
