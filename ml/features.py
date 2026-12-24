import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

import tldextract

EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUPHELI_KELIMELER = (
    "login", "verify", "secure", "account", "update",
    "bank", "signin", "confirm", "password", "wallet",
    "auth", "support", "form", "submit", "invoice",
    "pay", "claim", "voicemsg",
)

YAYGIN_TLD = {
    "com", "org", "net", "edu", "gov", "io", "co", "de", "uk", "fr",
    "tr", "jp", "ru", "br", "it", "nl", "pl", "ca", "au", "es", "ch",
    "se", "be", "at", "cz", "sk", "bg", "in", "si", "dk", "no", "fi",
    "pt", "gr", "ro", "hu", "ie", "nz", "za", "mx", "ar", "cl", "kr",
    "tw", "sg", "hk",
}

UUID_DESENI = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)


def shannon_entropi(metin: str) -> float:
    """Metindeki karakter düzensizliğini (rastgeleliğini) ölçer."""
    if not metin:
        return 0.0
    uzunluk = len(metin)
    return -sum((adet / uzunluk) * math.log2(adet / uzunluk) for adet in Counter(metin).values())


def ip_adresi_mi(hostname: str) -> int:
    """Hostname doğrudan bir IPv4 veya IPv6 adresi ise 1, değilse 0 döner."""
    if not hostname:
        return 0
    try:
        ipaddress.ip_address(hostname)
        return 1
    except ValueError:
        return 0


def ana_alan_adi_getir(url: str) -> str:
    """Alan adına göre grup bazlı eğitim/test ayrımı için kök alan adını döner."""
    temiz_url = str(url).strip()
    ext = EXTRACTOR(temiz_url)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    host = (urlparse(temiz_url).hostname or "").lower()
    return host or temiz_url.lower()


def ozellik_cikar(url: str) -> dict:
    """Tek bir URL'den yalnızca sözlüksel (metinsel) sayısal özellikleri çıkarır."""
    temiz_url = str(url).strip().rstrip("/")
    kucuk_url = temiz_url.lower()
    parca = urlparse(temiz_url)

    hostname = (parca.hostname or "").lower()
    host_nowww = hostname.removeprefix("www.")
    yol = parca.path or ""
    sorgu = parca.query or ""
    ext = EXTRACTOR(temiz_url)

    alt_alanlar = [s for s in ext.subdomain.lower().split(".") if s and s != "www"] if ext.subdomain else []
    sub_metin = ".".join(alt_alanlar)
    www_var_mi = 1 if (ext.subdomain and "www" in ext.subdomain.lower().split(".")) else 0

    domain = ext.domain.lower() if ext.domain else ""
    uzanti = ext.suffix.lower() if ext.suffix else ""
    son_tld = uzanti.split(".")[-1] if uzanti else ""

    harfler_dom = sum(c.isalpha() for c in domain)
    sesliler_dom = sum(c in "aeiou" for c in domain)
    unsuz_dizileri = [len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxyz]+", domain)]
    rakam_dizileri = [len(m) for m in re.findall(r"\d+", temiz_url)]
    yol_parcalari = [seg for seg in yol.split("/") if seg]
    salt_rakam_yol = 1 if any(seg.isdigit() and len(seg) >= 4 for seg in yol_parcalari) else 0
    uuid_var = 1 if UUID_DESENI.search(f"{yol}?{sorgu}") else 0
    tokenlar = [len(t) for t in re.split(r"[/.\-_?=&]", host_nowww + yol) if t]

    url_uzunluk = len(temiz_url)
    rakam_sayisi = sum(c.isdigit() for c in temiz_url)
    host_rakam_sayisi = sum(c.isdigit() for c in host_nowww)
    ozel_toplam = sum(temiz_url.count(ch) for ch in "@_?=%&~+;$,!")
    harf_rakam_gecis = len(re.findall(r"(?:[A-Za-z]\d|\d[A-Za-z])", temiz_url))
    supheli_kelime_sayisi = sum(1 for kelime in SUPHELI_KELIMELER if kelime in kucuk_url)

    return {
        "url_uzunluk": url_uzunluk,
        "hostname_uzunluk": len(host_nowww),
        "domain_uzunluk": len(domain),
        "yol_uzunluk": len(yol),
        "sorgu_uzunluk": len(sorgu),
        "uzanti_uzunluk": len(uzanti),
        "yaygin_uzanti_mi": 1 if son_tld in YAYGIN_TLD else 0,
        "www_var_mi": www_var_mi,
        "alt_alan_adi_sayisi": len(alt_alanlar),
        "sub_tire_sayisi": sub_metin.count("-"),
        "yol_derinligi": len(yol_parcalari),
        "salt_rakam_yol_mi": salt_rakam_yol,
        "uuid_var_mi": uuid_var,
        "en_uzun_token": max(tokenlar) if tokenlar else 0,
        "ortalama_token": (sum(tokenlar) / len(tokenlar)) if tokenlar else 0.0,
        "nokta_sayisi": temiz_url.count("."),
        "host_nokta_sayisi": host_nowww.count("."),
        "tire_sayisi": temiz_url.count("-"),
        "host_tire_sayisi": host_nowww.count("-"),
        "yol_tire_sayisi": yol.count("-"),
        "rakam_sayisi": rakam_sayisi,
        "rakam_orani": rakam_sayisi / url_uzunluk if url_uzunluk > 0 else 0.0,
        "host_rakam_orani": host_rakam_sayisi / len(host_nowww) if host_nowww else 0.0,
        "ardisik_rakam_max": max(rakam_dizileri) if rakam_dizileri else 0,
        "ardisik_unsuz_max": max(unsuz_dizileri) if unsuz_dizileri else 0,
        "harf_rakam_gecis": harf_rakam_gecis,
        "sesli_harf_orani": sesliler_dom / harfler_dom if harfler_dom > 0 else 0.0,
        "url_entropi": shannon_entropi(temiz_url),
        "host_entropi": shannon_entropi(host_nowww),
        "domain_entropi": shannon_entropi(domain),
        "yol_entropi": shannon_entropi(yol),
        "ozel_karakter_toplam": ozel_toplam,
        "at_sayisi": temiz_url.count("@"),
        "alt_cizgi_sayisi": temiz_url.count("_"),
        "soru_isareti_sayisi": temiz_url.count("?"),
        "esittir_sayisi": temiz_url.count("="),
        "slash_sayisi": yol.count("/"),
        "yuzde_sayisi": temiz_url.count("%"),
        "ve_sayisi": temiz_url.count("&"),
        "punycode_mi": 1 if "xn--" in kucuk_url else 0,
        "yol_cift_slash": 1 if "//" in yol else 0,
        "ip_adresi_mi": ip_adresi_mi(hostname),
        "https_mi": 1 if parca.scheme.lower() == "https" else 0,
        "supheli_kelime_sayisi": supheli_kelime_sayisi,
    }