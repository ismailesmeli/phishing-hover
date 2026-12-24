from contextlib import asynccontextmanager
import os
from pathlib import Path
import sys
import time
from typing import Any

import joblib
import pandas as pd
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

PROJE_KOKU = Path(__file__).resolve().parent.parent
if str(PROJE_KOKU) not in sys.path:
    sys.path.insert(0, str(PROJE_KOKU))

from backend.security_checks import (
    ThreatIntelStore,
    deep_scan_page,
    load_dotenv_if_present,
    run_security_pipeline,
)
from ml.features import ozellik_cikar

MODEL_YOLU = PROJE_KOKU / "ml" / "best_model.joblib"
durum: dict[str, Any] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Servis açılırken .env, ML modeli (varsa) ve SQLite tehdit veritabanını hazırlar."""
    load_dotenv_if_present()
    store = ThreatIntelStore()
    durum["store"] = store

    # Lokal phish_pool.csv varsa başlangıçta SQLite'a aktar (boşsa)
    if store.stats()["threat_count"] == 0:
        aktarilan = store.import_local_pool()
        if aktarilan:
            print(f"[Backend] Yerel havuzdan {aktarilan} tehdit kaydı yüklendi.")

    if MODEL_YOLU.exists():
        paket = joblib.load(MODEL_YOLU)
        durum["model"] = paket["model"]
        durum["model_adi"] = paket["model_adi"]
        durum["sutunlar"] = paket["ozellik_sutunlari"]
        durum["ml_available"] = True
        print(f"[Backend] Model yüklendi: {durum['model_adi']} ({len(durum['sutunlar'])} özellik)")
    else:
        durum["model"] = None
        durum["model_adi"] = "Heuristic-Fallback (best_model.joblib bekleniyor)"
        durum["sutunlar"] = []
        durum["ml_available"] = False
        print(f"[Backend] UYARI: {MODEL_YOLU} bulunamadı. Yedek sözlüksel skorlama + gerçek zamanlı güvenlik kontrolleriyle çalışılıyor.")

    istatistik = store.stats()
    print(
        f"[Backend] Tehdit İstihbaratı hazır: {istatistik['threat_count']} tehdit kaydı, "
        f"{istatistik['cache_count']} önbellek kaydı."
    )
    yield
    durum.clear()


app = FastAPI(
    title="Phishing Hover Guard API",
    description="Tıklama öncesi hibrit URL + gerçek zamanlı güvenlik + isteğe bağlı derin sayfa analiz servisi (v0.4.0)",
    version="0.4.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


class TahminIstegi(BaseModel):
    url: str
    deep: bool = False

    @field_validator("url")
    @classmethod
    def url_dogrula(cls, deger: str) -> str:
        temiz = deger.strip()
        kucuk = temiz.lower()
        if not (kucuk.startswith("http://") or kucuk.startswith("https://")):
            raise ValueError("URL 'http://' veya 'https://' ile başlamalıdır.")
        return temiz


class TahminYaniti(BaseModel):
    url: str
    final_url: str
    risk_score: float
    ml_score: float | None = None
    risk_level: str
    color: str
    label_tr: str
    model: str
    mode: str
    latency_ms: float
    reasons: list[str] = Field(default_factory=list)
    deep_check_recommended: bool = False
    checks: dict[str, Any] = Field(default_factory=dict)


def risk_siniflandir(puan: float):
    """TÜBİTAK önerisindeki 0-19 Yeşil, 20-64 Sarı, 65-100 Kırmızı eşikleri."""
    if puan < 20.0:
        return "low", "green", "Düşük Risk"
    if puan < 65.0:
        return "medium", "yellow", "Orta Risk"
    return "high", "red", "Yüksek Risk"


def _ml_puanla(url: str) -> tuple[dict[str, Any], float | None]:
    ozellikler = ozellik_cikar(url)
    if durum.get("ml_available") and durum.get("model") is not None:
        satir = pd.DataFrame([ozellikler])[durum["sutunlar"]]
        olasilik = float(durum["model"].predict_proba(satir)[0][1] * 100.0)
        return ozellikler, olasilik
    return ozellikler, None


@app.get("/health")
def saglik_kontrolu():
    store: ThreatIntelStore | None = durum.get("store")
    return {
        "status": "ok",
        "version": "0.4.0",
        "ml_available": durum.get("ml_available", False),
        "model": durum.get("model_adi"),
        "feature_count": len(durum.get("sutunlar", [])) or 44,
        "threat_intel": store.stats() if store else {},
        "active_integrations": {
            "google_safe_browsing": bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()),
            "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip()),
            "urlhaus": bool(os.getenv("URLHAUS_AUTH_KEY", "").strip()),
            "rdap_domain_age": True,
            "zero_path_tls": True,
            "brand_impersonation": True,
            "dangerous_download_guard": True,
            "on_demand_deep_scan": True,
        },
    }


@app.post("/feeds/update")
def tehdit_akislarini_guncelle():
    """Canlı OpenPhish + Phishing.Database + (varsa) URLhaus akışlarını indirip SQLite'ı günceller."""
    store: ThreatIntelStore = durum["store"]
    baslangic = time.perf_counter()
    ozet = store.sync_live_feeds()
    ozet["latency_ms"] = round((time.perf_counter() - baslangic) * 1000.0, 2)
    return ozet


@app.post("/predict", response_model=TahminYaniti)
def url_tahmin_et(istek: TahminIstegi):
    """2 aşamalı hibrit analiz:
    - deep=False (varsayılan, <10 ms): 44 özellik + ML + SQLite Kara Liste + Marka Taklidi + Dosya Koruması
    - deep=True (~150-600 ms): Canlı Redirect + DNS + Sıfır-Path TLS + RDAP Domain Yaşı + GSB/VirusTotal
    """
    baslangic = time.perf_counter()
    store: ThreatIntelStore = durum["store"]

    ozellikler, ml_puan = _ml_puanla(istek.url)
    sonuc = run_security_pipeline(
        url=istek.url,
        ml_score=ml_puan,
        ozellikler=ozellikler,
        store=store,
        deep=istek.deep,
        score_url_fn=_ml_puanla,
    )

    puan = sonuc["final_score"]
    seviye, renk, etiket = risk_siniflandir(puan)
    gecikme_ms = round((time.perf_counter() - baslangic) * 1000.0, 2)

    return TahminYaniti(
        url=istek.url,
        final_url=sonuc["final_url"],
        risk_score=puan,
        ml_score=sonuc["ml_score"],
        risk_level=seviye,
        color=renk,
        label_tr=etiket,
        model=durum.get("model_adi", "unknown"),
        mode="deep" if istek.deep else "fast",
        latency_ms=gecikme_ms,
        reasons=sonuc["reasons"],
        deep_check_recommended=sonuc["deep_check_recommended"],
        checks=sonuc["checks"],
    )


@app.post("/deep-scan", response_model=TahminYaniti)
def derin_sayfa_tara(istek: TahminIstegi):
    """Yalnızca kullanıcının açık isteğiyle çalışan SSRF-korumalı, JS çalıştırmayan derin sayfa analizi."""
    baslangic = time.perf_counter()
    store: ThreatIntelStore = durum["store"]

    ozellikler, ml_puan = _ml_puanla(istek.url)
    sonuc = run_security_pipeline(
        url=istek.url,
        ml_score=ml_puan,
        ozellikler=ozellikler,
        store=store,
        deep=True,
        score_url_fn=_ml_puanla,
    )

    hedef = sonuc["final_url"]
    sayfa_tarama = deep_scan_page(hedef, store)

    puan = sonuc["final_score"] + float(sayfa_tarama.get("risk_boost", 0.0))
    puan = round(max(0.0, min(100.0, puan)), 2)

    # Derin sayfa bulgularını öncelikli olarak gerekçelerin başına ekle
    birlesik_gerekceler = list(dict.fromkeys((sayfa_tarama.get("findings") or []) + sonuc["reasons"]))[:5]
    seviye, renk, etiket = risk_siniflandir(puan)
    gecikme_ms = round((time.perf_counter() - baslangic) * 1000.0, 2)

    checks = dict(sonuc["checks"])
    checks["page_scan"] = sayfa_tarama

    return TahminYaniti(
        url=istek.url,
        final_url=sayfa_tarama.get("final_url") or hedef,
        risk_score=puan,
        ml_score=sonuc["ml_score"],
        risk_level=seviye,
        color=renk,
        label_tr=etiket,
        model=durum.get("model_adi", "unknown"),
        mode="deep-scan",
        latency_ms=gecikme_ms,
        reasons=birlesik_gerekceler,
        deep_check_recommended=False,
        checks=checks,
    )
