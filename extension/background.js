// Phishing Hover Guard - Arka Plan Servis İşçisi v0.4.0
// FastAPI Köprüsü + 2 Aşamalı Önbellek + İstatistik/Geçmiş + Sağ Tık Derin Tarama
const API_BASE = "http://127.0.0.1:8000";
const ortakOnbellek = new Map();
const MAX_ONBELLEK = 1000;
const MENU_ID_DERIN_TARA = "phg-derin-tara";

const VARSAYILAN_AYARLAR = {
  enabled: true,
  clickShield: true,
  whitelist: [],
};

const VARSAYILAN_ISTATISTIK = {
  total: 0,
  green: 0,
  yellow: 0,
  red: 0,
};

function anahtarUret(url) {
  return url.trim().replace(/\/+$/, "");
}

function onbellegeKaydet(anahtar, veri) {
  if (ortakOnbellek.size >= MAX_ONBELLEK && !ortakOnbellek.has(anahtar)) {
    const ilkAnahtar = ortakOnbellek.keys().next().value;
    ortakOnbellek.delete(ilkAnahtar);
  }
  ortakOnbellek.set(anahtar, veri);
}

async function depodanOku() {
  const veri = await chrome.storage.local.get(["ayarlar", "istatistik", "gecmis"]);
  return {
    ayarlar: { ...VARSAYILAN_AYARLAR, ...(veri.ayarlar || {}) },
    istatistik: { ...VARSAYILAN_ISTATISTIK, ...(veri.istatistik || {}) },
    gecmis: Array.isArray(veri.gecmis) ? veri.gecmis : [],
  };
}

async function analizKaydet(veri) {
  try {
    const { istatistik, gecmis } = await depodanOku();
    const anahtar = anahtarUret(veri.url);
    const oncekiIdx = gecmis.findIndex((g) => anahtarUret(g.url) === anahtar);

    // Aynı URL'nin 2. aşama güncellemesi toplam sayacı çift artırmasın
    if (oncekiIdx === -1) {
      istatistik.total += 1;
      if (veri.color === "green") istatistik.green += 1;
      else if (veri.color === "yellow") istatistik.yellow += 1;
      else if (veri.color === "red") istatistik.red += 1;
    } else {
      const eskiRenk = gecmis[oncekiIdx].color;
      if (eskiRenk !== veri.color) {
        if (eskiRenk === "green" && istatistik.green > 0) istatistik.green -= 1;
        if (eskiRenk === "yellow" && istatistik.yellow > 0) istatistik.yellow -= 1;
        if (eskiRenk === "red" && istatistik.red > 0) istatistik.red -= 1;
        if (veri.color === "green") istatistik.green += 1;
        if (veri.color === "yellow") istatistik.yellow += 1;
        if (veri.color === "red") istatistik.red += 1;
      }
      gecmis.splice(oncekiIdx, 1);
    }

    gecmis.unshift({
      url: veri.url,
      final_url: veri.final_url,
      risk_score: veri.risk_score,
      color: veri.color,
      label_tr: veri.label_tr,
      mode: veri.mode,
      zaman: Date.now(),
    });

    await chrome.storage.local.set({
      istatistik,
      gecmis: gecmis.slice(0, 25),
    });
  } catch {
    // Depolama hatası akışı kesmesin
  }
}

async function apiSorgula(endpoint, payload, sureLimitiMs) {
  const kontrolcu = new AbortController();
  const zamanAsimi = setTimeout(() => kontrolcu.abort(), sureLimitiMs);
  try {
    const yanit = await fetch(`${API_BASE}${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: kontrolcu.signal,
    });
    clearTimeout(zamanAsimi);
    if (!yanit.ok) {
      throw new Error(`HTTP ${yanit.status}`);
    }
    return await yanit.json();
  } catch (hata) {
    clearTimeout(zamanAsimi);
    throw new Error(hata.name === "AbortError" ? "Servis zaman aşımı" : "Analiz servisi kapalı");
  }
}

// Sağ tık menüsü kurulumu
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID_DERIN_TARA,
      title: "🛡️ Bağlantıyı Derin Tara (Phishing Hover Guard)",
      contexts: ["link"],
    });
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== MENU_ID_DERIN_TARA || !info.linkUrl || !tab || !tab.id) {
    return;
  }
  const url = info.linkUrl;
  if (!/^https?:\/\//i.test(url)) return;

  try {
    chrome.tabs.sendMessage(tab.id, { tip: "DERIN_TARAMA_BASLADI", url });
  } catch {
    // Bazı sistem sekmelerinde content script olmayabilir
  }

  try {
    const veri = await apiSorgula("/deep-scan", { url, deep: true }, 10000);
    onbellegeKaydet(anahtarUret(url), veri);
    await analizKaydet(veri);
    chrome.tabs.sendMessage(tab.id, { tip: "DERIN_TARAMA_SONUC", basarili: true, veri });
  } catch (hata) {
    chrome.tabs.sendMessage(tab.id, {
      tip: "DERIN_TARAMA_SONUC",
      basarili: false,
      url,
      hata: hata.message || "Derin tarama başarısız",
    });
  }
});

chrome.runtime.onMessage.addListener((mesaj, gonderen, yanitGonder) => {
  if (!mesaj || !mesaj.tip) return false;

  if (mesaj.tip === "DURUM_GETIR") {
    depodanOku().then((d) => yanitGonder({ basarili: true, ...d }));
    return true;
  }

  if (mesaj.tip === "AYAR_KAYDET") {
    const yeniAyarlar = { ...VARSAYILAN_AYARLAR, ...(mesaj.ayarlar || {}) };
    chrome.storage.local.set({ ayarlar: yeniAyarlar }).then(() => {
      yanitGonder({ basarili: true, ayarlar: yeniAyarlar });
    });
    return true;
  }

  if (mesaj.tip === "GECMIS_TEMIZLE") {
    chrome.storage.local
      .set({ istatistik: { ...VARSAYILAN_ISTATISTIK }, gecmis: [] })
      .then(() => yanitGonder({ basarili: true }));
    return true;
  }

  if (mesaj.tip === "DERIN_SAYFA_TARA" && mesaj.url) {
    apiSorgula("/deep-scan", { url: mesaj.url, deep: true }, 10000)
      .then(async (veri) => {
        onbellegeKaydet(anahtarUret(mesaj.url), veri);
        await analizKaydet(veri);
        yanitGonder({ basarili: true, veri, kaynak: "deep-scan" });
      })
      .catch((hata) => yanitGonder({ basarili: false, hata: hata.message }));
    return true;
  }

  if (mesaj.tip === "URL_ANALIZ" && mesaj.url) {
    const deep = Boolean(mesaj.deep);
    const anahtar = anahtarUret(mesaj.url);
    const mevcut = ortakOnbellek.get(anahtar);

    if (mevcut && (!deep || mevcut.mode === "deep" || mevcut.mode === "deep-scan" || !mevcut.deep_check_recommended)) {
      yanitGonder({ basarili: true, veri: mevcut, kaynak: "onbellek" });
      return false;
    }

    const sureLimiti = deep ? 7000 : 4000;
    apiSorgula("/predict", { url: mesaj.url, deep }, sureLimiti)
      .then(async (veri) => {
        onbellegeKaydet(anahtar, veri);
        await analizKaydet(veri);
        yanitGonder({ basarili: true, veri, kaynak: deep ? "api-deep" : "api" });
      })
      .catch((hata) => yanitGonder({ basarili: false, hata: hata.message }));
    return true;
  }

  return false;
});
