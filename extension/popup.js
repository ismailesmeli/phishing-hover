// Phishing Hover Guard - Popup Kontrol Paneli (v0.4.0)
const API_BASE = "http://127.0.0.1:8000";

const SIMGELER = { green: "🟢", yellow: "🟡", red: "🔴" };

const statusPill = document.getElementById("status-pill");
const statTotal = document.getElementById("stat-total");
const statGreen = document.getElementById("stat-green");
const statYellow = document.getElementById("stat-yellow");
const statRed = document.getElementById("stat-red");
const manualInput = document.getElementById("manual-url");
const btnScanFast = document.getElementById("btn-scan-fast");
const btnScanDeep = document.getElementById("btn-scan-deep");
const manualResult = document.getElementById("manual-result");
const toggleEnabled = document.getElementById("toggle-enabled");
const toggleClickShield = document.getElementById("toggle-click-shield");
const currentDomainLabel = document.getElementById("current-domain-label");
const btnToggleWhitelist = document.getElementById("btn-toggle-whitelist");
const whitelistChips = document.getElementById("whitelist-chips");
const intelSummary = document.getElementById("intel-summary");
const btnUpdateFeeds = document.getElementById("btn-update-feeds");
const historyList = document.getElementById("history-list");
const btnClearHistory = document.getElementById("btn-clear-history");

let aktifDomain = null;
let mevcutWhitelist = [];

function domainCikar(urlStr) {
  try {
    const u = new URL(urlStr);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return null;
  }
}

async function saglikKontrol() {
  try {
    const r = await fetch(`${API_BASE}/health`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const veri = await r.json();
    statusPill.textContent = "🟢 Servis Aktif";
    statusPill.className = "pill pill-ok";

    const dbSayi = veri.threat_intel?.threat_count ?? 0;
    const cacheSayi = veri.threat_intel?.cache_count ?? 0;
    const mlDurum = veri.ml_available ? `ML: ${veri.model}` : "ML: Yedek Sözlüksel + Canlı Güvenlik";
    const aktifApi = [];
    if (veri.active_integrations?.google_safe_browsing) aktifApi.push("GSB");
    if (veri.active_integrations?.virustotal) aktifApi.push("VT");
    if (veri.active_integrations?.urlhaus) aktifApi.push("URLhaus");
    const apiYazi = aktifApi.length > 0 ? ` • API: ${aktifApi.join(", ")}` : "";

    intelSummary.textContent = `Tehdit DB: ${dbSayi} kayıt • Önbellek: ${cacheSayi} • ${mlDurum}${apiYazi}`;
  } catch {
    statusPill.textContent = "🔴 Servis Kapalı";
    statusPill.className = "pill pill-err";
    intelSummary.textContent = "Backend (127.0.0.1:8000) çalışmıyor. PowerShell'den uvicorn ile başlatın.";
  }
}

function arayuzDurumunuYukle() {
  chrome.runtime.sendMessage({ tip: "DURUM_GETIR" }, (yanit) => {
    if (!yanit || !yanit.basarili) return;
    const { istatistik, gecmis, ayarlar } = yanit;

    statTotal.textContent = istatistik.total || 0;
    statGreen.textContent = istatistik.green || 0;
    statYellow.textContent = istatistik.yellow || 0;
    statRed.textContent = istatistik.red || 0;

    toggleEnabled.checked = ayarlar.enabled !== false;
    toggleClickShield.checked = ayarlar.clickShield !== false;
    mevcutWhitelist = Array.isArray(ayarlar.whitelist) ? ayarlar.whitelist : [];
    whitelistCiz();
    gecmisCiz(gecmis || []);
  });
}

function whitelistCiz() {
  whitelistChips.textContent = "";
  for (const dom of mevcutWhitelist) {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = dom;

    const btn = document.createElement("button");
    btn.textContent = "×";
    btn.title = "Güvenilir listeden çıkar";
    btn.addEventListener("click", () => {
      mevcutWhitelist = mevcutWhitelist.filter((d) => d !== dom);
      ayarlariKaydet();
    });
    chip.appendChild(btn);
    whitelistChips.appendChild(chip);
  }

  if (aktifDomain) {
    currentDomainLabel.textContent = `Site: ${aktifDomain}`;
    btnToggleWhitelist.disabled = false;
    const listede = mevcutWhitelist.includes(aktifDomain);
    btnToggleWhitelist.textContent = listede ? "Listeden Çıkar" : "Güvenilir Yap";
  } else {
    currentDomainLabel.textContent = "Aktif sekme: web sayfası değil";
    btnToggleWhitelist.disabled = true;
    btnToggleWhitelist.textContent = "Güvenilir Yap";
  }
}

function gecmisCiz(gecmis) {
  historyList.textContent = "";
  if (!gecmis.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "Henüz analiz yapılmadı.";
    historyList.appendChild(li);
    return;
  }

  for (const kayit of gecmis.slice(0, 8)) {
    const li = document.createElement("li");
    const urlSpan = document.createElement("span");
    urlSpan.className = "hist-url";
    urlSpan.title = kayit.url;
    urlSpan.textContent = `${SIMGELER[kayit.color] || "ℹ️"} ${kayit.url.replace(/^https?:\/\//i, "")}`;

    const scoreSpan = document.createElement("span");
    scoreSpan.className = `hist-score hist-${kayit.color}`;
    scoreSpan.textContent = `%${Math.round(kayit.risk_score)}`;

    li.appendChild(urlSpan);
    li.appendChild(scoreSpan);
    historyList.appendChild(li);
  }
}

function ayarlariKaydet() {
  const ayarlar = {
    enabled: toggleEnabled.checked,
    clickShield: toggleClickShield.checked,
    whitelist: mevcutWhitelist,
  };
  chrome.runtime.sendMessage({ tip: "AYAR_KAYDET", ayarlar }, () => {
    whitelistCiz();
  });
}

function manuelSonucGoster(veri, hataMetni = null) {
  manualResult.classList.remove("hidden", "res-green", "res-yellow", "res-red");
  manualResult.textContent = "";

  if (hataMetni) {
    manualResult.textContent = `⚪ ${hataMetni}`;
    return;
  }

  manualResult.classList.add(`res-${veri.color}`);
  const baslik = document.createElement("div");
  baslik.style.fontWeight = "700";
  const modEtiket = veri.mode === "deep-scan" ? "Derin Sayfa Taraması" : "Canlı Analiz";
  baslik.textContent = `${SIMGELER[veri.color] || "ℹ️"} ${veri.label_tr} (%${Math.round(veri.risk_score)}) — ${modEtiket} (${veri.latency_ms} ms)`;
  manualResult.appendChild(baslik);

  const sayfaBaslik = veri.checks?.page_scan?.title;
  if (sayfaBaslik) {
    const tDiv = document.createElement("div");
    tDiv.style.marginTop = "3px";
    tDiv.style.color = "#cbd5e1";
    tDiv.textContent = `Sayfa Başlığı: ${sayfaBaslik}`;
    manualResult.appendChild(tDiv);
  }

  if (veri.final_url && veri.final_url !== veri.url) {
    const fDiv = document.createElement("div");
    fDiv.style.marginTop = "3px";
    fDiv.style.wordBreak = "break-all";
    fDiv.textContent = `Gerçek Hedef: ${veri.final_url}`;
    manualResult.appendChild(fDiv);
  }

  if (Array.isArray(veri.reasons) && veri.reasons.length > 0) {
    const ul = document.createElement("ul");
    for (const r of veri.reasons) {
      const li = document.createElement("li");
      li.textContent = r;
      ul.appendChild(li);
    }
    manualResult.appendChild(ul);
  }
}

async function manuelTara(derinSayfaMi) {
  let url = manualInput.value.trim();
  if (!url) return;
  if (!/^https?:\/\//i.test(url)) {
    url = "https://" + url;
    manualInput.value = url;
  }

  btnScanFast.disabled = true;
  btnScanDeep.disabled = true;
  manualResult.classList.remove("hidden", "res-green", "res-yellow", "res-red");
  manualResult.textContent = derinSayfaMi
    ? "🔍 Sayfa güvenli şekilde (JS çalıştırmadan) taranıyor..."
    : "⏳ RDAP, SSL ve tehdit veritabanı sorgulanıyor...";

  const mesajTipi = derinSayfaMi ? "DERIN_SAYFA_TARA" : "URL_ANALIZ";
  chrome.runtime.sendMessage({ tip: mesajTipi, url, deep: true }, (yanit) => {
    btnScanFast.disabled = false;
    btnScanDeep.disabled = false;
    if (chrome.runtime.lastError || !yanit || !yanit.basarili) {
      manuelSonucGoster(null, (yanit && yanit.hata) || "Analiz servisine ulaşılamadı.");
      return;
    }
    manuelSonucGoster(yanit.veri);
    arayuzDurumunuYukle();
  });
}

btnScanFast.addEventListener("click", () => manuelTara(false));
btnScanDeep.addEventListener("click", () => manuelTara(true));
manualInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") manuelTara(false);
});

toggleEnabled.addEventListener("change", ayarlariKaydet);
toggleClickShield.addEventListener("change", ayarlariKaydet);

btnToggleWhitelist.addEventListener("click", () => {
  if (!aktifDomain) return;
  if (mevcutWhitelist.includes(aktifDomain)) {
    mevcutWhitelist = mevcutWhitelist.filter((d) => d !== aktifDomain);
  } else {
    mevcutWhitelist = [...mevcutWhitelist, aktifDomain];
  }
  ayarlariKaydet();
});

btnUpdateFeeds.addEventListener("click", async () => {
  btnUpdateFeeds.disabled = true;
  btnUpdateFeeds.textContent = "Güncelleniyor...";
  try {
    const r = await fetch(`${API_BASE}/feeds/update`, { method: "POST" });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const ozet = await r.json();
    intelSummary.textContent = `Güncellendi! Toplam ${ozet.total_threats} tehdit (OpenPhish: ${ozet.openphish}, PhishingDB: ${ozet.phishing_db})`;
  } catch {
    intelSummary.textContent = "Güncelleme başarısız (servis kapalı olabilir).";
  } finally {
    btnUpdateFeeds.disabled = false;
    btnUpdateFeeds.textContent = "↻ Güncelle";
  }
});

btnClearHistory.addEventListener("click", () => {
  chrome.runtime.sendMessage({ tip: "GECMIS_TEMIZLE" }, () => {
    arayuzDurumunuYukle();
  });
});

chrome.tabs.query({ active: true, currentWindow: true }, (sekmeler) => {
  if (sekmeler && sekmeler[0] && sekmeler[0].url) {
    aktifDomain = domainCikar(sekmeler[0].url);
  }
  arayuzDurumunuYukle();
});

saglikKontrol();
