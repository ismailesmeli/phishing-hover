// Phishing Hover Guard v0.4.0 - 2 Aşamalı Canlı Rozet + Tıklama Kalkanı + Sağ Tık Derin Tarama
const BEKLEME_SURESI_MS = 500;
const ONBELLEK_BEKLEME_MS = 150;

let beklemeSayaci = null;
let aktifBaglanti = null;
let istekNo = 0;
let sonFareX = 0;
let sonFareY = 0;

let ayarlar = {
  enabled: true,
  clickShield: true,
  whitelist: [],
};

const yerelOnbellek = new Map();
const geciciIzinliler = new Set();
let rozetElemani = null;
let modalOverlay = null;

const SIMGELER = {
  green: "🟢",
  yellow: "🟡",
  red: "🔴",
  yukleniyor: "⏳",
  hata: "⚪",
};

function anahtarUret(url) {
  return url.trim().replace(/\/+$/, "");
}

function hostGetir(urlStr) {
  try {
    return new URL(urlStr).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
}

function beyazListedeMi(urlStr) {
  const liste = Array.isArray(ayarlar.whitelist) ? ayarlar.whitelist : [];
  if (!liste.length) return false;
  const sayfaHost = hostGetir(window.location.href);
  const linkHost = hostGetir(urlStr);
  return liste.some(
    (dom) =>
      sayfaHost === dom ||
      sayfaHost.endsWith(`.${dom}`) ||
      linkHost === dom ||
      linkHost.endsWith(`.${dom}`)
  );
}

// Ayarları başlangıçta yükle ve canlı dinle
if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
  chrome.storage.local.get(["ayarlar"], (res) => {
    if (res && res.ayarlar) {
      ayarlar = { ...ayarlar, ...res.ayarlar };
    }
  });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.ayarlar && changes.ayarlar.newValue) {
      ayarlar = { ...ayarlar, ...changes.ayarlar.newValue };
      if (!ayarlar.enabled) {
        rozetGizle();
      }
    }
  });
}

function rozetHazirla() {
  if (rozetElemani && document.body.contains(rozetElemani)) {
    return rozetElemani;
  }
  rozetElemani = document.createElement("div");
  rozetElemani.id = "phg-hover-rozet";
  document.body.appendChild(rozetElemani);
  return rozetElemani;
}

function rozetKonumlandir(x, y) {
  if (!rozetElemani) return;
  const boslukX = 14;
  const boslukY = 18;
  const rect = rozetElemani.getBoundingClientRect();
  let hedefX = x + boslukX;
  let hedefY = y + boslukY;

  if (hedefX + rect.width > window.innerWidth - 8) {
    hedefX = Math.max(8, x - rect.width - 10);
  }
  if (hedefY + rect.height > window.innerHeight - 8) {
    hedefY = Math.max(8, y - rect.height - 10);
  }

  rozetElemani.style.left = `${hedefX}px`;
  rozetElemani.style.top = `${hedefY}px`;
}

function rozetGoster(durumSinifi, baslikMetni, gerekceler = [], altNot = "") {
  const el = rozetHazirla();
  const kartMi = (gerekceler && gerekceler.length > 0) || Boolean(altNot);
  el.className = `phg-${durumSinifi} phg-gorunur${kartMi ? " phg-kart" : ""}`;
  el.textContent = "";

  const baslik = document.createElement("div");
  baslik.className = "phg-baslik";
  const simge = SIMGELER[durumSinifi] || "ℹ️";
  baslik.textContent = `${simge} ${baslikMetni}`;
  el.appendChild(baslik);

  if (gerekceler && gerekceler.length > 0) {
    const liste = document.createElement("ul");
    liste.className = "phg-gerekceler";
    for (const madde of gerekceler.slice(0, 3)) {
      const li = document.createElement("li");
      li.textContent = madde;
      liste.appendChild(li);
    }
    el.appendChild(liste);
  }

  if (altNot) {
    const notEl = document.createElement("div");
    notEl.className = "phg-alt-not";
    notEl.textContent = altNot;
    el.appendChild(notEl);
  }

  rozetKonumlandir(sonFareX, sonFareY);
}

function rozetGizle() {
  if (!rozetElemani) return;
  rozetElemani.classList.remove("phg-gorunur");
}

function sonucGoster(veri, derinBekleniyor = false) {
  const yuzde = Math.round(veri.risk_score);
  const gerekceler = Array.isArray(veri.reasons) ? veri.reasons : [];
  const altNot = derinBekleniyor ? "🔍 Alan adı yaşı ve SSL doğrulanıyor..." : "";
  rozetGoster(veri.color, `${veri.label_tr} (%${yuzde})`, gerekceler, altNot);
}

function baglantiBul(hedef) {
  if (!(hedef instanceof Element)) return null;
  const baglanti = hedef.closest("a[href]");
  if (!baglanti) return null;
  const href = baglanti.href;
  const url = typeof href === "string" ? href : (href && href.baseVal) || "";
  if (!/^https?:\/\//i.test(url)) return null;
  return { eleman: baglanti, url };
}

// =====================================================================
// Modal Yardımcıları (Tıklama Kalkanı + Sağ Tık Derin Tarama Raporu)
// =====================================================================
function modalKapat() {
  if (modalOverlay && modalOverlay.parentNode) {
    modalOverlay.parentNode.removeChild(modalOverlay);
  }
  modalOverlay = null;
}

function modalAc(icerikOlusturucu) {
  modalKapat();
  modalOverlay = document.createElement("div");
  modalOverlay.id = "phg-modal-overlay";
  modalOverlay.addEventListener("click", (e) => {
    if (e.target === modalOverlay) modalKapat();
  });

  const kutu = document.createElement("div");
  kutu.className = "phg-modal-box";
  icerikOlusturucu(kutu);
  modalOverlay.appendChild(kutu);
  document.body.appendChild(modalOverlay);
}

function tiklamaKalkaniGoster(url, veri, hedefEleman) {
  modalAc((kutu) => {
    kutu.classList.add("phg-modal-danger");

    const baslik = document.createElement("div");
    baslik.className = "phg-modal-title";
    baslik.textContent = `🛡️ Yüksek Oltalama Riski Engellendi (%${Math.round(veri.risk_score)})`;
    kutu.appendChild(baslik);

    const aciklama = document.createElement("p");
    aciklama.className = "phg-modal-desc";
    aciklama.textContent = "Tıkladığınız bağlantı tehlikeli sinyaller içeriyor. Devam etmeden önce kontrol edin:";
    kutu.appendChild(aciklama);

    const urlKutusu = document.createElement("div");
    urlKutusu.className = "phg-modal-url";
    urlKutusu.textContent = veri.final_url && veri.final_url !== url ? `${url}\n↪ Gerçek hedef: ${veri.final_url}` : url;
    kutu.appendChild(urlKutusu);

    if (Array.isArray(veri.reasons) && veri.reasons.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "phg-modal-reasons";
      for (const r of veri.reasons) {
        const li = document.createElement("li");
        li.textContent = r;
        ul.appendChild(li);
      }
      kutu.appendChild(ul);
    }

    const butonlar = document.createElement("div");
    butonlar.className = "phg-modal-actions";

    const guvendeKalBtn = document.createElement("button");
    guvendeKalBtn.className = "phg-btn-safe";
    guvendeKalBtn.textContent = "🛡️ Güvende Kal (İptal Et)";
    guvendeKalBtn.addEventListener("click", modalKapat);

    const devamBtn = document.createElement("button");
    devamBtn.className = "phg-btn-proceed";
    devamBtn.textContent = "Riski Biliyorum, Yine de Git";
    devamBtn.addEventListener("click", () => {
      geciciIzinliler.add(anahtarUret(url));
      modalKapat();
      if (hedefEleman && hedefEleman.target === "_blank") {
        window.open(url, "_blank", "noopener");
      } else {
        window.location.href = url;
      }
    });

    butonlar.appendChild(guvendeKalBtn);
    butonlar.appendChild(devamBtn);
    kutu.appendChild(butonlar);
  });
}

function derinTaramaRaporuGoster(durum, veriVeyaHata, url) {
  modalAc((kutu) => {
    const baslik = document.createElement("div");
    baslik.className = "phg-modal-title";

    if (durum === "yukleniyor") {
      baslik.textContent = "🔍 Derin Sayfa Taraması Yapılıyor...";
      kutu.appendChild(baslik);
      const p = document.createElement("p");
      p.className = "phg-modal-desc";
      p.textContent = "Bağlantı güvenli şekilde (JavaScript çalıştırmadan, çerez göndermeden) inceleniyor:";
      kutu.appendChild(p);
      const u = document.createElement("div");
      u.className = "phg-modal-url";
      u.textContent = url;
      kutu.appendChild(u);
      return;
    }

    if (durum === "hata") {
      baslik.textContent = "⚪ Derin Tarama Tamamlanamadı";
      kutu.appendChild(baslik);
      const p = document.createElement("p");
      p.className = "phg-modal-desc";
      p.textContent = veriVeyaHata;
      kutu.appendChild(p);
    } else {
      const veri = veriVeyaHata;
      if (veri.color === "red") kutu.classList.add("phg-modal-danger");
      else if (veri.color === "yellow") kutu.classList.add("phg-modal-warn");
      else kutu.classList.add("phg-modal-safe");

      baslik.textContent = `${SIMGELER[veri.color] || "🛡️"} Derin Tarama: ${veri.label_tr} (%${Math.round(veri.risk_score)})`;
      kutu.appendChild(baslik);

      const u = document.createElement("div");
      u.className = "phg-modal-url";
      u.textContent = veri.final_url && veri.final_url !== veri.url ? `${veri.url}\n↪ Gerçek hedef: ${veri.final_url}` : veri.url;
      kutu.appendChild(u);

      const sayfa = veri.checks && veri.checks.page_scan;
      if (sayfa && sayfa.title) {
        const t = document.createElement("p");
        t.className = "phg-modal-desc";
        t.textContent = `Sayfa Başlığı: ${sayfa.title}`;
        kutu.appendChild(t);
      }

      if (Array.isArray(veri.reasons) && veri.reasons.length > 0) {
        const ul = document.createElement("ul");
        ul.className = "phg-modal-reasons";
        for (const r of veri.reasons) {
          const li = document.createElement("li");
          li.textContent = r;
          ul.appendChild(li);
        }
        kutu.appendChild(ul);
      } else {
        const p = document.createElement("p");
        p.className = "phg-modal-desc";
        p.textContent = "Sayfa içeriğinde şüpheli form veya marka taklidi bulgusuna rastlanmadı.";
        kutu.appendChild(p);
      }
    }

    const butonlar = document.createElement("div");
    butonlar.className = "phg-modal-actions";
    const kapatBtn = document.createElement("button");
    kapatBtn.className = "phg-btn-safe";
    kapatBtn.textContent = "Kapat";
    kapatBtn.addEventListener("click", modalKapat);
    butonlar.appendChild(kapatBtn);
    kutu.appendChild(butonlar);
  });
}

// Arka plandan gelen sağ tık derin tarama mesajlarını dinle
if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((mesaj) => {
    if (!mesaj || !mesaj.tip) return;
    if (mesaj.tip === "DERIN_TARAMA_BASLADI") {
      derinTaramaRaporuGoster("yukleniyor", null, mesaj.url);
    } else if (mesaj.tip === "DERIN_TARAMA_SONUC") {
      if (mesaj.basarili && mesaj.veri) {
        yerelOnbellek.set(anahtarUret(mesaj.veri.url), mesaj.veri);
        derinTaramaRaporuGoster("sonuc", mesaj.veri, mesaj.veri.url);
      } else {
        derinTaramaRaporuGoster("hata", mesaj.hata || "Servis yanıt vermedi.", mesaj.url);
      }
    }
  });
}

// =====================================================================
// 2 Aşamalı Hover Analizi
// =====================================================================
function derinAnalizTetikle(url, hedefEleman, buIstek, anahtar) {
  try {
    chrome.runtime.sendMessage({ tip: "URL_ANALIZ", url, deep: true }, (yanit) => {
      if (chrome.runtime.lastError) return;
      if (!yanit || !yanit.basarili || !yanit.veri) return;
      yerelOnbellek.set(anahtar, yanit.veri);

      if (buIstek === istekNo && aktifBaglanti === hedefEleman) {
        sonucGoster(yanit.veri, false);
        console.log(
          `[Phishing Guard | ${yanit.kaynak.toUpperCase()} | ${yanit.veri.latency_ms} ms] ${yanit.veri.label_tr} (%${yanit.veri.risk_score}):`,
          url,
          yanit.veri.reasons
        );
      }
    });
  } catch {
    // İlk aşama sonucunu koru
  }
}

function urlAnalizEt(url, hedefEleman) {
  const anahtar = anahtarUret(url);
  const buIstek = ++istekNo;

  if (yerelOnbellek.has(anahtar)) {
    const kayitli = yerelOnbellek.get(anahtar);
    const derinGerekli = Boolean(kayitli.deep_check_recommended && kayitli.mode !== "deep" && kayitli.mode !== "deep-scan");
    sonucGoster(kayitli, derinGerekli);
    console.log(`[Phishing Guard | ÖNBELLEK] ${kayitli.label_tr} (%${kayitli.risk_score}):`, url);
    if (derinGerekli) {
      derinAnalizTetikle(url, hedefEleman, buIstek, anahtar);
    }
    return;
  }

  rozetGoster("yukleniyor", "Analiz ediliyor...");

  try {
    chrome.runtime.sendMessage({ tip: "URL_ANALIZ", url, deep: false }, (yanit) => {
      if (chrome.runtime.lastError) {
        rozetGoster("hata", "Sayfayı yenileyin (F5)");
        return;
      }
      if (buIstek !== istekNo || aktifBaglanti !== hedefEleman) {
        return;
      }
      if (!yanit || !yanit.basarili) {
        rozetGoster("hata", (yanit && yanit.hata) || "Servis kapalı");
        return;
      }

      yerelOnbellek.set(anahtar, yanit.veri);
      const derinGerekli = Boolean(yanit.veri.deep_check_recommended && yanit.veri.mode !== "deep" && yanit.veri.mode !== "deep-scan");
      sonucGoster(yanit.veri, derinGerekli);
      console.log(
        `[Phishing Guard | ${yanit.kaynak.toUpperCase()} | ${yanit.veri.latency_ms} ms] ${yanit.veri.label_tr} (%${yanit.veri.risk_score}):`,
        url,
        yanit.veri.reasons
      );

      if (derinGerekli) {
        derinAnalizTetikle(url, hedefEleman, buIstek, anahtar);
      }
    });
  } catch {
    rozetGoster("hata", "Sayfayı yenileyin (F5)");
  }
}

document.addEventListener("mousemove", (event) => {
  sonFareX = event.clientX;
  sonFareY = event.clientY;
  if (aktifBaglanti && rozetElemani && rozetElemani.classList.contains("phg-gorunur")) {
    rozetKonumlandir(sonFareX, sonFareY);
  }
});

document.addEventListener("mouseover", (event) => {
  if (!ayarlar.enabled) return;
  const sonuc = baglantiBul(event.target);
  if (!sonuc) return;
  if (beyazListedeMi(sonuc.url)) return;
  if (sonuc.eleman === aktifBaglanti) return;

  sonFareX = event.clientX;
  sonFareY = event.clientY;
  aktifBaglanti = sonuc.eleman;
  clearTimeout(beklemeSayaci);

  const anahtar = anahtarUret(sonuc.url);
  const bekleme = yerelOnbellek.has(anahtar) ? ONBELLEK_BEKLEME_MS : BEKLEME_SURESI_MS;

  beklemeSayaci = setTimeout(() => {
    urlAnalizEt(sonuc.url, sonuc.eleman);
  }, bekleme);
});

document.addEventListener("mouseout", (event) => {
  if (!aktifBaglanti) return;
  const gidilen = event.relatedTarget;
  if (gidilen instanceof Node && aktifBaglanti.contains(gidilen)) return;
  clearTimeout(beklemeSayaci);
  aktifBaglanti = null;
  rozetGizle();
});

// Yüksek Risk Tıklama Kalkanı (Capture aşamasında yakalar)
document.addEventListener(
  "click",
  (event) => {
    if (!ayarlar.enabled || !ayarlar.clickShield) return;
    if (event.button !== 0) return;
    const sonuc = baglantiBul(event.target);
    if (!sonuc) return;
    if (beyazListedeMi(sonuc.url)) return;

    const anahtar = anahtarUret(sonuc.url);
    if (geciciIzinliler.has(anahtar)) return;

    const kayitli = yerelOnbellek.get(anahtar);
    if (kayitli && kayitli.color === "red") {
      event.preventDefault();
      event.stopPropagation();
      rozetGizle();
      tiklamaKalkaniGoster(sonuc.url, kayitli, sonuc.eleman);
    }
  },
  true
);

window.addEventListener("scroll", () => {
  if (!aktifBaglanti) rozetGizle();
}, { passive: true });
