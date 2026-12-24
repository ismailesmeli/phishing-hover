import time
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import RandomizedSearchCV, StratifiedGroupKFold
from lightgbm import LGBMClassifier

from features import ana_alan_adi_getir, ozellik_cikar

# 1) Temiz veri setini oku
print("Veri seti okunuyor...")
df = pd.read_csv("data/dataset_clean.csv")
toplam_kayit = len(df)

# 2) Tüm URL'ler için özellikleri ve grup anahtarlarını çıkar
t0 = time.time()
X = pd.DataFrame([ozellik_cikar(u) for u in df["url"]])
y = df["label"].astype(int)
gruplar = df["url"].apply(ana_alan_adi_getir)

ozellik_sutunlari = list(X.columns)
basari_orani = (len(X.dropna()) / toplam_kayit) * 100
print(f"Özellik çıkarma tamamlandı: {len(X)} kayıt, {len(ozellik_sutunlari)} özellik ({time.time() - t0:.2f} sn)")
print(f"Eksiksiz özellik oranı: %{basari_orani:.2f} (ölçüt >= %95)")

# 3) Alan adına göre gruplu ~%80 eğitim / ~%20 test ayrımı (sızıntısız)
sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
egitim_idx, test_idx = next(sgkf.split(X, y, groups=gruplar))

X_train, X_test = X.iloc[egitim_idx], X.iloc[test_idx]
y_train, y_test = y.iloc[egitim_idx], y.iloc[test_idx]
grup_train = gruplar.iloc[egitim_idx]

ortak_alan = len(set(grup_train) & set(gruplar.iloc[test_idx]))
print("\n--- Veri Bölme Özeti (Alan Adı Gruplu) ---")
print(f"Eğitim: {len(X_train)} kayıt (%{len(X_train)/len(X)*100:.2f}) | Oltalama oranı: %{y_train.mean()*100:.2f}")
print(f"Test  : {len(X_test)} kayıt (%{len(X_test)/len(X)*100:.2f}) | Oltalama oranı: %{y_test.mean()*100:.2f}")
print(f"Eğitim ve test arasındaki ortak ana alan adı sayısı: {ortak_alan} (0 olmalı)")

# 4) Yalnızca eğitim kümesi üzerinde hiperparametre optimizasyonu (test kümesine dokunulmaz!)
ic_cv = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42)

arama_uzaylari = {
    "Random Forest": (
        RandomForestClassifier(random_state=42, n_jobs=-1),
        {
            "n_estimators": [200, 350],
            "max_depth": [None, 25, 40],
            "min_samples_leaf": [1, 2, 4],
            "max_features": ["sqrt", "log2"],
        },
    ),
    "LightGBM": (
        LGBMClassifier(random_state=42, n_jobs=-1, verbose=-1),
        {
            "n_estimators": [200, 350, 500],
            "learning_rate": [0.03, 0.05, 0.08],
            "num_leaves": [31, 63, 95],
            "min_child_samples": [10, 20, 40],
            "subsample": [0.8, 1.0],
            "colsample_bytree": [0.8, 1.0],
        },
    ),
}

sonuclar = {}
olasiliklar_test = {}
en_iyi_ad = None
en_iyi_f1 = -1.0
en_iyi_model = None

print("\n--- Hiperparametre Optimizasyonu ve Test Kümesi Karşılaştırması ---")
for ad, (temel_model, uzay) in arama_uzaylari.items():
    basla = time.time()
    arama = RandomizedSearchCV(
        estimator=temel_model,
        param_distributions=uzay,
        n_iter=6,
        scoring="f1",
        cv=ic_cv,
        random_state=42,
        n_jobs=1,
    )
    arama.fit(X_train, y_train, groups=grup_train)
    model = arama.best_estimator_
    egitim_sure = time.time() - basla

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    auc = roc_auc_score(y_test, y_prob)

    sonuclar[ad] = {
        "Accuracy": acc,
        "Precision": prec,
        "Recall": rec,
        "FPR": fpr,
        "F1": f1,
        "ROC_AUC": auc,
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "TP": int(tp),
        "Best_Params": arama.best_params_,
    }
    olasiliklar_test[ad] = y_prob

    print(f"\n[{ad}] (Optimizasyon + Eğitim: {egitim_sure:.2f} sn)")
    print(f"  En İyi Ayarlar      : {arama.best_params_}")
    print(f"  Doğruluk (Accuracy) : %{acc*100:.2f}")
    print(f"  Kesinlik (Precision): %{prec*100:.2f}")
    print(f"  Duyarlılık (Recall) : %{rec*100:.2f}")
    print(f"  Yanlış Pozitif (FPR): %{fpr*100:.2f}")
    print(f"  ROC-AUC             : %{auc*100:.2f}")
    print(f"  F1-Skoru            : %{f1*100:.2f}")
    print(f"  Karışıklık Matrisi  : TN={tn}, FP={fp}, FN={fn}, TP={tp}")

    if f1 > en_iyi_f1:
        en_iyi_f1 = f1
        en_iyi_ad = ad
        en_iyi_model = model

# 5) Kazanan modeli ve grafik verilerini kaydet
joblib.dump(
    {"model": en_iyi_model, "model_adi": en_iyi_ad, "ozellik_sutunlari": ozellik_sutunlari},
    "ml/best_model.joblib",
)
joblib.dump(
    {"y_test": y_test.values, "olasiliklar": olasiliklar_test, "sonuclar": sonuclar, "en_iyi_ad": en_iyi_ad},
    "ml/eval_artifacts.joblib",
)
print(f"\nKazanan model (F1-Skoru): {en_iyi_ad} (%{en_iyi_f1*100:.2f})")
print("Kaydedildi: ml/best_model.joblib")

# 6) Önerideki 3 kademeli risk eşiklerinin (0-19, 20-64, 65-100) test kümesi doğrulaması
kazanan_puan = olasiliklar_test[en_iyi_ad] * 100
esik_df = pd.DataFrame({"gercek": y_test.values, "puan": kazanan_puan})
print("\n--- Risk Eşikleri Doğrulaması (Test Kümesi) ---")
for etiket, alt, ust in [
    ("YEŞİL (0-19 Düşük Risk)", 0.0, 20.0),
    ("SARI (20-64 Orta Risk)", 20.0, 65.0),
    ("KIRMIZI (65-100 Yüksek Risk)", 65.0, 100.1),
]:
    bolge = esik_df[(esik_df["puan"] >= alt) & (esik_df["puan"] < ust)]
    oltalama_yuzde = bolge["gercek"].mean() * 100 if len(bolge) > 0 else 0.0
    print(f"  {etiket:<30}: {len(bolge):5d} bağlantı | Gerçek oltalama oranı: %{oltalama_yuzde:5.2f}")

# 7) Örnek URL canlı tahmin kontrolü
print("\n--- Örnek URL Canlı Tahmin Kontrolü ---")
test_urlleri = [
    "https://www.wikipedia.org/",
    "https://tr.wikipedia.org/wiki/Oltalama",
    "https://github.com/MalikErdem/phishing-hover-guard",
    "http://192.168.1.10/login.php",
    "https://secure-account-update.example.org/signin?user=test&token=123",
    "https://example.com@paypal-giris.example.net/verify",
]
for u in test_urlleri:
    satir = pd.DataFrame([ozellik_cikar(u)])[ozellik_sutunlari]
    olasilik = en_iyi_model.predict_proba(satir)[0][1] * 100
    seviye = "YEŞİL (Düşük Risk)" if olasilik < 20 else ("SARI (Orta Risk)" if olasilik < 65 else "KIRMIZI (Yüksek Risk)")
    print(f"  %{olasilik:5.1f} | {seviye:<22} | {u}")