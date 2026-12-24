import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedGroupKFold

from features import ana_alan_adi_getir, ozellik_cikar

df = pd.read_csv("data/dataset_clean.csv")
X = pd.DataFrame([ozellik_cikar(u) for u in df["url"]])
y = df["label"].astype(int)
gruplar = df["url"].apply(ana_alan_adi_getir)

# 1) %20 nihai test kümesini kenara ayır (hata analizinde ona hiç dokunmuyoruz!)
dis_bolucu = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
egitim_idx, _ = next(dis_bolucu.split(X, y, groups=gruplar))

df_egitim = df.iloc[egitim_idx].reset_index(drop=True)
X_egitim = X.iloc[egitim_idx].reset_index(drop=True)
y_egitim = y.iloc[egitim_idx].reset_index(drop=True)
grup_egitim = gruplar.iloc[egitim_idx].reset_index(drop=True)

# 2) Eğitim kümesinin kendi içinde doğrulama (validation) ayrımı yap
ic_bolucu = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
alt_egitim_idx, val_idx = next(ic_bolucu.split(X_egitim, y_egitim, groups=grup_egitim))

model = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
model.fit(X_egitim.iloc[alt_egitim_idx], y_egitim.iloc[alt_egitim_idx])

val_df = df_egitim.iloc[val_idx].copy()
val_df["domain"] = grup_egitim.iloc[val_idx].values
val_df["tahmin"] = model.predict(X_egitim.iloc[val_idx])
val_df["olasilik"] = model.predict_proba(X_egitim.iloc[val_idx])[:, 1] * 100

fn_df = val_df[(val_df["label"] == 1) & (val_df["tahmin"] == 0)]
fp_df = val_df[(val_df["label"] == 0) & (val_df["tahmin"] == 1)]

print(f"Doğrulama kümesi boyutu          : {len(val_df)}")
print(f"Kaçırılan oltalama (FN)          : {len(fn_df)}")
print(f"Yanlış uyarı verilen normal (FP) : {len(fp_df)}")

print("\n--- Kaçırılan Oltalamalarda En Çok Geçen 10 Alan Adı ---")
print(fn_df["domain"].value_counts().head(10))

print("\n--- Örnek 12 Kaçırılan Oltalama URL'si (FN) ---")
for _, s in fn_df.sort_values("olasilik").head(12).iterrows():
    print(f"  %{s['olasilik']:5.1f} | {s['url']}")

print("\n--- Örnek 12 Yanlış Uyarı Verilen Normal URL (FP) ---")
for _, s in fp_df.sort_values("olasilik", ascending=False).head(12).iterrows():
    print(f"  %{s['olasilik']:5.1f} | {s['url']}")