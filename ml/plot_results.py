import os
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import roc_curve

CIKTI_KLASORU = "docs/figures"
os.makedirs(CIKTI_KLASORU, exist_ok=True)

paket = joblib.load("ml/best_model.joblib")
degerlendirme = joblib.load("ml/eval_artifacts.joblib")

y_test = degerlendirme["y_test"]
olasiliklar = degerlendirme["olasiliklar"]
sonuclar = degerlendirme["sonuclar"]
en_iyi_ad = degerlendirme["en_iyi_ad"]

# 1) ROC Eğrisi Karşılaştırması
plt.figure(figsize=(7, 5.5))
for ad, y_prob in olasiliklar.items():
    fpr_dizisi, tpr_dizisi, _ = roc_curve(y_test, y_prob)
    auc_deger = sonuclar[ad]["ROC_AUC"] * 100
    plt.plot(fpr_dizisi, tpr_dizisi, linewidth=2, label=f"{ad} (AUC = %{auc_deger:.2f})")

plt.plot([0, 1], [0, 1], linestyle="--", color="gray", linewidth=1, label="Rastgele Tahmin")
plt.xlabel("Yanlış Pozitif Oranı (FPR)")
plt.ylabel("Doğru Pozitif Oranı / Duyarlılık (TPR)")
plt.title("Random Forest ve LightGBM ROC Eğrisi Karşılaştırması")
plt.legend(loc="lower right")
plt.grid(alpha=0.3)
plt.tight_layout()
roc_yolu = f"{CIKTI_KLASORU}/roc_karsilastirma.png"
plt.savefig(roc_yolu, dpi=300)
plt.close()

# 2) Kazanan Modelin Karışıklık Matrisi
s = sonuclar[en_iyi_ad]
matris = np.array([[s["TN"], s["FP"]], [s["FN"], s["TP"]]])
etiketler = [["Doğru Negatif (TN)", "Yanlış Pozitif (FP)"], ["Yanlış Negatif (FN)", "Doğru Pozitif (TP)"]]

fig, ax = plt.subplots(figsize=(6, 5))
im = ax.imshow(matris, cmap="Blues")
ax.set_xticks([0, 1], labels=["Tahmin: Normal (0)", "Tahmin: Oltalama (1)"])
ax.set_yticks([0, 1], labels=["Gerçek: Normal (0)", "Gerçek: Oltalama (1)"])
ax.set_title(f"{en_iyi_ad} Karışıklık Matrisi (Test Kümesi)")

esik = matris.max() / 2.0
for i in range(2):
    for j in range(2):
        renk = "white" if matris[i, j] > esik else "black"
        ax.text(j, i, f"{etiketler[i][j]}\n{matris[i, j]}", ha="center", va="center", color=renk, fontweight="bold")

fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
fig.tight_layout()
cm_yolu = f"{CIKTI_KLASORU}/karisiklik_matrisi.png"
fig.savefig(cm_yolu, dpi=300, bbox_inches="tight")
plt.close(fig)

# 3) En Önemli 12 URL Özelliği
model = paket["model"]
sutunlar = paket["ozellik_sutunlari"]
onemler = pd.Series(model.feature_importances_, index=sutunlar).sort_values(ascending=True).tail(12)

plt.figure(figsize=(8, 5.5))
plt.barh(onemler.index, onemler.values, color="#2563eb")
plt.xlabel("Önem Skoru (Bölünme Sayısı)")
plt.title(f"{en_iyi_ad} — En Etkili 12 Sözlüksel URL Özelliği")
plt.grid(axis="x", alpha=0.3)
plt.tight_layout()
imp_yolu = f"{CIKTI_KLASORU}/ozellik_onemleri.png"
plt.savefig(imp_yolu, dpi=300)
plt.close()

print("Grafikler başarıyla oluşturuldu:")
print(" -", roc_yolu)
print(" -", cm_yolu)
print(" -", imp_yolu)