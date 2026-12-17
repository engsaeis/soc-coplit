import pandas as pd
import shap
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

df = pd.read_csv("clean.csv")
df = df.drop(columns=["Destination Port"])
df = df.drop_duplicates()

y = (df["Label"] != "BENIGN").astype(int)
X = df.drop(columns=["Label"])

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, stratify=y, random_state=42
)

model = XGBClassifier()
model.load_model("xgb_model.json")

sample = X_test.sample(2000, random_state=42)

explainer = shap.TreeExplainer(model)
shap_values = explainer.shap_values(sample)

plt.figure()
shap.summary_plot(shap_values, sample, max_display=15, show=False)
plt.tight_layout()
plt.savefig("shap_summary.png", dpi=150)
print("تم حفظ shap_summary.png")