import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from xgboost import XGBClassifier

df = pd.read_csv("clean.csv")
df = df.drop(columns=["Destination Port"])
df = df.drop_duplicates()

y = (df["Label"] != "BENIGN").astype(int)
X = df.drop(columns=["Label"])

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, stratify=y, random_state=42
)
print("حجم الاختبار:", len(X_test))

model = XGBClassifier(n_estimators=200, max_depth=6,
                      learning_rate=0.1, n_jobs=-1, random_state=42)
model.fit(X_train, y_train)

pred = model.predict(X_test)
print(classification_report(y_test, pred, target_names=["BENIGN", "ATTACK"], digits=3))
tn, fp, fn, tp = confusion_matrix(y_test, pred).ravel()
print("إنذارات كاذبة:", round(fp / (fp + tn) * 100, 2), "%")

model.save_model("xgb_model.json")