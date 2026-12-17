import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

df = pd.read_csv("clean.csv")
df = df.drop(columns=["Destination Port"]).drop_duplicates()

train, test = train_test_split(df, test_size=0.3,
    stratify=df["Label"], random_state=42)
X_train = train[train["Label"] == "BENIGN"].drop(columns=["Label"])

model = IsolationForest(contamination=0.01, random_state=42, n_jobs=-1)
model.fit(X_train)

pred = model.predict(test.drop(columns=["Label"])) == -1
y = (test["Label"] != "BENIGN").to_numpy()

print(classification_report(y, pred, target_names=["BENIGN", "ATTACK"], digits=3))
print("False positive rate:", pred[~y].mean())
print(pd.Series(pred, index=test.index).groupby(test["Label"]).mean())