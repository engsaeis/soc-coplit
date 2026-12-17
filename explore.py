import pandas as pd
import matplotlib.pyplot as plt

df = pd.read_csv("Wednesday-workingHours.pcap_ISCX.csv")
df.columns = df.columns.str.strip()

print(df.shape)
print(df["Label"].value_counts())

df["Label"].value_counts().plot(kind="bar")
plt.tight_layout()
plt.savefig("class_distribution.png")