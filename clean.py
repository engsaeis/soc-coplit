import pandas as pd
import numpy as np

df = pd.read_csv("Wednesday-workingHours.pcap_ISCX.csv")
df.columns = df.columns.str.strip()

df = df.replace([np.inf, -np.inf], np.nan)
df = df.dropna()
df = df.drop_duplicates()

df.to_csv("clean.csv", index=False)
print(df.shape)
print(df["Label"].value_counts())