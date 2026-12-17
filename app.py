import pandas as pd
import streamlit as st

from tools import load_data, load_model, explain_alert, get_alert
from ui_theme import apply_theme

st.set_page_config(page_title="SOC Copilot", layout="wide")
apply_theme()
st.title("SOC Copilot - لوحة التنبيهات")

X, y = load_data()
model = load_model()


@st.cache_data
def build_alerts():
    return pd.DataFrame({
        "alert_id": range(1, len(X) + 1),
        "prob_attack": model.predict_proba(X)[:, 1].round(3),
        "predicted": ["ATTACK" if p == 1 else "BENIGN" for p in model.predict(X)],
        "actual (للتحقق فقط)": ["ATTACK" if v == 1 else "BENIGN" for v in y],
    }).sort_values("prob_attack", ascending=False).reset_index(drop=True)


alerts = build_alerts()

st.subheader("التنبيهات (الأعلى خطورة أولاً)")
st.dataframe(alerts, use_container_width=True, height=300)

st.subheader("تفسير تنبيه")
chosen = st.selectbox("اختر alert_id", alerts["alert_id"])

info = get_alert(chosen)
st.metric("احتمال الهجوم", f"{info['prob_attack']:.1%}")

exp = explain_alert(chosen, top_n=10)
top = pd.Series(
    {f["feature"]: f["shap_value"] for f in exp["top_features"]}
)
st.write("أهم 10 ميزات أثرت على القرار (القيمة الموجبة تدفع نحو ATTACK):")
st.bar_chart(top)