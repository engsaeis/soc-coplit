import streamlit as st

CSS = """
<style>
.stApp {
    background:
        radial-gradient(circle at 20% 10%, rgba(0,255,120,0.10), transparent 40%),
        radial-gradient(circle at 80% 90%, rgba(0,255,200,0.07), transparent 45%),
        linear-gradient(rgba(0,255,120,0.04) 1px, transparent 1px),
        linear-gradient(90deg, rgba(0,255,120,0.04) 1px, transparent 1px),
        #040806;
    background-size: auto, auto, 40px 40px, 40px 40px, auto;
    color: #b8ffd9;
    font-family: Consolas, "Cascadia Code", "Courier New", monospace;
}
header[data-testid="stHeader"] { background: transparent; }

h1 {
    color: #00ff88 !important;
    text-shadow: 0 0 12px rgba(0,255,136,0.8), 0 0 30px rgba(0,255,136,0.4);
    letter-spacing: 1px;
}
h2, h3 {
    color: #3dffa8 !important;
    text-shadow: 0 0 8px rgba(0,255,136,0.5);
}

section[data-testid="stSidebar"] {
    background: rgba(2,12,6,0.95);
    border-right: 1px solid rgba(0,255,136,0.35);
}

div[data-testid="stMetric"] {
    background: rgba(0,255,136,0.05);
    border: 1px solid rgba(0,255,136,0.45);
    border-radius: 14px;
    padding: 14px 18px;
    box-shadow: 0 0 18px rgba(0,255,136,0.18), inset 0 0 12px rgba(0,255,136,0.06);
}
div[data-testid="stMetricValue"] {
    color: #00ff88;
    text-shadow: 0 0 10px rgba(0,255,136,0.7);
}

.stButton > button {
    background: transparent;
    color: #00ff88;
    border: 1px solid #00ff88;
    border-radius: 10px;
    box-shadow: 0 0 10px rgba(0,255,136,0.35);
    transition: all 0.2s ease;
}
.stButton > button:hover {
    background: #00ff88;
    color: #021208;
    box-shadow: 0 0 22px rgba(0,255,136,0.8);
}

div[data-testid="stDataFrame"] {
    border: 1px solid rgba(0,255,136,0.4);
    border-radius: 12px;
    box-shadow: 0 0 16px rgba(0,255,136,0.15);
}

div[data-baseweb="select"] > div {
    background: rgba(0,255,136,0.05);
    border: 1px solid rgba(0,255,136,0.45);
    color: #b8ffd9;
}
</style>
"""


def apply_theme():
    st.markdown(CSS, unsafe_allow_html=True)