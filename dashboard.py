import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix)

from tools import (load_data, load_model, get_alert, explain_alert, search_logs,
                   lookup_attack, search_playbooks, propose_action,
                   list_proposals, decide_proposal)

ROOT = Path.cwd()
CYAN, VIOLET, PINK, GREEN, AMBER = "#22D3EE", "#8B5CF6", "#F43F5E", "#34D399", "#FBBF24"
SEV = {"Critical": PINK, "High": "#FB923C", "Medium": AMBER, "Low": GREEN}

st.set_page_config(page_title="SOC Copilot", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;700&family=Inter:wght@400;500;600&display=swap');
html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
.stApp {
    background:
      radial-gradient(900px 500px at 12% -10%, rgba(139,92,246,.20), transparent 60%),
      radial-gradient(800px 500px at 95% 0%, rgba(34,211,238,.14), transparent 60%),
      linear-gradient(rgba(34,211,238,.035) 1px, transparent 1px) 0 0 / 46px 46px,
      linear-gradient(90deg, rgba(34,211,238,.035) 1px, transparent 1px) 0 0 / 46px 46px,
      #060B16;
    animation: drift 40s linear infinite;
}
@keyframes drift { to { background-position: 0 0, 0 0, 0 460px, 460px 0, 0 0; } }
header[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 1.2rem; max-width: 1500px; }
[data-testid="stSidebar"] { background: rgba(9,15,29,.92); border-right: 1px solid #1B2A44; }
h1, h2, h3, h4 { font-family: 'Space Grotesk', sans-serif; color: #EAF4FF !important; }
p, label, li { color: #A8B8CD; }
.brand { font-family: 'Space Grotesk'; font-size: 26px; font-weight: 700;
    background: linear-gradient(90deg, #22D3EE, #8B5CF6, #F43F5E, #22D3EE);
    background-size: 300% 100%; -webkit-background-clip: text; background-clip: text;
    color: transparent; animation: flow 8s linear infinite; }
@keyframes flow { to { background-position: 300% 0; } }
.live { display: inline-block; width: 9px; height: 9px; border-radius: 50%;
    background: #34D399; margin-right: 8px; animation: pulse 1.8s infinite; }
@keyframes pulse { 0% { box-shadow: 0 0 0 0 rgba(52,211,153,.7); }
    70% { box-shadow: 0 0 0 10px rgba(52,211,153,0); } 100% { box-shadow: 0 0 0 0 rgba(52,211,153,0); } }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 14px 0 6px; }
.card { position: relative; padding: 18px 20px; border-radius: 14px; background: #0D1628;
    border: 1px solid #1B2A44; transition: transform .25s, box-shadow .25s; overflow: hidden; }
.card:hover { transform: translateY(-4px); box-shadow: 0 10px 34px -12px var(--c); }
.card:before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px; background: var(--c); }
.card .v { font-family: 'Space Grotesk'; font-size: 34px; font-weight: 700; color: #F1F7FF; }
.card .l { color: #8296B1; font-size: 13px; }
.panel { background: #0D1628; border: 1px solid #1B2A44; border-radius: 14px;
    padding: 16px 20px; margin-bottom: 12px; }
.step { display: flex; gap: 12px; align-items: flex-start; padding: 10px 14px; margin: 8px 0;
    border-left: 3px solid #8B5CF6; background: #0D1628; border-radius: 0 10px 10px 0; }
.step b { color: #22D3EE; }
.warn { background: #2A1F0B; border: 1px solid #7C5A12; color: #FBBF24;
    padding: 10px 14px; border-radius: 10px; font-size: 13px; margin: 8px 0; }
.stButton > button { background: linear-gradient(90deg, #0891B2, #7C3AED); color: #fff; border: 0;
    border-radius: 10px; font-weight: 600; min-height: 42px; transition: transform .15s, box-shadow .2s; }
.stButton > button:hover { transform: translateY(-2px); box-shadow: 0 8px 24px -8px #8B5CF6; color: #fff; }
.stButton > button:disabled { background: #1B2A44; color: #64748B; }
div[data-testid="stDataFrame"] { border: 1px solid #1B2A44; border-radius: 12px; }
@media (max-width: 900px) { .cards { grid-template-columns: repeat(2, 1fr); } }
@media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }
</style>
""", unsafe_allow_html=True)

PLOT = dict(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
            font_color="#DCEBFA", colorway=[CYAN, VIOLET, PINK, GREEN, AMBER],
            margin=dict(l=10, r=10, t=40, b=10))

MAX_ATTEMPTS = 5
LOCK_SECONDS = 60
ITERATIONS = 600000


def auth_configured():
    try:
        return bool(st.secrets["auth"]["password_hash"])
    except Exception:
        return False


def check_login(username, password):
    try:
        auth = st.secrets["auth"]
        salt = bytes.fromhex(auth["salt"])
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS).hex()
        user_ok = hmac.compare_digest(username.strip(), str(auth["username"]))
        pass_ok = hmac.compare_digest(actual, str(auth["password_hash"]))
        return user_ok and pass_ok
    except Exception:
        return False


def login_screen():
    st.markdown("""
<style>
[data-testid="stSidebar"], [data-testid="collapsedControl"] { display: none; }
.login-card { max-width: 440px; margin: 9vh auto 0; padding: 34px 34px 22px; border-radius: 18px;
    background: rgba(13,22,40,.92); border: 1px solid #1B2A44; text-align: center;
    box-shadow: 0 0 60px -18px #8B5CF6; animation: glow 5s ease-in-out infinite; }
@keyframes glow { 50% { box-shadow: 0 0 70px -10px #22D3EE; } }
.login-card .logo { font-size: 46px; }
.login-card .name { font-family: 'Space Grotesk'; font-size: 30px; font-weight: 700; color: #F1F7FF; }
.login-card .sub { color: #8FA3C0; font-size: 13px; margin: 4px 0 6px; }
</style>
<div class="login-card"><div class="logo">🛡️</div><div class="name">SOC Copilot</div>
<div class="sub">Sign in to open the analyst workspace</div></div>
""", unsafe_allow_html=True)
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid:
        with st.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("🔐 Sign in", use_container_width=True)
        if not auth_configured():
            st.error("No account is set up yet. In the terminal, run: py set_auth.py")
        elif st.session_state["locked_until"] > time.time():
            left = int(st.session_state["locked_until"] - time.time())
            st.error("Too many failed attempts. Try again in %d seconds." % left)
        elif submitted:
            if check_login(username, password):
                st.session_state["authenticated"] = True
                st.session_state["login_attempts"] = 0
                st.session_state["user"] = username.strip()
                st.rerun()
            n = st.session_state["login_attempts"] + 1
            st.session_state["login_attempts"] = n
            if n >= MAX_ATTEMPTS:
                st.session_state["locked_until"] = time.time() + LOCK_SECONDS
                st.session_state["login_attempts"] = 0
                st.error("Too many failed attempts. Locked for %d seconds." % LOCK_SECONDS)
            else:
                st.error("Wrong username or password. Attempts left: %d" % (MAX_ATTEMPTS - n))


st.session_state.setdefault("authenticated", False)
st.session_state.setdefault("login_attempts", 0)
st.session_state.setdefault("locked_until", 0.0)
if not st.session_state["authenticated"]:
    login_screen()
    st.stop()

X, y = load_data()
model = load_model()


def sev(p):
    return "Critical" if p >= .9 else "High" if p >= .7 else "Medium" if p >= .4 else "Low"


@st.cache_data
def build_alerts():
    probs = model.predict_proba(X)[:, 1]
    df = pd.DataFrame({
        "alert_id": range(1, len(X) + 1),
        "prob_attack": probs.round(3),
        "predicted": ["ATTACK" if p >= 0.5 else "BENIGN" for p in probs],
        "actual": ["ATTACK" if v == 1 else "BENIGN" for v in y],
    })
    df["severity"] = df["prob_attack"].apply(sev)
    return df.sort_values("prob_attack", ascending=False).reset_index(drop=True)


alerts = build_alerts()


def pretty(o):
    return json.dumps(o, ensure_ascii=False, indent=2, default=str)


def term_cmd(cmd):
    parts = cmd.split()
    name, args = parts[0].lower(), parts[1:]
    try:
        if name == "help":
            return ("alerts [n] | alert <id> | explain <id> [n] | logs ip|event|kw <v>\n"
                    "attack <T1110 or words> | playbook <question>\n"
                    "propose <id> <action> <target> <reason> | proposals [status]\n"
                    "approve <id> | reject <id> | clear")
        if name == "alerts":
            return alerts.head(int(args[0]) if args else 5).to_string(index=False)
        if name == "alert":
            a = get_alert(args[0])
            return a["error"] if "error" in a else "alert %s | prob %s | %s" % (
                a["alert_id"], a["prob_attack"], a["predicted"])
        if name == "explain":
            e = explain_alert(args[0], top_n=int(args[1]) if len(args) > 1 else 5)
            if "error" in e:
                return e["error"]
            return "\n".join("%-30s %8s -> %s" % (f["feature"], f["shap_value"], f["pushes_toward"])
                             for f in e["top_features"])
        if name == "logs":
            kw = {}
            for i in range(0, len(args) - 1, 2):
                key = {"ip": "src_ip", "event": "event", "kw": "keyword"}.get(args[i])
                if key:
                    kw[key] = args[i + 1]
            r = search_logs(limit=10, **kw)
            lines = ["matches: %s (showing %s)" % (r["total_matches"], r["returned"])]
            lines += ["%s %s %s %s" % (w["timestamp"], w["src_ip"], w["event"], w["detail"]) for w in r["rows"]]
            return "\n".join(lines)
        if name == "attack":
            return pretty(lookup_attack(" ".join(args)))
        if name == "playbook":
            return pretty(search_playbooks(" ".join(args)))
        if name == "propose":
            if len(args) < 4:
                return "usage: propose <id> <action> <target> <reason>"
            return pretty(propose_action(int(args[0]), args[1], args[2], " ".join(args[3:])))
        if name == "proposals":
            items = list_proposals(args[0] if args else None)
            return "\n".join("%s | alert %s | %s %s | %s" % (p["id"], p["alert_id"], p["action"],
                             p["target"], p["status"]) for p in items) or "no proposals"
        if name == "approve":
            return pretty(decide_proposal(args[0], "approved", "analyst"))
        if name == "reject":
            return pretty(decide_proposal(args[0], "rejected", "analyst"))
        return "unknown command, type help"
    except (IndexError, ValueError):
        return "missing or invalid argument, type help"
    except Exception as ex:
        return "error: " + str(ex)


def run_script(cmd, timeout):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        r = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, env=env)
        return (r.stdout or "") + (r.stderr or ""), r.returncode
    except subprocess.TimeoutExpired:
        return "Timed out before the command finished.", 1
    except Exception as ex:
        return "Could not run the command: " + str(ex), 1


def hero(total, attacks, pending):
    html = """
<div style="position:relative;height:210px;border-radius:16px;overflow:hidden;
background:linear-gradient(120deg,#0A1224,#120B2B);border:1px solid #1B2A44;
font-family:'Space Grotesk',sans-serif;">
<canvas id="c" style="position:absolute;inset:0;width:100%%;height:100%%"></canvas>
<div style="position:relative;padding:26px 30px;color:#EAF4FF">
<div style="font-size:34px;font-weight:700;letter-spacing:.5px">Threat detection, explained.</div>
<div style="color:#8FA3C0;margin-top:6px;font-family:Inter,sans-serif">
Classify alerts, trace the evidence, and keep the final decision with the analyst.</div>
<div style="display:flex;gap:34px;margin-top:22px">
<div><div class="n" data-t="TOTAL" style="font-size:30px;color:#22D3EE">0</div><div style="color:#8FA3C0;font-size:12px">alerts analysed</div></div>
<div><div class="n" data-t="ATTACKS" style="font-size:30px;color:#F43F5E">0</div><div style="color:#8FA3C0;font-size:12px">predicted attacks</div></div>
<div><div class="n" data-t="PENDING" style="font-size:30px;color:#FBBF24">0</div><div style="color:#8FA3C0;font-size:12px">awaiting approval</div></div>
</div></div></div>
<script>
const cv=document.getElementById('c'),cx=cv.getContext('2d');
function fit(){cv.width=cv.offsetWidth;cv.height=cv.offsetHeight}fit();
const P=[...Array(58)].map(()=>({x:Math.random()*cv.width,y:Math.random()*cv.height,
vx:(Math.random()-.5)*.5,vy:(Math.random()-.5)*.5,h:Math.random()<.1}));
function tick(){cx.clearRect(0,0,cv.width,cv.height);
for(const p of P){p.x+=p.vx;p.y+=p.vy;if(p.x<0||p.x>cv.width)p.vx*=-1;if(p.y<0||p.y>cv.height)p.vy*=-1}
for(let i=0;i<P.length;i++)for(let j=i+1;j<P.length;j++){
const d=Math.hypot(P[i].x-P[j].x,P[i].y-P[j].y);
if(d<120){cx.strokeStyle='rgba(139,92,246,'+(1-d/120)*.55+')';cx.beginPath();
cx.moveTo(P[i].x,P[i].y);cx.lineTo(P[j].x,P[j].y);cx.stroke()}}
for(const p of P){cx.fillStyle=p.h?'#F43F5E':'#22D3EE';cx.beginPath();
cx.arc(p.x,p.y,p.h?3.4:2,0,7);cx.fill()}
requestAnimationFrame(tick)}tick();
const T={TOTAL:%d,ATTACKS:%d,PENDING:%d};
document.querySelectorAll('.n').forEach(e=>{const t=T[e.dataset.t];let k=0;
const s=setInterval(()=>{k+=Math.max(1,Math.ceil(t/40));if(k>=t){k=t;clearInterval(s)}
e.textContent=k.toLocaleString()},28)});
</script>"""
    components.html(html % (total, attacks, pending), height=230)


def cards(items):
    inner = "".join(
        "<div class='card' style='--c:%s'><div class='v'>%s</div><div class='l'>%s</div></div>"
        % (c, v, l) for v, l, c in items)
    st.markdown("<div class='cards'>%s</div>" % inner, unsafe_allow_html=True)


def gauge(value, title):
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=value * 100, number={"suffix": "%", "font": {"size": 44}},
        title={"text": title},
        gauge={"axis": {"range": [0, 100]}, "bar": {"color": CYAN, "thickness": .28},
               "bgcolor": "#101B30", "borderwidth": 0,
               "steps": [{"range": [0, 40], "color": "rgba(52,211,153,.30)"},
                         {"range": [40, 70], "color": "rgba(251,191,36,.30)"},
                         {"range": [70, 90], "color": "rgba(251,146,60,.35)"},
                         {"range": [90, 100], "color": "rgba(244,63,94,.45)"}]}))
    fig.update_layout(height=280, **PLOT)
    return fig


PAGES = ["🏠 Command center", "🚨 Alert queue", "🔬 Investigation", "✅ Approvals",
         "📚 Intel", "💻 Terminal and control", "📄 Reports", "📊 Models", "📖 Project guide"]
with st.sidebar:
    st.markdown("<div class='brand'>SOC Copilot</div>", unsafe_allow_html=True)
    st.markdown("<span class='live'></span><span style='color:#8FA3C0;font-size:13px'>"
                "Detection engine online</span>", unsafe_allow_html=True)
    st.markdown("---")
    page = st.radio("Navigate", PAGES, label_visibility="collapsed")
    st.markdown("---")
    st.caption("Signed in as: %s" % st.session_state.get("user", "analyst"))
    if st.button("↪ Sign out", use_container_width=True):
        st.session_state["authenticated"] = False
        st.session_state.pop("user", None)
        st.rerun()
    st.caption("Defensive project on recorded data. The agent proposes, the analyst decides.")

total = len(alerts)
attacks = int((alerts["predicted"] == "ATTACK").sum())
pending = len(list_proposals("pending"))

# ------------------------------------------------------------ Command center
if page == PAGES[0]:
    hero(total, attacks, pending)
    crit = int((alerts["severity"] == "Critical").sum())
    cards([(f"{total:,}", "Alerts in queue", CYAN),
           (f"{attacks:,}", "Predicted attacks", PINK),
           (f"{crit:,}", "Critical severity", "#FB923C"),
           (f"{pending:,}", "Proposals pending", AMBER)])
    a, b, c = st.columns(3)
    a.plotly_chart(gauge(attacks / total, "Attack share of the queue"), use_container_width=True)
    d = alerts["severity"].value_counts().reindex(list(SEV), fill_value=0).reset_index()
    d.columns = ["severity", "count"]
    fig = px.pie(d, values="count", names="severity", hole=.62, color="severity", color_discrete_map=SEV)
    fig.update_layout(height=280, title="Severity mix", **PLOT)
    b.plotly_chart(fig, use_container_width=True)
    fig = px.sunburst(alerts, path=["predicted", "severity"], color="predicted",
                      color_discrete_map={"ATTACK": PINK, "BENIGN": CYAN})
    fig.update_layout(height=280, title="Prediction to severity", **PLOT)
    c.plotly_chart(fig, use_container_width=True)
    fig = px.histogram(alerts, x="prob_attack", color="predicted", nbins=40,
                       color_discrete_map={"ATTACK": PINK, "BENIGN": CYAN})
    fig.update_layout(height=300, title="How confident is the model?", bargap=.05, **PLOT)
    st.plotly_chart(fig, use_container_width=True)
    st.markdown("#### Work these first")
    st.dataframe(alerts.head(10), use_container_width=True, hide_index=True)

# ------------------------------------------------------------ Alert queue
elif page == PAGES[1]:
    st.markdown("### Alert queue")
    f1, f2 = st.columns(2)
    p_f = f1.selectbox("Prediction", ["All", "ATTACK", "BENIGN"])
    s_f = f2.selectbox("Severity", ["All"] + list(SEV))
    view = alerts
    if p_f != "All":
        view = view[view["predicted"] == p_f]
    if s_f != "All":
        view = view[view["severity"] == s_f]
    fig = px.scatter(view, x="alert_id", y="prob_attack", color="severity",
                     color_discrete_map=SEV, hover_data=["predicted", "actual"])
    fig.update_traces(marker=dict(size=9, line=dict(width=0)))
    fig.update_layout(height=330, title=f"{len(view):,} alerts", **PLOT)
    st.plotly_chart(fig, use_container_width=True)
    st.dataframe(view, use_container_width=True, hide_index=True, height=300)
    st.caption("The actual label is for evaluation only. The agent never sees it.")

# ------------------------------------------------------------ Investigation
elif page == PAGES[2]:
    st.markdown("### Investigation")
    aid = st.selectbox("Alert", alerts["alert_id"], key="inv_alert")
    info = get_alert(int(aid))
    row = alerts[alerts["alert_id"] == aid].iloc[0]
    g, s = st.columns([2, 3])
    g.plotly_chart(gauge(info["prob_attack"], "Attack probability"), use_container_width=True)
    exp = explain_alert(int(aid), top_n=10)
    top = pd.DataFrame(exp["top_features"]).sort_values("shap_value")
    fig = go.Figure(go.Bar(x=top["shap_value"], y=top["feature"], orientation="h",
                           marker_color=[PINK if v > 0 else CYAN for v in top["shap_value"]]))
    fig.update_layout(height=300, title="What pushed this prediction (red = attack)", **PLOT)
    s.plotly_chart(fig, use_container_width=True)
    cards([(row["severity"], "Severity", SEV[row["severity"]]), (info["predicted"], "Prediction", CYAN),
           (row["actual"], "Actual label (evaluation)", VIOLET), (str(aid), "Alert id", AMBER)])

    st.markdown("#### Agent investigation")
    st.markdown("<div class='warn'>One run uses about 6 Gemini requests and can take 5 minutes. "
                "The free limit is about 20 requests per day.</div>", unsafe_allow_html=True)
    ok = st.checkbox("I understand this uses my daily Gemini quota")
    if st.button("🤖 Run agent", disabled=not ok):
        with st.spinner("The agent is investigating alert %s..." % aid):
            try:
                from agent import run_agent
                st.session_state["agent_out"] = run_agent(int(aid))
            except Exception as ex:
                st.session_state["agent_out"] = {"error": str(ex)[:300]}
    st.markdown("<style>.panel{line-height:1.8;font-size:15px;padding:18px 22px}"
                ".step{line-height:1.65}.step b{margin-right:6px}</style>", unsafe_allow_html=True)
    st.caption("Offline test: runs the local tools only (no Gemini, no quota, no proposal).")
    if st.button("🧪 Run offline test (no API)"):
        try:
            a = get_alert(int(aid))
            e = explain_alert(int(aid), top_n=5)
            drivers = [f["feature"] for f in e["top_features"] if f.get("pushes_toward") == "ATTACK"][:3]
            query = ("denial of service attack network traffic" if a["predicted"] == "ATTACK"
                     else "normal benign network traffic false positive")
            pbs = search_playbooks(query, n_results=3)
            mitre = lookup_attack("denial of service", limit=2) if a["predicted"] == "ATTACK" else []
            st.session_state["offline_out"] = {"alert": int(aid), "pred": a["predicted"],
                                               "prob": a["prob_attack"], "features": e["top_features"],
                                               "query": query, "playbooks": pbs, "mitre": mitre}
        except Exception as ex:
            st.session_state["offline_out"] = {"error": str(ex)[:300]}
    off = st.session_state.get("offline_out")
    if off:
        if "error" in off:
            st.error(off["error"])
        else:
            st.markdown("#### Offline test result - alert %s" % off["alert"])
            c1, c2, c3 = st.columns(3)
            c1.metric("Prediction", off["pred"])
            c2.metric("Attack probability", "%.2f%%" % (off["prob"] * 100))
            c3.metric("Closest playbook", off["playbooks"][0].get("source", "-") if off["playbooks"] else "-")
            st.markdown("Top features pushing the prediction")
            st.dataframe(pd.DataFrame(off["features"]), hide_index=True)
            st.markdown("Playbook passages (search query: %s)" % off["query"])
            for r in off["playbooks"]:
                with st.expander("%s - %s" % (r.get("source"), r.get("section"))):
                    st.write(r.get("text", ""))
            if off["mitre"]:
                st.markdown("MITRE ATT&CK candidates")
                for m in off["mitre"]:
                    st.markdown("- [%s %s](%s)" % (m["id"], m["name"], m.get("url", "")))
            st.caption("Rule-based result from the local tools, not an LLM answer.")
    out = st.session_state.get("agent_out")
    if out:
        if "error" in out:
            st.error(out["error"])
        else:
            st.markdown("<div class='panel'>%s</div>" % out["final"].replace("\n", "<br>"),
                        unsafe_allow_html=True)
            for t in out["trace"]:
                st.markdown("<div class='step'><b>%s</b><div><b>%s</b><br>"
                            "<span style='color:#8FA3C0;font-size:13px'>%s</span></div></div>"
                            % (t["step"], t["tool"], str(t["args"])[:220]), unsafe_allow_html=True)
            if not out.get("offline"):
                st.info("The proposal is waiting in Approvals with status pending.")

# ------------------------------------------------------------ Approvals
elif page == PAGES[3]:
    st.markdown("### Approvals")
    st.caption("Approving records the decision only. Nothing is executed.")
    pend = list_proposals("pending")
    if not pend:
        st.info("No pending proposals. Run the agent from Investigation to create one.")
    for p in pend:
        st.markdown("<div class='panel'><b style='color:#22D3EE'>%s</b> on <b>%s</b> | alert %s"
                    "<br><span style='color:#8FA3C0'>%s</span></div>"
                    % (p["action"], p["target"], p["alert_id"], p["reason"]), unsafe_allow_html=True)
        b1, b2, _ = st.columns([1, 1, 5])
        if b1.button("✅ Approve", key="ok_" + p["id"]):
            decide_proposal(p["id"], "approved", "analyst")
            st.rerun()
        if b2.button("❌ Reject", key="no_" + p["id"]):
            decide_proposal(p["id"], "rejected", "analyst")
            st.rerun()
    allp = list_proposals()
    if allp:
        df = pd.DataFrame(allp)
        l, r = st.columns([2, 1])
        l.dataframe(df, use_container_width=True, hide_index=True)
        fig = px.pie(df, names="status", hole=.6, color="status",
                     color_discrete_map={"pending": AMBER, "approved": GREEN, "rejected": PINK})
        fig.update_layout(height=260, title="Decisions", **PLOT)
        r.plotly_chart(fig, use_container_width=True)

# ------------------------------------------------------------ Intel
elif page == PAGES[4]:
    st.markdown("### Intel")
    t1, t2, t3 = st.tabs(["Playbooks (RAG)", "MITRE ATT&CK", "Logs"])
    with t1:
        q = st.text_input("Ask the knowledge base", placeholder="What are the signs of a DoS attack?")
        if q:
            for r in search_playbooks(q, n_results=3):
                with st.expander("%s | %s" % (r.get("source"), r.get("section")), expanded=True):
                    st.write(r.get("text"))
    with t2:
        q2 = st.text_input("Technique id or words", placeholder="T1110 or brute force")
        if q2:
            for r in lookup_attack(q2, limit=3):
                st.markdown("**%s: %s**" % (r["id"], r["name"]))
                st.caption("Tactics: %s" % r["tactics"])
                st.write(str(r["description"])[:600])
                st.markdown("[Open on MITRE](%s)" % r["url"])
    with t3:
        st.caption("Synthetic logs, separate from the alerts.")
        c1, c2, c3 = st.columns(3)
        ip, ev, kw = c1.text_input("Source IP"), c2.text_input("Event"), c3.text_input("Keyword")
        if st.button("Search logs"):
            r = search_logs(src_ip=ip or None, event=ev or None, keyword=kw or None, limit=50)
            if "error" in r:
                st.error(r["error"])
            else:
                st.markdown("Matches: **%s**, showing **%s**" % (r["total_matches"], r["returned"]))
                df = pd.DataFrame(r["rows"])
                if not df.empty:
                    fig = px.scatter(df, x="timestamp", y="src_ip", color="event")
                    fig.update_layout(height=300, **PLOT)
                    st.plotly_chart(fig, use_container_width=True)
                    st.dataframe(df, use_container_width=True, hide_index=True)

# ------------------------------------------------------------ Terminal and control
elif page == PAGES[5]:
    st.markdown("### Terminal and control")
    t1, t2, t3 = st.tabs(["Analyst terminal", "Project commands", "PowerShell"])
    with t1:
        st.session_state.setdefault("history", [])
        cmd = None
        with st.form("term", clear_on_submit=True):
            typed = st.text_input("Type a command (help)")
            if st.form_submit_button("▶ Run") and typed.strip():
                cmd = typed.strip()
        presets = ["help", "alerts 5", "explain 1", "attack T1110", "logs ip 192.0.2.50", "proposals"]
        for col, p in zip(st.columns(len(presets)), presets):
            if col.button(p):
                cmd = p
        if cmd:
            if cmd.lower() == "clear":
                st.session_state["history"] = []
            else:
                st.session_state["history"].append("> " + cmd + "\n" + term_cmd(cmd))
        if st.session_state["history"]:
            st.code("\n\n".join(st.session_state["history"][-15:]), language="text")
    with t2:
        st.caption("Only the commands listed here can run. There is no free-text shell.")
        py = sys.executable
        cmds = {"Test the tools": ([py, "test_tools.py"], False, 300),
                "Test RAG on 30 questions": ([py, "test_rag_30.py"], False, 900),
                "Rebuild the knowledge base": ([py, "build_kb.py"], False, 900),
                "Evaluate the agent (3 new alerts)": ([py, "eval_agent.py"], True, 1800),
                "Test search_logs": ([py, "test_search_logs.py"], False, 300),
                "Test RAG (basic)": ([py, "test_rag.py"], False, 300),
                "Test phishing playbook": ([py, "test_phishing.py"], False, 300),
                "Test Gemini connection": ([py, "test_gemini.py"], True, 120),
                "Run agent on top alert": ([py, "test_agent.py"], True, 900),
                "Docker compose build": (["docker", "compose", "build"], False, 1800),
                "Git status": (["git", "status", "-sb"], False, 60)}
        ok = st.checkbox("I understand the Gemini tests use my daily quota", key="ok_cmd")
        st.caption("Buttons with a key icon use Gemini and stay disabled until you tick the box.")
        names = list(cmds)
        clicked = None
        for k in range(0, len(names), 3):
            for col, nm in zip(st.columns(3), names[k:k + 3]):
                uses_gemini = cmds[nm][1]
                label = ("🔑 " if uses_gemini else "▶ ") + nm
                if col.button(label, key="cmd_" + nm, disabled=(uses_gemini and not ok),
                              use_container_width=True):
                    clicked = nm
        if clicked:
            cmd, gem, limit = cmds[clicked]
            st.code(" ".join(cmd), language="powershell")
            with st.spinner("Running %s..." % clicked):
                out, code = run_script(cmd, limit)
            st.session_state["cmd_result"] = (clicked, code, out[-6000:])
        res = st.session_state.get("cmd_result")
        if res:
            (st.success if res[1] == 0 else st.error)("%s - exit code %s" % (res[0], res[1]))
            st.code(res[2] or "(no output)")

    with t3:
        st.caption("A real PowerShell on this computer. Each command runs in the folder you are in.")
        host = ""
        try:
            host = st.context.headers.get("host", "")
        except Exception:
            pass
        if host.split(":")[0] not in ("localhost", "127.0.0.1"):
            st.error("PowerShell is off because this page was not opened through localhost. "
                     "Start the dashboard with --server.address localhost, then open "
                     "http://localhost:8501.")
        else:
            st.session_state.setdefault("ps_cwd", str(ROOT))
            st.session_state.setdefault("ps_hist", [])
            with st.form("ps_form", clear_on_submit=True):
                ps_in = st.text_input("Command", placeholder="git status -sb")
                run_it = st.form_submit_button("▶ Run")
            if run_it and ps_in.strip():
                script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
                          "Set-Location -LiteralPath '%s'; %s; "
                          "Write-Output ('@@CWD@@' + (Get-Location).Path)"
                          % (st.session_state["ps_cwd"].replace("'", "''"), ps_in))
                try:
                    r = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                                       capture_output=True, text=True, encoding="utf-8",
                                       errors="replace", timeout=300)
                    text = (r.stdout or "") + (r.stderr or "")
                except subprocess.TimeoutExpired:
                    text = "Stopped after 300 seconds."
                except FileNotFoundError:
                    text = "PowerShell was not found on this machine."
                lines = text.splitlines()
                for i in range(len(lines) - 1, -1, -1):
                    if lines[i].startswith("@@CWD@@"):
                        st.session_state["ps_cwd"] = lines[i][7:]
                        del lines[i]
                        break
                st.session_state["ps_hist"].append(
                    "PS %s> %s\n%s" % (st.session_state["ps_cwd"], ps_in, "\n".join(lines)))
            if st.button("Clear screen"):
                st.session_state["ps_hist"] = []
                st.rerun()
            if st.session_state["ps_hist"]:
                st.code("\n\n".join(st.session_state["ps_hist"][-12:]), language="powershell")
            st.caption("Commands that wait for input will hang until the 300-second stop.")

# ------------------------------------------------------------ Reports
elif page == PAGES[6]:
    st.markdown("### Reports")
    files = sorted((ROOT / "reports").glob("*.md"), reverse=True)
    if not files:
        st.info("No reports yet. The agent writes one at the end of each investigation.")
    else:
        pick = st.selectbox("Report", [f.name for f in files])
        text = (ROOT / "reports" / pick).read_text(encoding="utf-8")
        st.markdown("<div class='panel'>", unsafe_allow_html=True)
        st.markdown(text)
        st.markdown("</div>", unsafe_allow_html=True)
        st.download_button("Download report", text, file_name=pick)

# ------------------------------------------------------------ Models
elif page == PAGES[8]:
    st.markdown("### Project guide")
    st.markdown("<style>div[role='tabpanel'] [data-testid='stMarkdownContainer']"
                "{direction:rtl;text-align:right;line-height:1.9;font-size:15px}</style>",
                unsafe_allow_html=True)
    g1, g2, g3, g4, g5 = st.tabs(["الفكرة", "كيف يعمل", "الصفحات والاختبارات",
                                  "النتائج والحدود", "الحالة والخطوات"])
    with g1:
        st.markdown("""
**SOC Copilot** مساعد ذكي لمحلل مركز العمليات الأمنية (SOC). يرتّب التنبيهات ويشرحها ويكتب مسودة تقرير الحادثة، **والقرار النهائي للمحلل البشري**.

**المشكلة:** تنبيهات أمنية كثيرة ومعظمها إنذارات كاذبة، فيتأخر المحلل عن الحوادث الحقيقية.

**المكونات الثلاثة:**

1. **كشف الشذوذ (ML):** نموذج على حركة الشبكة (Isolation Forest خط أساس، ثم Random Forest وXGBoost) مع تفسير كل تنبيه بـ SHAP.
2. **RAG:** استرجاع من MITRE ATT&CK وكتيبات الاستجابة مع ذكر المصدر. القاعدة: لا إجابة بلا مصدر.
3. **وكيل ذكي (Agent):** يخطط خطوات التحقيق ويستدعي أدوات (حتى 6 جولات)، ثم يكتب التقرير ويقترح إجراءً.

مشروع دفاعي على بيانات مسجلة. **الوكيل يقترح والمحلل يقرر**، وأي موافقة تُسجَّل فقط ولا يُنفَّذ شيء.
""")
    with g2:
        st.markdown("""
**مسار العمل (7 مراحل):** تنبيه جديد، ثم التصنيف والتفسير، ثم ترتيب الأولوية، ثم تحقيق الوكيل، ثم مسودة التقرير ومقترح الإجراء، ثم **موافقة المحلل** (من صفحة Approvals). إذا وافق يُسجَّل القرار، وإذا رفض يُغلق مع تسجيل السبب.

**الأدوات السبع للوكيل (`agent_tools.py`):** `get_alert` و`search_logs` و`explain_alert` و`lookup_attack` و`search_playbooks` و`write_report` و`propose_action`.

- `propose_action` تسجّل مقترحاً فقط وتحتاج موافقة المحلل.
- الوكيل لا يملك أداة الموافقة (`decide_proposal`)، فهي للمحلل من الواجهة فقط.
- الوكيل لا يرى `search_logs`، وهي متاحة للمحلل من صفحة Terminal.

**النموذج اللغوي:** Gemini عبر Google AI Studio (الحساب المجاني نحو 20 طلباً في اليوم)، والتحقيق الواحد نحو 6 طلبات. طبقة الأدوات مستقلة عن النموذج، لذلك يعمل **زر الاختبار بدون API** في صفحة Investigation بالأدوات المحلية فقط.
""")
    with g3:
        st.markdown("""
**صفحات اللوحة:**

| الصفحة | ما تفعله |
| --- | --- |
| Command center | ملخص: عدد التنبيهات والهجمات المتوقعة والمعلّقة |
| Alert queue | قائمة التنبيهات مع فلتر حسب التصنيف والخطورة |
| Investigation | احتمال الهجوم وتفسير SHAP، وزر الوكيل، وزر الاختبار بدون API |
| Approvals | المقترحات المعلّقة: موافقة أو رفض (تسجيل فقط) |
| Intel | البحث في الكتيبات (RAG) وMITRE ATT&CK والسجلات |
| Terminal and control | أوامر المحلل وأزرار الاختبارات وPowerShell محلي |
| Reports | تقارير الوكيل المحفوظة |
| Models | مقاييس النماذج والرسوم |

**الاختبارات** (من Terminal and control ثم Project commands). علامة Gemini تعني أنها تستهلك الحصة اليومية:

| الزر | يشغّل | Gemini |
| --- | --- | --- |
| Test the tools | `test_tools.py` | لا |
| Test search_logs | `test_search_logs.py` | لا |
| Test RAG (basic) | `test_rag.py` | لا |
| Test RAG on 30 questions | `test_rag_30.py` | لا |
| Test phishing playbook | `test_phishing.py` | لا |
| Test Gemini connection | `test_gemini.py` | نعم |
| Run agent on top alert | `test_agent.py` | نعم |
| Evaluate the agent (3 new alerts) | `eval_agent.py` | نعم (نحو 18 طلباً) |
| Rebuild the knowledge base | `build_kb.py` | لا |
| Docker compose build | `docker compose build` | لا |
""")
    with g4:
        st.markdown("""
**النماذج (فئة الهجوم، اختبار من نفس اليوم):**

| النموذج | Precision | Recall | F1 | إنذارات كاذبة |
| --- | --- | --- | --- | --- |
| Isolation Forest | 0.358 | 0.011 | 0.021 | 0.97% |
| Random Forest | 0.998 | 0.998 | 0.998 | 0.09% |
| XGBoost | 0.999 | 1.000 | 0.999 | 0.06% |

**RAG (30 سؤالاً):** top1 = 25/30 وtop3 = 28/30. الأسئلة كتبها Claude فليست محايدة تماماً، وفيها إخفاق حقيقي في سؤال DoS.

**حدود يجب ذكرها في التقرير:**

- التدريب والاختبار من نفس اليوم ونفس أنواع الهجمات (DoS وHeartbleed)، ولم نختبر هجوماً لم يره النموذج.
- عينات Heartbleed قليلة (11)، وفي وسوم CIC-IDS2017 أخطاء معروفة.
- الكتيبات الستة كتبها Claude من معلومات عامة ولم يراجعها مختص.
- السجلات الاصطناعية منفصلة وغير مرتبطة بالتنبيهات.
- تقييم الوكيل الكامل (10 تنبيهات) لم يكتمل بسبب حد 20 طلباً يومياً، وزمن التحقيق نحو 264 إلى 360 ثانية.
""")
    with g5:
        st.markdown("""
**الحالة (حتى 19 ديسمبر 2026):** التقدم التقريبي 85 إلى 88% (تقدير وليس رقماً مقاساً). شاشة تسجيل الدخول تعمل، والمستودع محدّث، وسكربتات الاختبار المحلية تعمل، والـ Docker في مرحلة البناء.

**الخطوات المتبقية:**

1. إكمال `docker compose build` ثم `docker compose up` والتحقق من اللوحة داخل الحاوية.
2. تقييم الوكيل على الأيام (3 تنبيهات يومياً) حتى 10 تنبيهات، وتجربة زر Run agent بعد تجدد الحصة.
3. توسيع RAG: مقاطع NIST SP 800-61 من مصدر نتحقق منه، ومراجعة الكتيبات، وتحسين كتيب DoS.
4. التقييم: 20 محاولة حقن أوامر، والتحقق على UNSW-NB15، وتحليل الأخطاء.
5. التقرير النهائي والعرض وفيديو احتياطي، وتأكيد تسجيل المشروع مع الدكتور وسؤاله عن النموذج اللغوي المسموح.

هذه الصفحة نص ثابت، فإذا تقدّم المشروع يُحدَّث نصها في `dashboard.py`.
""")

else:
    st.markdown("### Models")
    res = pd.DataFrame({"Model": ["Isolation Forest", "Random Forest", "XGBoost"],
                        "Precision": [.358, .998, .999], "Recall": [.011, .998, 1.0],
                        "F1": [.021, .998, .999], "False alarms %": [.97, .09, .06]})
    l, r = st.columns([3, 2])
    fig = px.bar(res.melt(id_vars="Model", value_vars=["Precision", "Recall", "F1"]),
                 x="Model", y="value", color="variable", barmode="group")
    fig.update_layout(height=330, title="Attack class, test split", **PLOT)
    l.plotly_chart(fig, use_container_width=True)
    r.dataframe(res, use_container_width=True, hide_index=True)
    r.caption("Same-day data and the same attack types (DoS, Heartbleed). Unseen attacks were not tested.")
    pred = (model.predict_proba(X)[:, 1] >= 0.5).astype(int)
    m = st.columns(4)
    m[0].metric("Accuracy", "%.2f%%" % (accuracy_score(y, pred) * 100))
    m[1].metric("Precision", "%.2f%%" % (precision_score(y, pred, zero_division=0) * 100))
    m[2].metric("Recall", "%.2f%%" % (recall_score(y, pred, zero_division=0) * 100))
    m[3].metric("F1", "%.2f%%" % (f1_score(y, pred, zero_division=0) * 100))
    cm = confusion_matrix(y, pred, labels=[0, 1])
    fig = px.imshow(cm, text_auto=True, x=["BENIGN", "ATTACK"], y=["BENIGN", "ATTACK"],
                    color_continuous_scale=[[0, "#0D1628"], [1, VIOLET]],
                    labels={"x": "Predicted", "y": "Actual"})
    fig.update_layout(height=340, title="Confusion matrix on the 300-alert queue", **PLOT)
    st.plotly_chart(fig, use_container_width=True)
    i1, i2 = st.columns(2)
    for col, fn in [(i1, "class_distribution.png"), (i2, "shap_summary.png")]:
        if (ROOT / fn).exists():
            col.image(str(ROOT / fn), caption=fn, use_container_width=True)
