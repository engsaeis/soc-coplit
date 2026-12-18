import json
from pathlib import Path

import pandas as pd
import streamlit as st

from tools import (load_data, load_model, get_alert, explain_alert,
                   search_logs, lookup_attack, search_playbooks,
                   propose_action, list_proposals, decide_proposal)
from ui_theme import apply_theme
from agent import run_agent

st.set_page_config(page_title="SOC Copilot", page_icon="🛡️", layout="wide")
apply_theme()

X, y = load_data()
model = load_model()


@st.cache_data
def build_alerts():
    probs = model.predict_proba(X)[:, 1]
    df = pd.DataFrame({
        "alert_id": range(1, len(X) + 1),
        "prob_attack": probs.round(3),
        "predicted": ["ATTACK" if p >= 0.5 else "BENIGN" for p in probs],
        "actual": ["ATTACK" if v == 1 else "BENIGN" for v in y],
    })
    return df.sort_values("prob_attack", ascending=False).reset_index(drop=True)


alerts = build_alerts()

HELP_TEXT = """الأوامر المتاحة:
  alerts [n]                      أعلى n تنبيهات خطورة
  alert <id>                      ملخص تنبيه
  explain <id> [n]                أهم ميزات SHAP
  logs ip <ip>                    بحث بعنوان IP
  logs event <event>              بحث بنوع الحدث
  logs kw <كلمة>                  بحث بكلمة
  attack <T1110 او كلمات>         بحث في MITRE ATT&CK
  playbook <سؤال>                 بحث في الكتيبات
  propose <id> <action> <target> <reason>
  proposals [pending|approved|rejected]
  approve <proposal_id>
  reject <proposal_id>
  clear                           مسح الشاشة"""


def pretty(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2, default=str)


def run_command(cmd):
    parts = cmd.split()
    name = parts[0].lower()
    args = parts[1:]
    try:
        if name == "help":
            return HELP_TEXT
        if name == "alerts":
            n = int(args[0]) if args else 5
            return alerts.head(n).to_string(index=False)
        if name == "alert":
            a = get_alert(args[0])
            if "error" in a:
                return a["error"]
            return "alert_id: %s\nprob_attack: %s\npredicted: %s" % (
                a["alert_id"], a["prob_attack"], a["predicted"])
        if name == "explain":
            n = int(args[1]) if len(args) > 1 else 5
            e = explain_alert(args[0], top_n=n)
            if "error" in e:
                return e["error"]
            return "\n".join(
                "%-30s %8s -> %s" % (f["feature"], f["shap_value"], f["pushes_toward"])
                for f in e["top_features"])
        if name == "logs":
            kw = {}
            for i in range(0, len(args) - 1, 2):
                if args[i] == "ip":
                    kw["src_ip"] = args[i + 1]
                elif args[i] == "event":
                    kw["event"] = args[i + 1]
                elif args[i] == "kw":
                    kw["keyword"] = args[i + 1]
            r = search_logs(limit=10, **kw)
            lines = ["total_matches: %s (showing %s)" % (r["total_matches"], r["returned"])]
            for row in r["rows"]:
                lines.append("%s %s %s %s" % (
                    row["timestamp"], row["src_ip"], row["event"], row["detail"]))
            return "\n".join(lines)
        if name == "attack":
            return pretty(lookup_attack(" ".join(args)))
        if name == "playbook":
            return pretty(search_playbooks(" ".join(args)))
        if name == "propose":
            if len(args) < 4:
                return "الصيغة: propose <id> <action> <target> <reason>"
            return pretty(propose_action(int(args[0]), args[1], args[2], " ".join(args[3:])))
        if name == "proposals":
            items = list_proposals(args[0] if args else None)
            if not items:
                return "لا توجد مقترحات"
            return "\n".join("%s | alert %s | %s %s | %s" % (p["id"], p["alert_id"], p["action"], p["target"], p["status"])
                for p in items)
        if name == "approve":
            return pretty(decide_proposal(args[0], "approved", "analyst"))
        if name == "reject":
            return pretty(decide_proposal(args[0], "rejected", "analyst"))
        return "أمر غير معروف. اكتب help"
    except (IndexError, ValueError):
        return "ينقص معامل أو قيمته خاطئة. اكتب help"
    except Exception as ex:
        return "خطأ: " + str(ex)


PAGES = ["🏠 الرئيسية", "🚨 التنبيهات", "💻 Terminal", "✅ الموافقات", "📄 التقارير", "🤖 تحقيق الوكيل"]
st.sidebar.title("🛡️ SOC Copilot")
page = st.sidebar.radio("القائمة", PAGES)

st.title("🛡️ SOC Copilot")

if page == PAGES[0]:
    c1, c2, c3 = st.columns(3)
    c1.metric("عدد التنبيهات", len(alerts))
    c2.metric("تنبيهات مصنفة هجوم", int((alerts["predicted"] == "ATTACK").sum()))
    c3.metric("مقترحات بانتظار الموافقة", len(list_proposals("pending")))

    st.subheader("نتائج النماذج (تصنيف سليم أو هجوم)")
    st.dataframe(pd.DataFrame({
        "النموذج": ["Isolation Forest", "Random Forest", "XGBoost"],
        "Precision": [0.358, 0.998, 0.999],
        "Recall": [0.011, 0.998, 1.000],
        "F1": [0.021, 0.998, 0.999],
        "إنذارات كاذبة %": [0.97, 0.09, 0.06],
    }), use_container_width=True, hide_index=True)

    i1, i2 = st.columns(2)
    for col, fname, cap in [(i1, "class_distribution.png", "توزيع الفئات"),
                            (i2, "shap_summary.png", "أهم الميزات (SHAP)")]:
        path = Path.cwd() / fname
        if path.exists():
            col.image(str(path), caption=cap, use_container_width=True)
        else:
            col.info("الملف غير موجود: " + fname)

elif page == PAGES[1]:
    flt = st.selectbox("تصفية حسب التصنيف", ["الكل", "ATTACK", "BENIGN"])
    view = alerts if flt == "الكل" else alerts[alerts["predicted"] == flt]
    st.dataframe(view, use_container_width=True, height=280)

    chosen = st.selectbox("اختر alert_id", view["alert_id"])
    info = get_alert(chosen)
    m1, m2, m3 = st.columns(3)
    m1.metric("احتمال الهجوم", "%.1f%%" % (info["prob_attack"] * 100))
    m2.metric("التصنيف", info["predicted"])
    m3.metric("الوسم الحقيقي (للتحقق)", alerts[alerts["alert_id"] == chosen]["actual"].iloc[0])

    exp = explain_alert(chosen, top_n=10)
    top = pd.Series({f["feature"]: f["shap_value"] for f in exp["top_features"]})
    st.write("أهم 10 ميزات (الموجب يدفع نحو ATTACK):")
    st.bar_chart(top)
    with st.expander("كل الميزات (77)"):
        st.dataframe(pd.Series(info["features"]).to_frame("value"), use_container_width=True)

elif page == PAGES[2]:
    if "history" not in st.session_state:
        st.session_state["history"] = []

    cmd = None
    with st.form("term_form", clear_on_submit=True):
        typed = st.text_input("اكتب أمراً (help للمساعدة)")
        go = st.form_submit_button("▶ تنفيذ")
    if go and typed.strip():
        cmd = typed.strip()

    presets = ["help", "alerts 5", "explain 1", "attack T1110", "logs ip 192.0.2.50", "proposals"]
    cols = st.columns(len(presets))
    for col, p in zip(cols, presets):
        if col.button(p):
            cmd = p

    if cmd:
        if cmd.lower() == "clear":
            st.session_state["history"] = []
        else:
            st.session_state["history"].append("> " + cmd + "\n" + run_command(cmd))

    if st.session_state["history"]:
        st.code("\n\n".join(st.session_state["history"][-15:]), language="text")

elif page == PAGES[3]:
    pending = list_proposals("pending")
    st.subheader("مقترحات بانتظار قرار المحلل (%d)" % len(pending))
    if not pending:
        st.info("لا توجد مقترحات معلقة")
    for p in pending:
        st.markdown("%s على %s | تنبيه %s" % (p["action"], p["target"], p["alert_id"]))
        st.write("السبب: " + p["reason"])
        b1, b2, _ = st.columns([1, 1, 4])
        if b1.button("✅ موافقة", key="ok_" + p["id"]):
            decide_proposal(p["id"], "approved", "analyst")
            st.rerun()
        if b2.button("❌ رفض", key="no_" + p["id"]):
            decide_proposal(p["id"], "rejected", "analyst")
            st.rerun()
        st.divider()
    st.subheader("كل المقترحات")
    allp = list_proposals()
    if allp:
        st.dataframe(pd.DataFrame(allp), use_container_width=True)

elif page == PAGES[5]:
    st.subheader("تحقيق الوكيل في تنبيه")
    st.caption("كل تحقيق يستهلك نحو 6 طلبات من حد Gemini المجاني (20 طلباً يومياً).")
    aid = st.selectbox("اختر alert_id", alerts["alert_id"], key="agent_alert")
    if st.button("🤖 حقق"):
        with st.spinner("الوكيل يحقق..."):
            try:
                st.session_state["agent_out"] = run_agent(int(aid))
            except Exception as ex:
                st.session_state["agent_out"] = {"error": str(ex)[:300]}
    out = st.session_state.get("agent_out")
    if out:
        if "error" in out:
            st.error(out["error"])
        else:
            st.markdown("### الرسالة النهائية")
            st.markdown(out["final"])
            st.markdown("### خطوات الأدوات")
            for t in out["trace"]:
                st.code("%s. %s %s" % (t["step"], t["tool"], t["args"]), language="text")
            st.info("المقترح يظهر في صفحة الموافقات بحالة pending.")

else:
    files = sorted((Path.cwd() / "reports").glob("*.md"), reverse=True)
    if not files:
        st.info("لا توجد تقارير بعد")
    else:
        pick = st.selectbox("اختر تقريراً", [f.name for f in files])
        st.markdown((Path.cwd() / "reports" / pick).read_text(encoding="utf-8"))