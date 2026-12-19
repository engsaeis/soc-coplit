# fix_offline2.py - يحسّن عرض نتيجة الاختبار بدون API (جداول وبطاقات بدل نص مضغوط)
# ويوسّع المسافات في صندوق نتيجة الوكيل وخطواته. شغّل fix_offline.py قبله.
from pathlib import Path

p = Path("dashboard.py")
raw = p.read_bytes().decode("utf-8")
crlf = "\r\n" in raw
src = raw.replace("\r\n", "\n")

START = '    st.caption("Offline test: runs'
END = '    out = st.session_state.get("agent_out")\n'
if "Run offline test" not in src:
    raise SystemExit("شغّل fix_offline.py أولاً.")
if "offline_out" in src:
    raise SystemExit("هذا التعديل مطبّق مسبقاً، لا تغيير.")
i, j = src.find(START), src.find(END)
if i < 0 or j < 0 or j < i or src.count(END) != 1:
    raise SystemExit("لم أجد المكان المناسب، لم أغيّر شيئاً.")

BLOCK = r'''    st.markdown("<style>.panel{line-height:1.8;font-size:15px;padding:18px 22px}"
                ".step{line-height:1.65}.step b{margin-right:6px}</style>", unsafe_allow_html=True)
    st.caption("Offline test: runs the local tools only (no Gemini, no quota, no proposal).")
    if st.button("🧪 Run offline test (no API)"):
        try:
            a = get_alert(int(aid))
            e = explain_alert(int(aid), top_n=5)
            drivers = [f["feature"] for f in e["top_features"] if f.get("pushes_toward") == "ATTACK"][:3]
            query = " ".join(drivers) if drivers else "network traffic"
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
'''

src = src[:i] + BLOCK + src[j:]
if crlf:
    src = src.replace("\n", "\r\n")
p.write_bytes(src.encode("utf-8"))
print("تم: حُسّن العرض. أعد تشغيل اللوحة.")