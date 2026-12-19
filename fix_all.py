# fix_all.py - كل تعديلات الاختبارات في كود واحد (بديل fix_offline و fix_offline2 و fix_dash2 و fix_dash3).
# آمن للتشغيل سواء طبّقت السكربتات القديمة أم لا، ولا يكرر أي تعديل موجود.
from pathlib import Path

OFF_ANCHOR = '    out = st.session_state.get("agent_out")\n'
OFF_START = '    st.caption("Offline test: runs'
OFF_BLOCK = '    st.markdown("<style>.panel{line-height:1.8;font-size:15px;padding:18px 22px}"\n                ".step{line-height:1.65}.step b{margin-right:6px}</style>", unsafe_allow_html=True)\n    st.caption("Offline test: runs the local tools only (no Gemini, no quota, no proposal).")\n    if st.button("🧪 Run offline test (no API)"):\n        try:\n            a = get_alert(int(aid))\n            e = explain_alert(int(aid), top_n=5)\n            drivers = [f["feature"] for f in e["top_features"] if f.get("pushes_toward") == "ATTACK"][:3]\n            query = " ".join(drivers) if drivers else "network traffic"\n            pbs = search_playbooks(query, n_results=3)\n            mitre = lookup_attack("denial of service", limit=2) if a["predicted"] == "ATTACK" else []\n            st.session_state["offline_out"] = {"alert": int(aid), "pred": a["predicted"],\n                                               "prob": a["prob_attack"], "features": e["top_features"],\n                                               "query": query, "playbooks": pbs, "mitre": mitre}\n        except Exception as ex:\n            st.session_state["offline_out"] = {"error": str(ex)[:300]}\n    off = st.session_state.get("offline_out")\n    if off:\n        if "error" in off:\n            st.error(off["error"])\n        else:\n            st.markdown("#### Offline test result - alert %s" % off["alert"])\n            c1, c2, c3 = st.columns(3)\n            c1.metric("Prediction", off["pred"])\n            c2.metric("Attack probability", "%.2f%%" % (off["prob"] * 100))\n            c3.metric("Closest playbook", off["playbooks"][0].get("source", "-") if off["playbooks"] else "-")\n            st.markdown("**Top features pushing the prediction**")\n            st.dataframe(pd.DataFrame(off["features"]), hide_index=True)\n            st.markdown("**Playbook passages** (search query: `%s`)" % off["query"])\n            for r in off["playbooks"]:\n                with st.expander("%s - %s" % (r.get("source"), r.get("section"))):\n                    st.write(r.get("text", ""))\n            if off["mitre"]:\n                st.markdown("**MITRE ATT&CK candidates**")\n                for m in off["mitre"]:\n                    st.markdown("- [%s %s](%s)" % (m["id"], m["name"], m.get("url", "")))\n            st.caption("Rule-based result from the local tools, not an LLM answer.")\n'
GIT = '                "Git status": (["git", "status", "-sb"], False, 60)}\n'
PG = '"📊 Models"]'
ELSE = '\nelse:\n    st.markdown("### Models")'
EXTRA = '                "Test search_logs": ([py, "test_search_logs.py"], False, 300),\n                "Test RAG (basic)": ([py, "test_rag.py"], False, 300),\n                "Test phishing playbook": ([py, "test_phishing.py"], False, 300),\n                "Test Gemini connection": ([py, "test_gemini.py"], True, 120),\n                "Run agent on top alert": ([py, "test_agent.py"], True, 900),\n                "Docker compose build": (["docker", "compose", "build"], False, 1800),\n'
GUIDE = '\nelif page == PAGES[8]:\n    st.markdown("### Project guide")\n    st.markdown("<style>div[role=\'tabpanel\'] [data-testid=\'stMarkdownContainer\']"\n                "{direction:rtl;text-align:right;line-height:1.9;font-size:15px}</style>",\n                unsafe_allow_html=True)\n    g1, g2, g3, g4, g5 = st.tabs(["الفكرة", "كيف يعمل", "الصفحات والاختبارات",\n                                  "النتائج والحدود", "الحالة والخطوات"])\n    with g1:\n        st.markdown("""\n**SOC Copilot** مساعد ذكي لمحلل مركز العمليات الأمنية (SOC). يرتّب التنبيهات ويشرحها ويكتب مسودة تقرير الحادثة، **والقرار النهائي للمحلل البشري**.\n\n**المشكلة:** تنبيهات أمنية كثيرة ومعظمها إنذارات كاذبة، فيتأخر المحلل عن الحوادث الحقيقية.\n\n**المكونات الثلاثة:**\n\n1. **كشف الشذوذ (ML):** نموذج على حركة الشبكة (Isolation Forest خط أساس، ثم Random Forest وXGBoost) مع تفسير كل تنبيه بـ SHAP.\n2. **RAG:** استرجاع من MITRE ATT&CK وكتيبات الاستجابة مع ذكر المصدر. القاعدة: لا إجابة بلا مصدر.\n3. **وكيل ذكي (Agent):** يخطط خطوات التحقيق ويستدعي أدوات (حتى 6 جولات)، ثم يكتب التقرير ويقترح إجراءً.\n\nمشروع دفاعي على بيانات مسجلة. **الوكيل يقترح والمحلل يقرر**، وأي موافقة تُسجَّل فقط ولا يُنفَّذ شيء.\n""")\n    with g2:\n        st.markdown("""\n**مسار العمل (7 مراحل):** تنبيه جديد، ثم التصنيف والتفسير، ثم ترتيب الأولوية، ثم تحقيق الوكيل، ثم مسودة التقرير ومقترح الإجراء، ثم **موافقة المحلل** (من صفحة Approvals). إذا وافق يُسجَّل القرار، وإذا رفض يُغلق مع تسجيل السبب.\n\n**الأدوات السبع للوكيل (`agent_tools.py`):** `get_alert` و`search_logs` و`explain_alert` و`lookup_attack` و`search_playbooks` و`write_report` و`propose_action`.\n\n- `propose_action` تسجّل مقترحاً فقط وتحتاج موافقة المحلل.\n- الوكيل لا يملك أداة الموافقة (`decide_proposal`)، فهي للمحلل من الواجهة فقط.\n- الوكيل لا يرى `search_logs`، وهي متاحة للمحلل من صفحة Terminal.\n\n**النموذج اللغوي:** Gemini عبر Google AI Studio (الحساب المجاني نحو 20 طلباً في اليوم)، والتحقيق الواحد نحو 6 طلبات. طبقة الأدوات مستقلة عن النموذج، لذلك يعمل **زر الاختبار بدون API** في صفحة Investigation بالأدوات المحلية فقط.\n""")\n    with g3:\n        st.markdown("""\n**صفحات اللوحة:**\n\n| الصفحة | ما تفعله |\n| --- | --- |\n| Command center | ملخص: عدد التنبيهات والهجمات المتوقعة والمعلّقة |\n| Alert queue | قائمة التنبيهات مع فلتر حسب التصنيف والخطورة |\n| Investigation | احتمال الهجوم وتفسير SHAP، وزر الوكيل، وزر الاختبار بدون API |\n| Approvals | المقترحات المعلّقة: موافقة أو رفض (تسجيل فقط) |\n| Intel | البحث في الكتيبات (RAG) وMITRE ATT&CK والسجلات |\n| Terminal and control | أوامر المحلل وأزرار الاختبارات وPowerShell محلي |\n| Reports | تقارير الوكيل المحفوظة |\n| Models | مقاييس النماذج والرسوم |\n\n**الاختبارات** (من Terminal and control ثم Project commands). علامة Gemini تعني أنها تستهلك الحصة اليومية:\n\n| الزر | يشغّل | Gemini |\n| --- | --- | --- |\n| Test the tools | `test_tools.py` | لا |\n| Test search_logs | `test_search_logs.py` | لا |\n| Test RAG (basic) | `test_rag.py` | لا |\n| Test RAG on 30 questions | `test_rag_30.py` | لا |\n| Test phishing playbook | `test_phishing.py` | لا |\n| Test Gemini connection | `test_gemini.py` | نعم |\n| Run agent on top alert | `test_agent.py` | نعم |\n| Evaluate the agent (3 new alerts) | `eval_agent.py` | نعم (نحو 18 طلباً) |\n| Rebuild the knowledge base | `build_kb.py` | لا |\n| Docker compose build | `docker compose build` | لا |\n""")\n    with g4:\n        st.markdown("""\n**النماذج (فئة الهجوم، اختبار من نفس اليوم):**\n\n| النموذج | Precision | Recall | F1 | إنذارات كاذبة |\n| --- | --- | --- | --- | --- |\n| Isolation Forest | 0.358 | 0.011 | 0.021 | 0.97% |\n| Random Forest | 0.998 | 0.998 | 0.998 | 0.09% |\n| XGBoost | 0.999 | 1.000 | 0.999 | 0.06% |\n\n**RAG (30 سؤالاً):** top1 = 25/30 وtop3 = 28/30. الأسئلة كتبها Claude فليست محايدة تماماً، وفيها إخفاق حقيقي في سؤال DoS.\n\n**حدود يجب ذكرها في التقرير:**\n\n- التدريب والاختبار من نفس اليوم ونفس أنواع الهجمات (DoS وHeartbleed)، ولم نختبر هجوماً لم يره النموذج.\n- عينات Heartbleed قليلة (11)، وفي وسوم CIC-IDS2017 أخطاء معروفة.\n- الكتيبات الستة كتبها Claude من معلومات عامة ولم يراجعها مختص.\n- السجلات الاصطناعية منفصلة وغير مرتبطة بالتنبيهات.\n- تقييم الوكيل الكامل (10 تنبيهات) لم يكتمل بسبب حد 20 طلباً يومياً، وزمن التحقيق نحو 264 إلى 360 ثانية.\n""")\n    with g5:\n        st.markdown("""\n**الحالة (حتى 19 ديسمبر 2026):** التقدم التقريبي 85 إلى 88% (تقدير وليس رقماً مقاساً). شاشة تسجيل الدخول تعمل، والمستودع محدّث، وسكربتات الاختبار المحلية تعمل، والـ Docker في مرحلة البناء.\n\n**الخطوات المتبقية:**\n\n1. إكمال `docker compose build` ثم `docker compose up` والتحقق من اللوحة داخل الحاوية.\n2. تقييم الوكيل على الأيام (3 تنبيهات يومياً) حتى 10 تنبيهات، وتجربة زر Run agent بعد تجدد الحصة.\n3. توسيع RAG: مقاطع NIST SP 800-61 من مصدر نتحقق منه، ومراجعة الكتيبات، وتحسين كتيب DoS.\n4. التقييم: 20 محاولة حقن أوامر، والتحقق على UNSW-NB15، وتحليل الأخطاء.\n5. التقرير النهائي والعرض وفيديو احتياطي، وتأكيد تسجيل المشروع مع الدكتور وسؤاله عن النموذج اللغوي المسموح.\n\nهذه الصفحة نص ثابت، فإذا تقدّم المشروع يُحدَّث نصها في `dashboard.py`.\n""")\n'
CMD_START = '        pick = st.selectbox("Command", list(cmds))\n'
CMD_END = '            st.code(out[-6000:] or "(no output)")\n'
CMD_NEW = '        ok = st.checkbox("I understand the Gemini tests use my daily quota", key="ok_cmd")\n        st.caption("Buttons with a key icon use Gemini and stay disabled until you tick the box.")\n        names = list(cmds)\n        clicked = None\n        for k in range(0, len(names), 3):\n            for col, nm in zip(st.columns(3), names[k:k + 3]):\n                uses_gemini = cmds[nm][1]\n                label = ("🔑 " if uses_gemini else "▶ ") + nm\n                if col.button(label, key="cmd_" + nm, disabled=(uses_gemini and not ok),\n                              use_container_width=True):\n                    clicked = nm\n        if clicked:\n            cmd, gem, limit = cmds[clicked]\n            st.code(" ".join(cmd), language="powershell")\n            with st.spinner("Running %s..." % clicked):\n                out, code = run_script(cmd, limit)\n            st.session_state["cmd_result"] = (clicked, code, out[-6000:])\n        res = st.session_state.get("cmd_result")\n        if res:\n            (st.success if res[1] == 0 else st.error)("%s - exit code %s" % (res[0], res[1]))\n            st.code(res[2] or "(no output)")\n'

p = Path("dashboard.py")
raw = p.read_bytes().decode("utf-8")
crlf = "\r\n" in raw
src = raw.replace("\r\n", "\n")
done, skipped = [], []

# 1) زر الاختبار بدون API + عرض النتيجة
if "offline_out" in src:
    skipped.append("offline")
else:
    if OFF_START in src:
        i, j = src.find(OFF_START), src.find(OFF_ANCHOR)
        ok = i >= 0 and j > i and src.count(OFF_ANCHOR) == 1
        if ok:
            src = src[:i] + OFF_BLOCK + src[j:]
    else:
        ok = src.count(OFF_ANCHOR) == 1
        if ok:
            src = src.replace(OFF_ANCHOR, OFF_BLOCK + OFF_ANCHOR)
    (done if ok else skipped).append("offline" if ok else "offline (المكان غير موجود)")

# 2) أزرار الاختبارات الناقصة + صفحة Project guide
if "Project guide" in src:
    skipped.append("guide")
elif src.count(GIT) == 1 and src.count(PG) == 1 and src.count(ELSE) == 1:
    src = src.replace(GIT, EXTRA + GIT).replace(PG, '"📊 Models", "📖 Project guide"]')
    src = src.replace(ELSE, GUIDE + ELSE)
    done.append("guide")
else:
    skipped.append("guide (المكان غير موجود)")

# 3) كل اختبار في زر
if "cmd_result" in src:
    skipped.append("buttons")
else:
    i = src.find(CMD_START)
    j = src.find(CMD_END, i) if i >= 0 else -1
    if i >= 0 and j >= 0 and src.count(CMD_START) == 1:
        src = src[:i] + CMD_NEW + src[j + len(CMD_END):]
        done.append("buttons")
    else:
        skipped.append("buttons (المكان غير موجود)")

if crlf:
    src = src.replace("\n", "\r\n")
p.write_bytes(src.encode("utf-8"))
print("طُبّق:", ", ".join(done) or "لا شيء")
print("تم تخطيه:", ", ".join(skipped) or "لا شيء")
print("أعد تشغيل اللوحة.")
