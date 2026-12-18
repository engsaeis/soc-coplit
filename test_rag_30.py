import csv
from rag import search_playbooks

Q = [
    ("كثرة طلبات من عنوان واحد جعلت الخادم يرجع حالة 503، ماذا أفعل؟", "playbook_dos.md"),
    ("كيف أميز هجوم حجب الخدمة عن ازدحام طبيعي؟", "playbook_dos.md"),
    ("ما الإجراء المقترح عند اكتشاف DoS على خادم الويب؟", "playbook_dos.md"),
    ("What are the signs of a denial of service attack on a web server?", "playbook_dos.md"),
    ("الخادم صار بطيئاً جداً وعدد الاتصالات من مصدر واحد ارتفع فجأة", "playbook_dos.md"),
    ("ما هو Heartbleed وكيف أكتشفه؟", "playbook_heartbleed.md"),
    ("طلبات tls heartbeat غريبة من عنوان واحد، ماذا يعني ذلك؟", "playbook_heartbleed.md"),
    ("ما النسخ المتأثرة من OpenSSL بالثغرة CVE-2014-0160؟", "playbook_heartbleed.md"),
    ("How do I investigate a suspected Heartbleed exploitation?", "playbook_heartbleed.md"),
    ("بعد اكتشاف استغلال Heartbleed، ما الإجراء المقترح؟", "playbook_heartbleed.md"),
    ("عدد كبير من محاولات تسجيل الدخول الفاشلة على حساب واحد", "playbook_bruteforce.md"),
    ("كيف أكتشف تخمين كلمات المرور؟", "playbook_bruteforce.md"),
    ("ما الإجراء المقترح عند هجوم brute force على SSH؟", "playbook_bruteforce.md"),
    ("What is MITRE T1110 and how do I respond?", "playbook_bruteforce.md"),
    ("حساب قُفل بعد محاولات دخول فاشلة متكررة من عنوان خارجي", "playbook_bruteforce.md"),
    ("عنوان واحد حاول الاتصال بمنافذ كثيرة في وقت قصير", "playbook_portscan.md"),
    ("كيف أكتشف مسح المنافذ؟", "playbook_portscan.md"),
    ("What does a port scan look like in network logs?", "playbook_portscan.md"),
    ("كيف أعرف إن كان مسح المنافذ مقدمة لهجوم أكبر؟", "playbook_portscan.md"),
    ("T1046 اكتشاف خدمات الشبكة، ماذا أفعل؟", "playbook_portscan.md"),
    ("نقل كمية كبيرة من البيانات إلى موقع خارجي غير معروف", "playbook_exfiltration.md"),
    ("كيف أكتشف تسريب البيانات عبر خدمة ويب؟", "playbook_exfiltration.md"),
    ("موظف رفع ملفات كثيرة إلى خدمة تخزين سحابية شخصية", "playbook_exfiltration.md"),
    ("What are the signs of data exfiltration over a web service?", "playbook_exfiltration.md"),
    ("ما الإجراء المقترح عند الاشتباه بتسريب بيانات؟", "playbook_exfiltration.md"),
    ("وصلتني رسالة بريد فيها مرفق مشبوه، ما خطوات التحقيق؟", "playbook_phishing.md"),
    ("موظف ضغط على رابط تصيد وأدخل كلمة المرور", "playbook_phishing.md"),
    ("How do I handle a spearphishing link email?", "playbook_phishing.md"),
    ("ما علامات رسالة التصيد؟", "playbook_phishing.md"),
    ("ما الإجراء المقترح بعد اكتشاف رسالة تصيد؟", "playbook_phishing.md"),
]

rows = []
top1 = 0
top3 = 0
for i, (q, exp) in enumerate(Q, 1):
    r = search_playbooks(q, 3)
    srcs = [x["source"] for x in r]
    ok1 = srcs[0] == exp
    ok3 = exp in srcs
    top1 += ok1
    top3 += ok3
    print(i, "OK  " if ok1 else ("TOP3" if ok3 else "MISS"), exp, "<-", srcs)
    rows.append([i, q, exp, srcs[0], ok1, ok3])

with open("rag_eval.csv", "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f)
    w.writerow(["n", "question", "expected", "top1", "top1_ok", "top3_ok"])
    w.writerows(rows)

print("---")
print("top1:", top1, "/", len(Q))
print("top3:", top3, "/", len(Q))