from rag import search_playbooks

for r in search_playbooks("ما الإجراء المقترح عند هجوم حجب الخدمة؟"):
    print(r["source"], "|", r["section"])