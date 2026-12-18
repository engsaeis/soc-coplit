from rag import search_playbooks

r = search_playbooks("رسالة بريد فيها رابط مشبوه يطلب إدخال كلمة المرور", 3)
for x in r:
    print(x["source"], "|", x["section"])