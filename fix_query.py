# fix_query.py - يصلح استعلام زر الاختبار بدون API (كان يبحث بأسماء الميزات فيرجع كتيب التصيد)
from pathlib import Path

p = Path("dashboard.py")
raw = p.read_bytes().decode("utf-8")
crlf = "\r\n" in raw
src = raw.replace("\r\n", "\n")

OLD = '            query = " ".join(drivers) if drivers else "network traffic"\n'
NEW = ('            query = ("denial of service attack network traffic" if a["predicted"] == "ATTACK"\n'
       '                     else "normal benign network traffic false positive")\n')
if NEW in src:
    raise SystemExit("مطبّق مسبقاً، لا تغيير.")
if src.count(OLD) != 1:
    raise SystemExit("لم أجد السطر المناسب (هل طبّقت fix_all.py؟)، لم أغيّر شيئاً.")
src = src.replace(OLD, NEW)
if crlf:
    src = src.replace("\n", "\r\n")
p.write_bytes(src.encode("utf-8"))
print("تم: صُحّح استعلام الاختبار. أعد تشغيل اللوحة.")