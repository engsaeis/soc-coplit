from tools import search_logs

r1 = search_logs(src_ip="192.0.2.50")
print("DoS من 192.0.2.50:", r1["total_matches"], "| المعروض:", r1["returned"])

r2 = search_logs(event="tls_heartbeat")
print("Heartbleed:", r2["total_matches"])

r3 = search_logs(keyword="503")
print("كلمة 503:", r3["total_matches"])

r4 = search_logs(event="service_alert", limit=2)
print("---")
for row in r4["rows"]:
    print(row["timestamp"], row["event"], row["detail"])

print("---")
print("عنوان غير موجود:", search_logs(src_ip="192.0.2.99")["total_matches"])