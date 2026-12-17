import csv
import random
from datetime import datetime, timedelta

random.seed(42)
start = datetime(2026, 12, 1, 9, 0, 0)
SERVER = "203.0.113.10"
clients = [f"198.51.100.{i}" for i in range(10, 40)]
rows = []


def add(offset_sec, src, dst, port, event, detail):
    t = start + timedelta(seconds=offset_sec)
    rows.append([t.strftime("%Y-%m-%d %H:%M:%S"), src, dst, port, event, detail])


# 1) حركة سليمة
paths = ["/index.html", "/login", "/about", "/products", "/missing.png"]
for _ in range(400):
    status = random.choice([200, 200, 200, 304, 404])
    add(random.randint(0, 3600), random.choice(clients), SERVER, 443,
        "http_request", f"GET {random.choice(paths)} {status}")

# 2) سيناريو حجب خدمة (اصطناعي)
for _ in range(150):
    add(random.randint(1800, 1920), "192.0.2.50", SERVER, 443,
        "http_request", "GET /index.html 503")
for s in range(1830, 1920, 20):
    add(s, SERVER, "-", 0, "service_alert",
        "CPU 98 percent, connection queue full")

# 3) سيناريو Heartbleed (اصطناعي)
for s in range(2700, 3000, 25):
    add(s, "192.0.2.77", SERVER, 443, "tls_heartbeat",
        "payload_length=16384 actual_length=1 mismatch response_bytes=16384")

rows.sort(key=lambda r: r[0])

with open("synthetic_logs.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["timestamp", "src_ip", "dst_ip", "dst_port", "event", "detail"])
    w.writerows(rows)

print("تم إنشاء synthetic_logs.csv")
print("عدد السجلات:", len(rows))