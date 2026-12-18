import csv
import os
import random
import time

from tools import load_data
from agent import run_agent

MAX_NEW = 3
FILE = "agent_eval.csv"
FIELDS = ["alert_id", "truth", "verdict", "steps",
          "used_search_logs", "seconds", "error"]

X, y = load_data()
rnd = random.Random(42)
attack = [int(i) + 1 for i in y.index[y == 1]]
benign = [int(i) + 1 for i in y.index[y == 0]]
a = rnd.sample(attack, 5)
b = rnd.sample(benign, 5)
ids = [v for pair in zip(a, b) for v in pair]

done = {}
if os.path.exists(FILE):
    with open(FILE, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["verdict"] != "error":
                done[int(r["alert_id"])] = r


def save():
    with open(FILE, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for k in ids:
            if k in done:
                w.writerow(done[k])


new = 0
for aid in ids:
    if aid in done:
        continue
    if new >= MAX_NEW:
        break
    truth = "ATTACK" if y.iloc[aid - 1] == 1 else "BENIGN"
    start = time.time()
    try:
        out = run_agent(aid)
    except Exception as ex:
        msg = str(ex)[:80]
        print(aid, truth, "error", msg)
        if "429" in msg or "RESOURCE_EXHAUSTED" in msg:
            print("quota reached, stop for today")
            break
        continue
    verdict = "none"
    used_logs = False
    for t in out["trace"]:
        if t["tool"] == "write_report":
            verdict = t["args"].get("verdict", "none")
        if t["tool"] == "search_logs":
            used_logs = True
    steps = max([t["step"] for t in out["trace"]] or [0])
    secs = round(time.time() - start)
    print(aid, truth, verdict, "steps", steps, "logs", used_logs, secs, "s")
    done[aid] = {"alert_id": aid, "truth": truth, "verdict": verdict,
                 "steps": steps, "used_search_logs": used_logs,
                 "seconds": secs, "error": ""}
    save()
    new += 1
    time.sleep(5)


def agrees(r):
    return ((r["truth"] == "ATTACK" and r["verdict"] == "true_positive")
            or (r["truth"] == "BENIGN" and r["verdict"] == "false_positive"))


rows = list(done.values())
print("---")
print("completed:", len(rows), "/", len(ids))
print("agree with truth:", sum(agrees(r) for r in rows), "/", len(rows))
print("needs_review:", sum(r["verdict"] == "needs_review" for r in rows))