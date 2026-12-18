from tools import load_data, load_model
from agent import run_agent

X, y = load_data()
probs = load_model().predict_proba(X)[:, 1]
alert_id = int(probs.argmax()) + 1
print("alert_id:", alert_id)

out = run_agent(alert_id)
for t in out["trace"]:
    print(t["step"], t["tool"], t["args"])
print("---")
print(out["final"])