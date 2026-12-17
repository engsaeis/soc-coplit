from tools import get_alert, explain_alert

a = get_alert(1)
print("alert_id:", a["alert_id"])
print("prob_attack:", a["prob_attack"])
print("predicted:", a["predicted"])
print("عدد الميزات:", len(a["features"]))

print("---")
e = explain_alert(1, top_n=5)
for f in e["top_features"]:
    print(f["feature"], f["shap_value"], f["pushes_toward"])

print("---")
print(get_alert(999))