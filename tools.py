import json
from pathlib import Path

_ATTACK_CACHE = None


def _find_attack_file():
    here = Path.cwd()
    for p in (here, here.parent):
        f = p / "enterprise-attack.json"
        if f.exists():
            return f
    raise FileNotFoundError("enterprise-attack.json not found")


def _load_attack():
    global _ATTACK_CACHE
    if _ATTACK_CACHE is not None:
        return _ATTACK_CACHE
    with open(_find_attack_file(), encoding="utf-8") as f:
        data = json.load(f)
    techniques = []
    for o in data["objects"]:
        if o.get("type") != "attack-pattern":
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = None
        url = None
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack":
                tid = r.get("external_id")
                url = r.get("url")
                break
        if not tid:
            continue
        techniques.append({
            "id": tid,
            "name": o.get("name", ""),
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
            "description": o.get("description", "").strip(),
            "url": url,
        })
    _ATTACK_CACHE = techniques
    return techniques


def lookup_attack(query, limit=3):
    """Search MITRE ATT&CK by technique ID (T1110) or keywords."""
    techniques = _load_attack()
    q = query.strip()
    exact = [t for t in techniques if t["id"].upper() == q.upper()]
    if exact:
        results = exact
    else:
        words = [w for w in q.lower().split() if len(w) > 2]
        scored = []
        for t in techniques:
            name = t["name"].lower()
            desc = t["description"].lower()
            score = sum(3 for w in words if w in name)
            score += sum(1 for w in words if w in desc)
            if score:
                scored.append((score, t))
        scored.sort(key=lambda x: -x[0])
        results = [t for _, t in scored[:limit]]
    out = []
    for t in results:
        item = dict(t)
        item["description"] = t["description"][:400]
        out.append(item)
    return out
from datetime import datetime

_VERDICTS = ("true_positive", "false_positive", "needs_review")


def write_report(alert_id, verdict, summary, evidence=None,
                 mitre=None, recommended_actions=None):
    """Save an incident report as a Markdown file in the reports folder."""
    if verdict not in _VERDICTS:
        return {"error": "verdict must be one of: " + ", ".join(_VERDICTS)}
    if not str(summary).strip():
        return {"error": "summary is empty"}

    evidence = evidence or []
    mitre = mitre or []
    recommended_actions = recommended_actions or []

    now = datetime.now()
    folder = Path.cwd() / "reports"
    folder.mkdir(exist_ok=True)
    name = "report_" + str(alert_id) + "_" + now.strftime("%Y%m%d_%H%M%S") + ".md"
    path = folder / name

    lines = []
    lines.append("# Incident Report - Alert " + str(alert_id))
    lines.append("")
    lines.append("- Generated: " + now.strftime("%Y-%m-%d %H:%M"))
    lines.append("- Verdict: " + verdict)
    lines.append("- Status: automated draft - needs analyst review")
    lines.append("")
    lines.append("## Summary")
    lines.append(str(summary).strip())
    lines.append("")
    lines.append("## Evidence")
    if evidence:
        for e in evidence:
            lines.append("- " + str(e))
    else:
        lines.append("- None provided")
    lines.append("")
    lines.append("## MITRE ATT&CK")
    if mitre:
        for m in mitre:
            lines.append("- " + str(m))
    else:
        lines.append("- None provided")
    lines.append("")
    lines.append("## Recommended actions (proposals only, not executed)")
    if recommended_actions:
        for a in recommended_actions:
            lines.append("- " + str(a))
    else:
        lines.append("- None provided")
    lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
    return {"saved": True, "path": str(path)}

import uuid

_ALLOWED_ACTIONS = ("block_ip", "isolate_host", "disable_account",
                    "reset_password", "monitor", "escalate")


def _proposals_path():
    return Path.cwd() / "proposals.json"


def _read_proposals():
    p = _proposals_path()
    if not p.exists():
        return []
    return json.loads(p.read_text(encoding="utf-8"))


def _write_proposals(items):
    _proposals_path().write_text(
        json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")


def propose_action(alert_id, action, target, reason):
    """Record a proposed action. It is NEVER executed, only logged as pending."""
    if action not in _ALLOWED_ACTIONS:
        return {"error": "action must be one of: " + ", ".join(_ALLOWED_ACTIONS)}
    if not str(target).strip() or not str(reason).strip():
        return {"error": "target and reason are required"}
    item = {
        "id": uuid.uuid4().hex[:8],
        "alert_id": alert_id,
        "action": action,
        "target": str(target),
        "reason": str(reason),
        "status": "pending",
        "created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "decided_by": None,
        "decided_at": None,
    }
    items = _read_proposals()
    items.append(item)
    _write_proposals(items)
    return item


def list_proposals(status=None):
    items = _read_proposals()
    if status:
        items = [i for i in items if i["status"] == status]
    return items


def decide_proposal(proposal_id, decision, analyst="analyst"):
    """Analyst approves or rejects. Approval only changes the status."""
    if decision not in ("approved", "rejected"):
        return {"error": "decision must be approved or rejected"}
    items = _read_proposals()
    for i in items:
        if i["id"] == proposal_id:
            if i["status"] != "pending":
                return {"error": "already " + i["status"]}
            i["status"] = decision
            i["decided_by"] = analyst
            i["decided_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _write_proposals(items)
            return i
    return {"error": "proposal not found"}

def search_playbooks(question, n_results=3):
    """Search the SOC playbooks (RAG). Returns source, section and text."""
    if not str(question).strip():
        return {"error": "question is empty"}
    n = max(1, min(int(n_results), 5))
    try:
        import rag
        return rag.search_playbooks(question, n_results=n)
    except Exception as e:
        return {"error": "playbook search failed: " + str(e)}
import pandas as pd
import shap
from pathlib import Path
from functools import lru_cache
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split

_N_ALERTS = 300


@lru_cache(maxsize=1)
def load_data():
    df = pd.read_csv(Path.cwd() / "clean.csv")
    df = df.drop(columns=["Destination Port"])
    df = df.drop_duplicates()
    y = (df["Label"] != "BENIGN").astype(int)
    X = df.drop(columns=["Label"])
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, stratify=y, random_state=42
    )
    sample = X_test.sample(n=_N_ALERTS, random_state=42)
    ys = y_test.loc[sample.index].reset_index(drop=True)
    return sample.reset_index(drop=True), ys


@lru_cache(maxsize=1)
def load_model():
    m = XGBClassifier()
    m.load_model(str(Path.cwd() / "xgb_model.json"))
    return m


@lru_cache(maxsize=1)
def load_explainer():
    return shap.TreeExplainer(load_model())


@lru_cache(maxsize=1)
def load_logs():
    return pd.read_csv(Path.cwd() / "synthetic_logs.csv")


def _check_id(alert_id):
    try:
        i = int(alert_id)
    except (TypeError, ValueError):
        return None
    if i < 1 or i > _N_ALERTS:
        return None
    return i


def get_alert(alert_id):
    """Return model prediction and features for one alert. No true label."""
    i = _check_id(alert_id)
    if i is None:
        return {"error": "alert_id must be between 1 and " + str(_N_ALERTS)}
    X, _ = load_data()
    row = X.iloc[[i - 1]]
    prob = float(load_model().predict_proba(row)[0][1])
    return {
        "alert_id": i,
        "prob_attack": round(prob, 4),
        "predicted": "ATTACK" if prob >= 0.5 else "BENIGN",
        "features": {c: float(row.iloc[0][c]) for c in X.columns},
    }


def explain_alert(alert_id, top_n=10):
    """Top SHAP features for one alert."""
    i = _check_id(alert_id)
    if i is None:
        return {"error": "alert_id must be between 1 and " + str(_N_ALERTS)}
    X, _ = load_data()
    row = X.iloc[[i - 1]]
    vals = load_explainer().shap_values(row)[0]
    pairs = sorted(zip(X.columns, vals), key=lambda p: abs(p[1]), reverse=True)
    top_n = max(1, min(int(top_n), 20))
    return {
        "alert_id": i,
        "top_features": [
            {
                "feature": name,
                "shap_value": round(float(v), 4),
                "pushes_toward": "ATTACK" if v > 0 else "BENIGN",
            }
            for name, v in pairs[:top_n]
        ],
    }


def search_logs(src_ip=None, event=None, keyword=None, limit=20):
    """Search synthetic logs. Max 50 results."""
    df = load_logs()
    if src_ip:
        df = df[df["src_ip"] == src_ip]
    if event:
        df = df[df["event"] == event]
    if keyword:
        df = df[df["detail"].astype(str).str.contains(keyword, case=False, regex=False)]
    limit = max(1, min(int(limit), 50))
    return {
        "total_matches": int(len(df)),
        "returned": int(min(len(df), limit)),
        "rows": df.head(limit).to_dict("records"),
    }