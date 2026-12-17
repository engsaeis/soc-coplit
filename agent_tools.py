import json

from tools import (get_alert, explain_alert, search_logs, lookup_attack,
                   search_playbooks, write_report, propose_action)

FUNCS = {
    "get_alert": get_alert,
    "explain_alert": explain_alert,
    "search_logs": search_logs,
    "lookup_attack": lookup_attack,
    "search_playbooks": search_playbooks,
    "write_report": write_report,
    "propose_action": propose_action,
}

_STR_LIST = {"type": "array", "items": {"type": "string"}}

TOOLS = [
    {
        "name": "get_alert",
        "description": "Get an alert: attack probability, prediction and the 77 flow features.",
        "parameters": {
            "type": "object",
            "properties": {"alert_id": {"type": "integer"}},
            "required": ["alert_id"],
        },
    },
    {
        "name": "explain_alert",
        "description": "Explain why the model flagged an alert: top SHAP features.",
        "parameters": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "integer"},
                "top_n": {"type": "integer"},
            },
            "required": ["alert_id"],
        },
    },
    {
        "name": "search_logs",
        "description": "Search the system logs by source IP, event type or keyword (max 50).",
        "parameters": {
            "type": "object",
            "properties": {
                "src_ip": {"type": "string"},
                "event": {"type": "string"},
                "keyword": {"type": "string"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "lookup_attack",
        "description": "Look up MITRE ATT&CK techniques by ID (T1110) or keywords.",
        "parameters": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "search_playbooks",
        "description": "Search the SOC response playbooks for handling steps.",
        "parameters": {
            "type": "object",
            "properties": {
                "question": {"type": "string"},
                "n_results": {"type": "integer"},
            },
            "required": ["question"],
        },
    },
    {
        "name": "write_report",
        "description": "Save an incident report as a Markdown file.",
        "parameters": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "integer"},
                "verdict": {
                    "type": "string",
                    "enum": ["true_positive", "false_positive", "needs_review"],
                },
                "summary": {"type": "string"},
                "evidence": _STR_LIST,
                "mitre": _STR_LIST,
                "recommended_actions": _STR_LIST,
            },
            "required": ["alert_id", "verdict", "summary"],
        },
    },
    {
        "name": "propose_action",
        "description": "Propose a response action. Only logged as pending; the analyst must approve.",
        "parameters": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "integer"},
                "action": {
                    "type": "string",
                    "enum": ["block_ip", "isolate_host", "disable_account",
                             "reset_password", "monitor", "escalate"],
                },
                "target": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["alert_id", "action", "target", "reason"],
        },
    },
]


def _default(o):
    if hasattr(o, "item"):
        return o.item()
    return str(o)


def run_tool(name, args):
    """Run one tool requested by the model. Always returns a JSON string."""
    func = FUNCS.get(name)
    if func is None:
        result = {"error": "unknown tool: " + str(name)}
    else:
        try:
            result = func(**(args or {}))
        except TypeError as e:
            result = {"error": "bad arguments: " + str(e)}
        except Exception as e:
            result = {"error": "tool failed: " + str(e)}
    return json.dumps(result, ensure_ascii=False, default=_default)