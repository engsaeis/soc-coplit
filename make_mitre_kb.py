import json
import re
from pathlib import Path

IDS = ["T1498", "T1499", "T1110", "T1046", "T1567", "T1566.001", "T1566.002"]

data = json.loads(Path("enterprise-attack.json").read_text(encoding="utf-8"))

found = {}
for o in data["objects"]:
    if o.get("type") != "attack-pattern":
        continue
    if o.get("revoked") or o.get("x_mitre_deprecated"):
        continue
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id") in IDS:
            found[ref["external_id"]] = (o, ref.get("url", ""))

out = Path("knowledge")
out.mkdir(exist_ok=True)

for tid in IDS:
    if tid not in found:
        print("NOT FOUND:", tid)
        continue
    o, url = found[tid]
    desc = o.get("description", "")
    desc = re.sub(r"\(Citation: [^)]*\)", "", desc)
    desc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", desc)
    desc = re.sub(r"</?code>", "", desc)
    tactics = ", ".join(p["phase_name"] for p in o.get("kill_chain_phases", []))
    text = (
        "# MITRE ATT&CK " + tid + " - " + o["name"] + "\n\n"
        "## Tactics\n\n" + tactics + "\n\n"
        "## Description\n\n" + desc.strip() + "\n\n"
        "## Source\n\nMITRE ATT&CK " + tid + " " + url + "\n"
    )
    name = "mitre_" + tid.replace(".", "_") + ".md"
    (out / name).write_text(text, encoding="utf-8")
    print("OK", name, len(text), "chars")