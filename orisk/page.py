from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import json
import socket

from .constants import AUTHOR, VERSION, WEBSITE
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .logging_setup import stamp
# HTML pages: self-contained, every text is escaped (devices name themselves)

_TONE = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "TRUSTED": "info"}

def scan_page(scan: Dict[str, Any], devices: List[Dict[str, Any]], profile: str) -> str:
    body  = html_tiles([("Devices", scan["total"], "")] + [(k.capitalize(), scan[k], "") for k in ("critical", "high", "medium", "low", "trusted")])
    order = list(_TONE)
    rows  = []
    for d in sorted(devices, key=lambda d: (order.index(d["risk_level"]), -d["risk_score"])):
        rows.append([(html_chip(d["risk_level"], _TONE[d["risk_level"]]), ""), d["risk_score"], d["description"], d["vidpid"], d["manufacturer"], d["serial"],
                     ", ".join(d.get("functions", [])), "; ".join(d["reasons"]), "; ".join(d["mitigations"]), d["fingerprint"]])
    body += "<h2>Devices</h2>" + html_search("Filter by name, ID or reason…") + html_table(
        ["Risk", "Score", "Name", "VID:PID", "Manufacturer", "Serial", "Can do", "Reasons", "What to do", "Fingerprint"], rows, True)
    return html_page("ORisk", VERSION, f"{AUTHOR} · {WEBSITE}", "USB devices", [("Host", socket.gethostname()), ("Scan", scan["timestamp"]), ("Profile", profile)], body)

def write_page(path: Path, title: str, data: Dict[str, Any]) -> None:
    """Any result as tables; raises OSError."""
    text = lambda v: v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    body = html_table(["Name", "Value"], [[k.replace("_", " "), text(v)] for k, v in data.items() if not isinstance(v, (dict, list))])
    for key, value in data.items():
        if isinstance(value, dict) and value:
            body += f"<h2>{key.replace('_', ' ').capitalize()}</h2>" + html_table(["Name", "Value"], [[k, text(v)] for k, v in value.items()])
        elif isinstance(value, list) and value:
            heads = list(value[0]) if isinstance(value[0], dict) else ["Line"]
            body += f"<h2>{key.replace('_', ' ').capitalize()}</h2>" + html_table(heads, [[text(x.get(h, "")) for h in heads] if isinstance(x, dict) else [text(x)] for x in value])
    path.write_text(html_page("ORisk", VERSION, f"{AUTHOR} · {WEBSITE}", title, [("Host", socket.gethostname()), ("Written", stamp())], body), encoding="utf-8", errors="replace")
