from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
import json

from .constants import CONFIG_BASE, CONFIG_FILE
from .risk_display import fail, ok, warn
# Configuration

DEFAULT_CONFIG: Dict[str, Any] = {
    "profile":              "workstation",
    "monitor_interval":     10,
    "alert_sound":          True,
    "notify_desktop":       True,
    "hook_on_critical":     "",
    "hook_on_high":         "",
    "auto_quarantine":      False,
    "max_history_events":   10000,
    "max_history_scans":    500,
    "blocklist_extra":      {},
}

PROFILES = ("workstation", "server", "kiosk")

# settings of earlier versions that never had an effect
_GONE = {"log_level", "export_format", "threat_feed_url", "feed_update_interval"}

def _scalar(text: str) -> Any:
    text = text.strip()
    if len(text) > 1 and text[0] in "\"'" and text[-1] == text[0]:
        return text[1:-1]
    if text.lower() in ("true", "yes", "on", "false", "no", "off"):
        return text.lower() in ("true", "yes", "on")
    if text.startswith("[") and text.endswith("]"):
        return [_scalar(x) for x in text[1:-1].split(",")]
    return {} if text == "{}" else int(text) if text.isdigit() else text

def read_yaml(path: Path) -> Dict[str, Any]:
    """The simple YAML these files consist of: "name: value", one level of
    indented "name: value" below a name, lists as [a, b] or "- a" lines.
    JSON too. ValueError tells the line that is something else."""
    text = path.read_text(encoding="utf-8-sig")
    if text.lstrip().startswith("{"):
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    out: Dict[str, Any] = {}
    top = below = ""
    for number, line in enumerate(text.splitlines(), 1):
        body = line.split(" #")[0].rstrip()
        if not body.strip() or body.lstrip().startswith("#") or body == "---":
            continue
        inner = body.lstrip()
        if inner.startswith("- ") and top:
            holder, key = (out[top], below) if below else (out, top)
            if not isinstance(holder.get(key), list):
                holder[key] = []
            holder[key].append(_scalar(inner[2:]))
            continue
        # the name may hold a colon itself, as VID:PID does
        name, sign, value = inner.rpartition(": ") if ": " in inner else (inner[:-1], ":", "") if inner.endswith(":") else ("", "", "")
        if ": " in inner:
            name, value = inner.split(": ", 1)
        if not sign:
            raise ValueError(f"line {number} is not \"name: value\"")
        name = str(_scalar(name))
        if body[0] in " \t" and top:
            if not isinstance(out[top], dict):
                out[top] = {}
            out[top][name], below = _scalar(value) if value else "", name
        else:
            out[name], top, below = _scalar(value) if value else "", name, ""
    return out

def fits(key: str, value: Any) -> bool:
    default = DEFAULT_CONFIG[key]
    if key == "profile":
        return value in PROFILES
    if isinstance(default, bool):
        return isinstance(value, bool)
    if isinstance(default, int):
        return isinstance(value, int) and not isinstance(value, bool) and value > 0
    return isinstance(value, type(default))

def load_config() -> Dict[str, Any]:
    """Wrong settings are named and replaced by the default."""
    cfg = dict(DEFAULT_CONFIG)
    if not CONFIG_FILE.exists():
        return cfg
    try:
        loaded = read_yaml(CONFIG_FILE)
    except (OSError, ValueError) as e:
        warn(f"Config {CONFIG_FILE}: {e}. Using defaults.")
        return cfg
    for key, value in loaded.items():
        if key in _GONE:
            continue
        if key == "blocklist_extra" and value == "":
            value = {}
        if key not in cfg:
            warn(f"Config: unknown setting {key}")
        elif not fits(key, value):
            warn(f"Config: {key} cannot be {value!r}, using {cfg[key]!r}")
        else:
            cfg[key] = value
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    lines = []
    for key, value in cfg.items():
        if isinstance(value, dict):
            lines.append(f"{key}: {{}}" if not value else f"{key}:")
            lines += [f"  \"{k}\": [{', '.join(json.dumps(str(x)) for x in v)}]" for k, v in value.items() if isinstance(v, (list, tuple))]
        else:
            lines.append(f"{key}: {str(value).lower() if isinstance(value, bool) else json.dumps(value) if isinstance(value, str) else value}")
    try:
        CONFIG_BASE.mkdir(parents=True, exist_ok=True)
        CONFIG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError as e:
        fail(f"Config not saved: {e}")
        return False
    ok(f"Config saved to {CONFIG_FILE}")
    return True
