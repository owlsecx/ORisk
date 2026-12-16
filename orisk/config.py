from __future__ import annotations

import json

from .constants import CONFIG_BASE, CONFIG_FILE
from .deps import HAS_YAML, yaml
from .risk_display import fail, ok, warn

# ═══════════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════════


DEFAULT_CONFIG = {
    "profile":              "workstation",
    "monitor_interval":     10,
    "alert_sound":          True,
    "notify_desktop":       True,
    "hook_on_critical":     "",
    "hook_on_high":         "",
    "auto_quarantine":      False,
    "log_level":            "INFO",
    "export_format":        "json",
    "threat_feed_url":      "",
    "feed_update_interval": 86400,
    "max_history_events":   10000,
    "max_history_scans":    500,
    "blocklist_extra":      {},
}

def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            if HAS_YAML:
                with open(CONFIG_FILE) as f:
                    loaded = yaml.safe_load(f) or {}
                cfg.update(loaded)
            else:
                with open(CONFIG_FILE) as f:
                    loaded = json.load(f)
                cfg.update(loaded)
        except Exception as e:
            warn(f"Config load failed: {e}. Using defaults.")
    return cfg

def save_config(cfg: dict) -> None:
    CONFIG_BASE.mkdir(parents=True, exist_ok=True)
    try:
        if HAS_YAML:
            with open(CONFIG_FILE, "w") as f:
                yaml.dump(cfg, f, default_flow_style=False)
        else:
            with open(CONFIG_FILE, "w") as f:
                json.dump(cfg, f, indent=2)
        ok(f"Config saved to {CONFIG_FILE}")
    except Exception as e:
        fail(f"Config save failed: {e}")
