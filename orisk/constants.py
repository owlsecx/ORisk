from __future__ import annotations

from pathlib import Path
import os

# ═══════════════════════════════════════════════════════════════
# Version, identity & paths
# ═══════════════════════════════════════════════════════════════


VERSION     = "2.0.0"
CODENAME    = "OwlEye"
APP_NAME    = "ORisk"
AUTHOR      = "khaled.s.haddad"
WEBSITE     = "owlsec.org"

# ─── PATHS ───────────────────────────────────────────────────────────────────
CONFIG_BASE  = Path(os.environ.get("ORISK_HOME", Path.home() / ".orisk"))
CONFIG_FILE  = CONFIG_BASE / "config.yaml"
DB_FILE      = CONFIG_BASE / "orisk.db"
LOG_FILE     = CONFIG_BASE / "orisk.log"
LOCK_FILE    = CONFIG_BASE / "orisk.lock"
FEED_FILE    = CONFIG_BASE / "threat_feed.yaml"
EXPORT_DIR   = CONFIG_BASE / "exports"
QUARANTINE_DIR = CONFIG_BASE / "quarantine"
SYS_USB      = Path("/sys/bus/usb/devices")
