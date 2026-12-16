from __future__ import annotations

from pathlib import Path
import os

# ═══════════════════════════════════════════════════════════════
# Version, identity & paths
# ═══════════════════════════════════════════════════════════════


VERSION     = "1.0"
CODENAME    = "OwlEye"
APP_NAME    = "ORisk"
AUTHOR      = "khaled.s.haddad"
WEBSITE     = "owlsec.org"
BUILD_DATE  = "2025"

# ─── PATHS ───────────────────────────────────────────────────────────────────
CONFIG_BASE  = Path(os.environ.get("ORISK_HOME", Path.home() / ".orisk"))
CONFIG_FILE  = CONFIG_BASE / "config.yaml"
DB_FILE      = CONFIG_BASE / "orisk.db"
LOG_FILE     = CONFIG_BASE / "orisk.log"
LOCK_FILE    = CONFIG_BASE / "orisk.lock"
FEED_FILE    = CONFIG_BASE / "threat_feed.yaml"
HOOK_DIR     = CONFIG_BASE / "hooks"
EXPORT_DIR   = CONFIG_BASE / "exports"
QUARANTINE_DIR = CONFIG_BASE / "quarantine"
PROFILES_DIR = CONFIG_BASE / "profiles"
