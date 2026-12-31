from __future__ import annotations

from datetime import datetime
import logging.handlers
import os
import sys
import time

from .constants import CONFIG_BASE, LOG_FILE

# ═══════════════════════════════════════════════════════════════
# Logging & timestamp
# ═══════════════════════════════════════════════════════════════


def setup_logging(verbose: bool = False) -> logging.Logger:
    CONFIG_BASE.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("ORisk")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    # File handler (rotating)
    os.close(os.open(LOG_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600))
    fh = logging.handlers.RotatingFileHandler(
        LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8", errors="replace"
    )
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    ))
    logger.addHandler(fh)

    # Console handler (only if verbose)
    if verbose:
        ch = logging.StreamHandler(sys.stderr)
        ch.setLevel(logging.DEBUG)
        ch.setFormatter(logging.Formatter("  [%(asctime)s] %(levelname)s: %(message)s", "%H:%M:%S"))
        logger.addHandler(ch)

    return logger

log = logging.getLogger("ORisk")

# ─── TIMESTAMP ───────────────────────────────────────────────────────────────
def stamp(fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    return datetime.now().strftime(fmt)

def elapsed(since: float) -> str:
    s = time.monotonic() - since
    if s < 60:
        return f"{s:.1f}s"
    m = int(s // 60)
    return f"{m}m {int(s % 60)}s"
