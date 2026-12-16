from __future__ import annotations

import os
import shlex
import subprocess

from .logging_setup import log, stamp
from .models import RiskResult, USBDevice

# ═══════════════════════════════════════════════════════════════
# Hook execution
# ═══════════════════════════════════════════════════════════════


def run_hook(hook_cmd: str, device: USBDevice, risk: RiskResult) -> None:
    if not hook_cmd.strip():
        return
    env = os.environ.copy()
    env.update({
        "ORISK_VID":         device.vid,
        "ORISK_PID":         device.pid,
        "ORISK_VIDPID":      device.vidpid(),
        "ORISK_DESC":        device.description,
        "ORISK_MFR":         device.manufacturer,
        "ORISK_SERIAL":      device.serial,
        "ORISK_RISK_LEVEL":  risk.level,
        "ORISK_RISK_SCORE":  str(risk.score),
        "ORISK_FINGERPRINT": risk.fingerprint,
        "ORISK_TIMESTAMP":   stamp(),
    })
    try:
        proc = subprocess.Popen(
            shlex.split(hook_cmd), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        log.info(f"Hook launched PID={proc.pid} cmd={hook_cmd!r}")
    except Exception as e:
        log.warning(f"Hook failed: {e}")
