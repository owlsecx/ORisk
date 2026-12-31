from __future__ import annotations

import shlex

from .logging_setup import log, stamp
from .models import RiskResult, USBDevice
from .risk_display import warn
from .runner import clean_env, launch

# ═══════════════════════════════════════════════════════════════
# Hook execution
# ═══════════════════════════════════════════════════════════════


def run_hook(hook_cmd: str, device: USBDevice, risk: RiskResult) -> None:
    if not hook_cmd.strip():
        return
    env = clean_env()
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
        number = launch(shlex.split(hook_cmd), {k: v.replace("\0", "") for k, v in env.items()})
        log.info(f"Hook launched PID={number} cmd={hook_cmd!r}")
    except (OSError, ValueError) as e:
        log.warning(f"Hook failed: {e}")
        warn(f"Hook '{hook_cmd}' did not start: {e}")
