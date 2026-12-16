from __future__ import annotations

from contextlib import suppress
from pathlib import Path
import json
import os
import pwd
import subprocess

from .constants import QUARANTINE_DIR
from .logging_setup import log, stamp
from .privilege import is_root
from .risk_display import fail, ok

# ═══════════════════════════════════════════════════════════════
# Quarantine engine
# ═══════════════════════════════════════════════════════════════


class QuarantineManager:
    """
    Blocks USB devices via udev rules.
    Generates /etc/udev/rules.d/99-orisk-quarantine.rules
    """
    RULES_FILE = Path("/etc/udev/rules.d/99-orisk-quarantine.rules")
    META_FILE  = QUARANTINE_DIR / "quarantine.json"

    def __init__(self):
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        self._meta: dict = self._load_meta()

    def _load_meta(self) -> dict:
        if self.META_FILE.exists():
            try:
                return json.loads(self.META_FILE.read_text())
            except Exception:
                pass
        return {}

    def _save_meta(self) -> None:
        self.META_FILE.write_text(json.dumps(self._meta, indent=2))

    def _reload_udev(self) -> None:
        with suppress(Exception):
            subprocess.run(["udevadm", "control", "--reload-rules"],
                           capture_output=True, timeout=5)
            subprocess.run(["udevadm", "trigger"],
                           capture_output=True, timeout=5)

    def _write_rules(self) -> None:
        lines = [
            "# ORisk USB Quarantine Rules — DO NOT EDIT MANUALLY",
            f"# Generated: {stamp()}",
            "",
        ]
        for vidpid, info in self._meta.items():
            vid, pid = vidpid.split(":")
            lines.append(
                f'# Quarantined: {info.get("description","?")} — {info.get("added_at","?")}'
            )
            lines.append(
                f'SUBSYSTEM=="usb", ATTR{{idVendor}}=="{vid.lower()}", '
                f'ATTR{{idProduct}}=="{pid.lower()}", ATTR{{authorized}}="0"'
            )
            lines.append("")
        try:
            self.RULES_FILE.write_text("\n".join(lines))
            self._reload_udev()
        except PermissionError:
            fail("Root required to write udev rules.")
        except Exception as e:
            fail(f"Failed to write udev rules: {e}")

    def add(self, vidpid: str, description: str = "", reason: str = "") -> bool:
        if not is_root():
            fail("Quarantine requires root."); return False
        self._meta[vidpid.upper()] = {
            "description": description,
            "reason":      reason,
            "added_at":    stamp(),
            "added_by":    pwd.getpwuid(os.getuid()).pw_name,
        }
        self._save_meta()
        self._write_rules()
        ok(f"Quarantined: {vidpid}")
        log.warning(f"QUARANTINE ADD: {vidpid} — {description}")
        return True

    def remove(self, vidpid: str) -> bool:
        if not is_root():
            fail("Quarantine requires root."); return False
        vp = vidpid.upper()
        if vp not in self._meta:
            fail(f"{vidpid} not found in quarantine."); return False
        del self._meta[vp]
        self._save_meta()
        self._write_rules()
        ok(f"Released from quarantine: {vidpid}")
        log.info(f"QUARANTINE REMOVE: {vidpid}")
        return True

    def list_quarantined(self) -> dict:
        return dict(self._meta)
