from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import json
import os
import pwd

from .colour_design_system import plain
from .constants import QUARANTINE_DIR, SYS_USB
from .logging_setup import log, stamp
from .privilege import is_root
from .risk_display import fail, info, ok, warn
from .runner import run
from .sysfs import read_attr
from .threat_intel import VIDPID
# Quarantine engine

class QuarantineManager:
    """
    Blocks USB devices via udev rules.
    Generates /etc/udev/rules.d/99-orisk-quarantine.rules
    """
    RULES_FILE = Path("/etc/udev/rules.d/99-orisk-quarantine.rules")
    META_FILE  = QUARANTINE_DIR / "quarantine.json"

    def __init__(self) -> None:
        self._meta: Dict[str, Dict[str, Any]] = {}
        try:
            data = json.loads(self.META_FILE.read_text(encoding="utf-8"))
            self._meta = {k: v for k, v in data.items() if VIDPID.fullmatch(k) and isinstance(v, dict)}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, AttributeError) as e:
            warn(f"List of quarantined devices {self.META_FILE}: {e}")

    def _write(self) -> bool:
        """The list and the udev rules; False (and a word) if that fails."""
        lines = ["# ORisk USB Quarantine Rules — DO NOT EDIT MANUALLY", f"# Generated: {stamp()}", ""]
        for vidpid, entry in self._meta.items():
            vid, pid = vidpid.lower().split(":")
            # the text comes from the device: a line break in it would be a rule of its own
            lines += [f"# Quarantined: {plain(entry.get('description', ''))[:80]} — {plain(entry.get('added_at', ''))}",
                      f'SUBSYSTEM=="usb", ENV{{DEVTYPE}}=="usb_device", ATTR{{idVendor}}=="{vid}", ATTR{{idProduct}}=="{pid}", ATTR{{authorized}}="0"', ""]
        try:
            QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
            self.META_FILE.write_text(json.dumps(self._meta, indent=2, ensure_ascii=False), encoding="utf-8")
            if self._meta:
                self.RULES_FILE.parent.mkdir(parents=True, exist_ok=True)
                self.RULES_FILE.write_text("\n".join(lines), encoding="utf-8")
            else:
                self.RULES_FILE.unlink(missing_ok=True)
        except OSError as e:
            fail(f"Quarantine not written: {e}")
            return False
        try:
            run(["udevadm", "control", "--reload-rules"])
        except RuntimeError as e:
            warn(f"The rule is written, but udev did not take it over ({e}): it counts from the next start")
        return True

    @staticmethod
    def connected(vidpid: str) -> List[Path]:
        """Devices with this ID that are plugged in."""
        vid, pid = vidpid.lower().split(":")
        try:
            return [d for d in sorted(SYS_USB.iterdir()) if read_attr(d / "idVendor").lower() == vid and read_attr(d / "idProduct").lower() == pid]
        except OSError:
            return []

    def _authorize(self, vidpid: str, value: str) -> None:
        """udev rules count when a device is plugged in; this is for those that are."""
        for device in self.connected(vidpid):
            try:
                (device / "authorized").write_text(value)
                info(f"{device.name}: {'switched off' if value == '0' else 'switched on again'}")
            except OSError as e:
                warn(f"{device.name}: {e.strerror or e} — unplug it and plug it in again")

    def add(self, vidpid: str, description: str = "", reason: str = "") -> bool:
        vp = vidpid.strip().upper()
        if not VIDPID.fullmatch(vp):
            fail(f"Invalid format: {plain(vidpid)}  (expected XXXX:XXXX)")
            return False
        if not is_root():
            fail("Quarantine requires root.")
            return False
        before = self._meta.get(vp)
        self._meta[vp] = {"description": plain(description), "reason": plain(reason), "added_at": stamp(), "added_by": pwd.getpwuid(os.getuid()).pw_name}
        if not self._write():
            self._meta.pop(vp)
            if before:
                self._meta[vp] = before
            return False
        self._authorize(vp, "0")
        ok(f"Quarantined: {vp} — every device with this ID")
        log.warning(f"QUARANTINE ADD: {vp} — {plain(description)}")
        return True

    def remove(self, vidpid: str) -> bool:
        vp = vidpid.strip().upper()
        if not is_root():
            fail("Quarantine requires root.")
            return False
        if vp not in self._meta:
            fail(f"{plain(vidpid)} not found in quarantine.")
            return False
        entry = self._meta.pop(vp)
        if not self._write():
            self._meta[vp] = entry
            return False
        self._authorize(vp, "1")
        ok(f"Released from quarantine: {vp}")
        log.info(f"QUARANTINE REMOVE: {vp}")
        return True

    def list_quarantined(self) -> Dict[str, Dict[str, Any]]:
        return dict(self._meta)
