from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import List, Optional
import json
import subprocess

from .constants import EXPORT_DIR
from .logging_setup import stamp
from .models import USBDevice
from .risk_display import ok

# ═══════════════════════════════════════════════════════════════
# Forensic dump
# ═══════════════════════════════════════════════════════════════


class ForensicDump:
    """Collects deep device forensics from sysfs and lsusb -v."""

    def collect(self, device: USBDevice) -> dict:
        dump = {
            "collected_at": stamp(),
            "fingerprint":  device.fingerprint,
            "vidpid":       device.vidpid(),
            "description":  device.description,
            "sysfs_tree":   self._sysfs_tree(device),
            "lsusb_verbose":self._lsusb_verbose(device),
            "dmesg_entries":self._dmesg_usb(device),
            "interfaces":   device.interfaces,
        }
        return dump

    def _sysfs_tree(self, device: USBDevice) -> dict:
        if not device.path:
            return {}
        p = Path(device.path)
        tree = {}
        if not p.exists():
            return {}
        for attr in p.iterdir():
            if attr.is_file():
                try:
                    content = attr.read_text().strip()
                    tree[attr.name] = content[:256]
                except Exception:
                    pass
        return tree

    def _lsusb_verbose(self, device: USBDevice) -> str:
        try:
            r = subprocess.run(
                ["lsusb", "-d", f"{device.vid.lower()}:{device.pid.lower()}", "-v"],
                capture_output=True, text=True, timeout=10,
            )
            return r.stdout[:8192]
        except Exception:
            return ""

    def _dmesg_usb(self, device: USBDevice) -> List[str]:
        try:
            r = subprocess.run(
                ["dmesg", "--notime"],
                capture_output=True, text=True, timeout=5,
            )
            keyword = f"{device.vid.lower()}:{device.pid.lower()}"
            lines = [
                l for l in r.stdout.splitlines()
                if keyword in l.lower() or "usb" in l.lower()
            ]
            return lines[-30:]
        except Exception:
            return []

    def save(self, dump: dict, path: Optional[Path] = None) -> Path:
        ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
        fp  = dump.get("fingerprint", "unknown")
        out = path or (EXPORT_DIR / f"forensic_{fp}_{ts}.json")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(dump, indent=2, default=str))
        ok(f"Forensic dump saved: {out}")
        return out
