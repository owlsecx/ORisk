from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
import json

from .constants import EXPORT_DIR
from .logging_setup import stamp
from .models import USBDevice
from .page import write_page
from .risk_display import fail, ok
from .runner import run
from .sysfs import read_attr
# Forensic dump

class ForensicDump:
    """Collects deep device forensics from sysfs and lsusb -v."""

    def collect(self, device: USBDevice) -> Dict[str, Any]:
        missing: List[str] = []

        def ask(what: str, cmd: List[str]) -> str:
            try:
                return run(cmd)
            except RuntimeError as e:
                missing.append(f"{what}: {e}")
                return ""

        path = Path(device.path) if device.path else None
        tree, raw = {}, ""
        if path:
            tree = {a.name: read_attr(a) for a in sorted(path.iterdir()) if a.is_file() and a.name != "descriptors"}
            try:
                raw = (path / "descriptors").read_bytes().hex(" ")
            except OSError as e:
                missing.append(f"descriptors: {e.strerror or e}")
        messages = [line for line in ask("kernel messages", ["dmesg"]).splitlines()
                    if path and f"usb {path.name}:" in line or f"idvendor={device.vid.lower()}, idproduct={device.pid.lower()}" in line.lower()]
        return {
            "collected_at":  stamp(),
            "fingerprint":   device.fingerprint,
            "vidpid":        device.vidpid(),
            "description":   device.description,
            "manufacturer":  device.manufacturer,
            "serial":        device.serial,
            "port":          device.port,
            "interfaces":    device.interfaces,
            "sysfs_tree":    tree,
            "descriptors":   raw,
            "lsusb_verbose": ask("lsusb", ["lsusb", "-d", f"{device.vid.lower()}:{device.pid.lower()}", "-v"]).splitlines(),
            "dmesg_entries": messages,
            "not_collected": missing,
        }

    def save(self, dump: Dict[str, Any], path: Optional[Path] = None) -> Optional[Path]:
        """JSON and a page beside it; None if they cannot be written."""
        base = path or EXPORT_DIR / f"forensic_{dump['fingerprint']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        out, n = base, 1
        while out.exists():
            n += 1
            out = base.with_name(f"{base.stem}_{n}{base.suffix}")
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(dump, indent=2, ensure_ascii=False), encoding="utf-8", errors="replace")
            write_page(out.with_suffix(".html"), f"Forensic dump of {dump['vidpid']}", dump)
        except OSError as e:
            fail(f"Forensic dump not saved: {e}")
            return None
        ok(f"Forensic dump saved: {out} (and .html)")
        return out
