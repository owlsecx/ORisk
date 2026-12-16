from __future__ import annotations

from pathlib import Path
from typing import List
import re

# ═══════════════════════════════════════════════════════════════
# Sysfs interface reader
# ═══════════════════════════════════════════════════════════════


def _read_sysfs_interfaces(dev_path: Path) -> List[dict]:
    """Read interface-level class info from sysfs for composite device detection."""
    ifaces = []
    try:
        for entry in sorted(dev_path.parent.iterdir()):
            if not re.match(r"\d+-[\d.]+:\d+\.\d+", entry.name):
                continue
            if not entry.is_dir():
                continue
            iface = {}
            for attr in ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"):
                p = entry / attr
                iface[attr] = p.read_text().strip() if p.exists() else "??"
            iface["name"] = entry.name
            ifaces.append(iface)
    except Exception:
        pass
    return ifaces
