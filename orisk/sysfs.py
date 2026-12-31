from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
# Sysfs reader

def read_attr(path: Path) -> str:
    """"" if the device does not say it"""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip("\0\n ")
    except OSError:
        return ""

def _read_sysfs_interfaces(dev_path: Path) -> List[Dict[str, Any]]:
    """The interfaces of this device, with their endpoints."""
    ifaces = []
    for entry in sorted(dev_path.glob(f"{dev_path.name}:*")):
        iface: Dict[str, Any] = {"name": entry.name}
        for attr in ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"):
            iface[attr] = read_attr(entry / attr).lower()
        driver = entry / "driver"
        iface["driver"] = driver.resolve().name if driver.is_symlink() or driver.exists() else ""
        iface["endpoints"] = [{"address": read_attr(ep / "bEndpointAddress"), "type": read_attr(ep / "type"), "direction": read_attr(ep / "direction"), "max_packet": read_attr(ep / "wMaxPacketSize")}
                              for ep in sorted(entry.glob("ep_*"))]
        ifaces.append(iface)
    return ifaces
