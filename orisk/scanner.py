from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import logging.handlers
import re
import subprocess

from .device_map import HUB_KEYWORDS, HUB_VID_PREFIXES
from .fingerprint import device_fingerprint
from .models import USBDevice
from .sysfs import _read_sysfs_interfaces

# ═══════════════════════════════════════════════════════════════
# USB scanner
# ═══════════════════════════════════════════════════════════════


class USBScanner:

    def __init__(self, logger: logging.Logger):
        self.log = logger

    def scan(self) -> List[USBDevice]:
        devices: List[USBDevice] = []
        seen:    set             = set()

        for dev in self._from_lsusb():
            if dev.uid() not in seen:
                seen.add(dev.uid())
                devices.append(dev)

        for dev in self._from_sysfs():
            if dev.uid() not in seen:
                seen.add(dev.uid())
                devices.append(dev)

        # Enrich all devices with fingerprint
        for dev in devices:
            if not dev.fingerprint:
                dev.fingerprint = device_fingerprint(dev.to_dict())

        return devices

    def _is_hub(self, dev: USBDevice) -> bool:
        vp = dev.vidpid()
        for pref in HUB_VID_PREFIXES:
            if vp.upper().startswith(pref.upper()):
                return True
        desc = dev.description.lower()
        return any(kw in desc for kw in HUB_KEYWORDS)

    def _from_lsusb(self) -> List[USBDevice]:
        devices = []
        try:
            r = subprocess.run(
                ["lsusb"], capture_output=True, text=True, timeout=10
            )
            for line in r.stdout.splitlines():
                m = re.search(
                    r"Bus\s+(\d+)\s+Device\s+(\d+).*?ID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s*(.*)",
                    line
                )
                if not m:
                    continue
                bus = m.group(1)
                did = m.group(2)
                vid = m.group(3).upper()
                pid = m.group(4).upper()
                desc= m.group(5).strip()
                dev = USBDevice(
                    vid=vid, pid=pid,
                    description=desc or "USB Device",
                    bus=bus, port=did,
                    detection_method="lsusb",
                )
                if not self._is_hub(dev):
                    devices.append(dev)
        except Exception as e:
            self.log.debug(f"lsusb scan failed: {e}")
        return devices

    def _from_sysfs(self) -> List[USBDevice]:
        devices  = []
        sys_path = Path("/sys/bus/usb/devices")
        if not sys_path.exists():
            return devices
        try:
            for usb_dir in sys_path.iterdir():
                if usb_dir.name.startswith("usb"):
                    continue
                if not (usb_dir / "idVendor").exists():
                    continue
                dev = self._parse_sysfs(usb_dir)
                if dev and not self._is_hub(dev):
                    devices.append(dev)
        except Exception as e:
            self.log.debug(f"sysfs scan error: {e}")
        return devices

    def _parse_sysfs(self, path: Path) -> Optional[USBDevice]:
        def rd(name: str) -> str:
            p = path / name
            try:
                return p.read_text().strip() if p.exists() else "Unknown"
            except Exception:
                return "Unknown"
        try:
            vid = rd("idVendor").upper()
            pid = rd("idProduct").upper()
            dev = USBDevice(
                vid=vid, pid=pid,
                manufacturer=rd("manufacturer"),
                description=rd("product"),
                serial=rd("serial"),
                bDeviceClass=rd("bDeviceClass"),
                bDeviceSubClass=rd("bDeviceSubClass"),
                bNumInterfaces=rd("bNumInterfaces"),
                speed=rd("speed"),
                path=str(path),
                detection_method="sysfs",
            )
            dev.interfaces = _read_sysfs_interfaces(path)
            return dev
        except Exception as e:
            self.log.debug(f"sysfs parse failed for {path}: {e}")
            return None

    def count_nonhub(self) -> int:
        try:
            r = subprocess.run(
                ["lsusb"], capture_output=True, text=True, timeout=5
            )
            return sum(
                1 for line in r.stdout.splitlines()
                if "ID" in line and not any(k in line.lower() for k in HUB_KEYWORDS)
            )
        except Exception:
            return 0
