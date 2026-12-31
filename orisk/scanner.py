from __future__ import annotations

from pathlib import Path
from typing import List
import logging
import re

from .constants import SYS_USB
from .fingerprint import device_fingerprint
from .models import USBDevice
from .runner import run
from .sysfs import _read_sysfs_interfaces, read_attr
# USB scanner

class ScanError(Exception):
    """The devices cannot be listed: that is not the same as none."""

class USBScanner:

    def __init__(self, logger: logging.Logger):
        self.log = logger

    def scan(self) -> List[USBDevice]:
        """All devices except hubs. The kernel's own list knows everything about
        them; lsusb is asked only where that list is missing."""
        devices = self._from_sysfs() if SYS_USB.is_dir() else self._from_lsusb()
        for dev in devices:
            dev.fingerprint = device_fingerprint(dev.to_dict())
        return devices

    def _from_sysfs(self) -> List[USBDevice]:
        devices = []
        try:
            entries = sorted(SYS_USB.iterdir())
        except OSError as e:
            raise ScanError(f"{SYS_USB}: {e.strerror or e}") from e
        for path in entries:
            if ":" in path.name or path.name.startswith("usb") or not read_attr(path / "idVendor"):
                continue
            dev = USBDevice(
                vid=read_attr(path / "idVendor").upper(), pid=read_attr(path / "idProduct").upper(),
                manufacturer=read_attr(path / "manufacturer") or "Unknown", description=read_attr(path / "product") or "USB Device",
                serial=read_attr(path / "serial") or "N/A", bDeviceClass=read_attr(path / "bDeviceClass").lower(),
                bDeviceSubClass=read_attr(path / "bDeviceSubClass").lower(), bNumInterfaces=read_attr(path / "bNumInterfaces"), speed=read_attr(path / "speed"),
                bus=read_attr(path / "busnum"), port=path.name, path=str(path), detection_method="sysfs",
            )
            if dev.bDeviceClass == "09":        # a hub; its maker says nothing about that
                continue
            dev.interfaces = _read_sysfs_interfaces(path)
            devices.append(dev)
        return devices

    def _from_lsusb(self) -> List[USBDevice]:
        try:
            text = run(["lsusb"])
        except RuntimeError as e:
            raise ScanError(f"neither {SYS_USB} nor lsusb: {e}") from e
        found = re.findall(r"Bus (\d+) Device (\d+): ID ([0-9a-fA-F]{4}):([0-9a-fA-F]{4}) *(.*)", text)
        return [USBDevice(vid=v.upper(), pid=p.upper(), description=d.strip() or "USB Device", bus=b, port=n, detection_method="lsusb (no interfaces: only IDs can be judged)")
                for b, n, v, p, d in found if v.lower() != "1d6b"]
