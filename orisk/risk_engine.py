from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple
import logging

from .database import Database
from .device_map import STORAGE_KEYWORDS
from .models import RiskResult, USBDevice
from .threat_intel import BUILTIN_BLOCKLIST, checked, local_feed
# Risk engine

_BUMP = {"CRITICAL": 80, "HIGH": 55, "MEDIUM": 35, "LOW": 10}

# how much stricter a profile is with input, storage and network devices nobody has whitelisted
_PROFILE = {"workstation": 0, "server": 20, "kiosk": 35}

def functions(device: USBDevice) -> Set[str]:
    """What the device can do, by its interfaces, not by its name."""
    found = set()
    for i in device.interfaces or [{"bInterfaceClass": device.bDeviceClass, "bInterfaceSubClass": device.bDeviceSubClass, "bInterfaceProtocol": ""}]:
        kind = (i.get("bInterfaceClass", ""), i.get("bInterfaceSubClass", ""), i.get("bInterfaceProtocol", ""))
        if kind[0] == "03":
            found.add("input")
            if kind[2] == "01":
                found.add("keyboard")
        elif kind[0] == "08":
            found.add("storage")
        elif kind[0] == "02" and kind[1] in ("06", "0d", "0e") or kind == ("e0", "01", "03") or kind == ("ef", "04", "01"):
            found.add("network")
        elif kind[0] == "02":
            found.add("serial")
        elif kind[0] == "e0":
            found.add("wireless")
        elif kind[0] in ("01", "0e"):
            found.add("audio/video")
        elif kind[0] == "ff":
            found.add("vendor-specific")
            # network adapters of these kinds have no standard class
            if i.get("driver") in ("asix", "ax88179_178a", "r8152", "smsc75xx", "smsc95xx", "dm9601", "cdc_ncm", "rndis_host", "aqc111") or "wifi" in device.description.lower() or "802.11" in device.description:
                found.add("network")
    return found

class RiskEngine:

    def __init__(self, db: Database, config: Dict[str, Any], logger: logging.Logger):
        self.db   = db
        self.cfg  = config
        self.log  = logger
        self.problems: List[str] = []
        self._blocklist: Dict[str, Tuple[str, str]] = {}
        self.reload()

    def reload(self) -> None:
        """Built-in IDs, the local feed, the settings, then what was entered here."""
        self.problems = []
        merged = dict(BUILTIN_BLOCKLIST)
        merged.update(local_feed(self.problems))
        merged.update(checked(self.cfg.get("blocklist_extra") or {}, self.problems, "blocklist_extra"))
        for row in self.db.fetchall("SELECT vidpid, description, severity FROM blocklist WHERE source = 'user'"):
            if row["severity"] == "OFF":        # taken off by the user
                merged.pop(row["vidpid"], None)
            else:
                merged[row["vidpid"]] = (row["description"] or "", row["severity"])
        self._blocklist = merged

    def blocklist(self) -> Dict[str, Tuple[str, str]]:
        return dict(self._blocklist)

    def analyze(self, device: USBDevice, whitelist: Dict[str, Any]) -> RiskResult:
        vidpid = device.vidpid().upper()
        listed = self._blocklist.get(vidpid)
        if vidpid in whitelist:
            return RiskResult(score=0, level="TRUSTED", reasons=[f"Whitelisted — {whitelist[vidpid].get('label', 'user-trusted')}"],
                              device_id=device.uid(), vidpid=vidpid, fingerprint=device.fingerprint)
        score = 0
        reasons: List[str] = []
        mits:    List[str] = []

        def add(points: int, why: str, *what_to_do: str) -> None:
            nonlocal score
            score += points
            reasons.append(f"{why}  (+{points})")
            mits.extend(what_to_do)

        can  = functions(device)
        name = f"{device.description} {device.manufacturer}".lower()
        if listed:
            add(_BUMP[listed[1]], f"Known ID: {listed[0]} [{listed[1]}]", "Find out who plugged it in and what for")

        # one device that does things which do not belong together
        looks_like_storage = any(k in name for k in STORAGE_KEYWORDS)
        if "input" in can and looks_like_storage and "storage" not in can:
            add(65, "Calls itself a storage device, but has no storage and can type", "Unplug it: this is how a BadUSB stick behaves")
        elif {"keyboard", "storage"} <= can:
            add(45, "Keyboard and storage in one device — usual for BadUSB, rare otherwise", "Make sure you know why this device has a keyboard")
        if {"keyboard", "network"} <= can:
            add(45, "Keyboard and network card in one device", "Make sure you know why this device has a keyboard")
        if {"keyboard", "serial"} <= can and not listed:
            add(20, "Keyboard and serial port in one device — usual for programmable boards")
        if "keyboard" in can:
            add(5, "Can type like a keyboard")
        if "network" in can:
            add(20, "Network adapter — could take over the network traffic", "Check that no new default route or DNS server appeared")
        if "storage" in can:
            add(5, "Storage — data can leave or enter with it")
            if device.serial == "N/A":
                add(5, "Storage device without a serial number")
        if "wireless" in can:
            add(5, "Radio (Bluetooth or similar)")
        if device.manufacturer.strip().lower() in ("unknown", "generic", ""):
            add(5, "Names no manufacturer")
        if "input" in can and device.speed.isdigit() and int(device.speed) >= 5000 and can <= {"input", "keyboard"}:
            add(10, f"Input device at {device.speed} Mbit/s — a keyboard has no use for that")

        seen = self.db.fetchone("SELECT seen_count FROM devices WHERE fingerprint = ?", (device.fingerprint,))
        if not seen:
            add(10, "Seen for the first time on this system")

        strict = _PROFILE.get(self.cfg.get("profile", "workstation"), 0)
        if strict and can & {"input", "storage", "network"}:
            add(strict, f"Profile '{self.cfg['profile']}': such devices need to be whitelisted", "Whitelist it if it belongs here")

        score = min(100, score)
        level = "CRITICAL" if score >= 70 else "HIGH" if score >= 50 else "MEDIUM" if score >= 30 else "LOW"
        if not mits and level != "LOW":
            mits = ["Check where the device comes from before you use it"]
        return RiskResult(score=score, level=level, reasons=reasons or ["Nothing unusual"], device_id=device.uid(), vidpid=vidpid,
                          mitigations=list(dict.fromkeys(mits)), fingerprint=device.fingerprint)
