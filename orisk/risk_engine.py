from __future__ import annotations

from typing import Dict, List, Tuple
import logging.handlers

from .database import Database
from .device_map import AUDIO_KEYWORDS, HID_KEYWORDS, NETWORK_KEYWORDS, STORAGE_KEYWORDS, SUSPICIOUS_MANUFACTURERS
from .models import RiskResult, USBDevice
from .threat_intel import BUILTIN_BLOCKLIST

# ═══════════════════════════════════════════════════════════════
# Risk engine
# ═══════════════════════════════════════════════════════════════


class RiskEngine:

    def __init__(self, db: Database, config: dict, logger: logging.Logger):
        self.db     = db
        self.cfg    = config
        self.log    = logger
        # merge built-in + DB blocklist + config extra
        self._blocklist: Dict[str, Tuple[str, str]] = dict(BUILTIN_BLOCKLIST)
        self._load_db_blocklist()
        extra = self.cfg.get("blocklist_extra", {})
        if isinstance(extra, dict):
            for k, v in extra.items():
                if isinstance(v, (list, tuple)) and len(v) == 2:
                    self._blocklist[k.upper()] = tuple(v)

    def _load_db_blocklist(self) -> None:
        try:
            rows = self.db.fetchall("SELECT vidpid, description, severity FROM blocklist")
            for row in rows:
                self._blocklist[row["vidpid"].upper()] = (
                    row["description"], row["severity"]
                )
        except Exception:
            pass

    def analyze(self, device: USBDevice, whitelist: dict) -> RiskResult:
        score    = 0
        reasons  = []
        mits     = []
        vidpid   = device.vidpid().upper()
        desc     = device.description.lower()
        mfr      = device.manufacturer.lower().strip()

        # ── 1. Whitelist ─────────────────────────────────────────────────────
        if vidpid in whitelist:
            label = whitelist[vidpid].get("label", "user-trusted")
            return RiskResult(
                score=0, level="TRUSTED",
                reasons=[f"Whitelisted — {label}"],
                device_id=device.uid(), vidpid=vidpid,
                fingerprint=device.fingerprint,
            )

        # ── 2. Blocklist ─────────────────────────────────────────────────────
        if vidpid in self._blocklist:
            bl_desc, bl_sev = self._blocklist[vidpid]
            bump = 80 if bl_sev == "CRITICAL" else 60
            score += bump
            reasons.append(f"Blocklisted: {bl_desc} [{bl_sev}]")
            mits.append("Physically remove device immediately")
            mits.append("Check system for unauthorized scripts/payloads")

        # ── 3. HID (BadUSB) ─────────────────────────────────────────────────
        has_hid = any(k in desc for k in HID_KEYWORDS)
        if has_hid:
            score += 35
            reasons.append("HID device — potential BadUSB keystroke injection vector")
            mits.append("Verify device origin before trusting HID input")

        # ── 4. HID via interface class ────────────────────────────────────────
        for iface in device.interfaces:
            cls = iface.get("bInterfaceClass", "").lower()
            if cls == "03":
                score += 20
                reasons.append(f"Interface {iface['name']}: Class 03 (HID)")
                break

        # ── 5. Mass Storage ───────────────────────────────────────────────────
        has_storage = any(k in desc for k in STORAGE_KEYWORDS)
        if has_storage:
            score += 15
            reasons.append("USB mass storage — potential data exfiltration vector")

        # ── 6. Composite HID + Storage ────────────────────────────────────────
        if has_hid and has_storage:
            score += 25
            reasons.append("Composite HID+Storage — BadUSB signature combo")
            mits.append("CRITICAL: Combined HID/Storage is a classic attack pattern")

        # ── 7. Network Adapter ────────────────────────────────────────────────
        if any(k in desc for k in NETWORK_KEYWORDS):
            score += 25
            reasons.append("USB network adapter — MITM / rogue gateway risk")
            mits.append("Verify adapter against known-good hardware inventory")

        # ── 8. Audio / Webcam (potential exfil) ──────────────────────────────
        if any(k in desc for k in AUDIO_KEYWORDS) and "Unknown" in device.manufacturer:
            score += 10
            reasons.append("Unverified audio/video device — surveillance risk")

        # ── 9. Device class from sysfs ────────────────────────────────────────
        dev_class = device.bDeviceClass.strip().lower()
        if dev_class == "00":
            score += 10
            reasons.append(
                "Class 00: Defined at interface level (multi-interface/composite)"
            )
        elif dev_class == "e0":
            score += 15
            reasons.append("Class E0: Wireless controller — Bluetooth/RF risk")
        elif dev_class == "ff":
            score += 10
            reasons.append("Class FF: Vendor-specific class — no standard validation")

        # ── 10. Suspicious manufacturer ───────────────────────────────────────
        if not mfr or any(mfr == s for s in SUSPICIOUS_MANUFACTURERS):
            score += 15
            reasons.append("Unverifiable or missing manufacturer string")

        # ── 11. First-time device ─────────────────────────────────────────────
        existing = self.db.fetchone(
            "SELECT seen_count FROM devices WHERE fingerprint=?",
            (device.fingerprint,)
        )
        if not existing:
            score += 15
            reasons.append("First time this device has been seen on this system")
        elif existing["seen_count"] == 1:
            score += 5
            reasons.append("Seen only once before on this system")

        # ── 12. No serial ─────────────────────────────────────────────────────
        if device.serial in ("N/A", "Unknown", "", "0000000"):
            score += 5
            reasons.append("No serial number — device may be cloned or emulated")

        # ── 13. Speed anomaly (HID on SuperSpeed) ─────────────────────────────
        if has_hid and device.speed not in ("", "Unknown", "1.5", "12"):
            score += 5
            reasons.append(f"HID device on unusual speed ({device.speed} Mbps)")

        score = max(0, min(100, score))

        if   score >= 70: level = "CRITICAL"
        elif score >= 50: level = "HIGH"
        elif score >= 30: level = "MEDIUM"
        else:             level = "LOW"

        if not mits:
            mits = self._default_mitigations(level)

        return RiskResult(
            score=score, level=level, reasons=reasons,
            device_id=device.uid(), vidpid=vidpid,
            mitigations=mits, fingerprint=device.fingerprint,
        )

    @staticmethod
    def _default_mitigations(level: str) -> List[str]:
        if level == "CRITICAL":
            return [
                "Remove device immediately",
                "Audit system for unauthorized processes/scripts",
                "Check bash history and cron jobs",
            ]
        elif level == "HIGH":
            return [
                "Investigate device origin before use",
                "Do not plug into production systems",
            ]
        elif level == "MEDIUM":
            return ["Monitor device closely", "Whitelist only if trusted"]
        return ["Device appears safe — use normally"]
