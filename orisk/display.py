from __future__ import annotations

from .colour_design_system import C, cell, color, cprint, plain
from .device_map import USB_CLASS_MAP
from .models import RiskResult, USBDevice
from .risk_display import RISK_COLORS, risk_badge, risk_bar, section

# ═══════════════════════════════════════════════════════════════
# Display engine
# ═══════════════════════════════════════════════════════════════


class DisplayEngine:

    @staticmethod
    def device_card(device: USBDevice, risk: RiskResult, index: int = 1) -> None:
        level = risk.level
        score = risk.score
        badge = risk_badge(level)
        bar   = risk_bar(score) if level != "TRUSTED" else color("░" * 20, C.CYAN)
        score_str = f"{score}/100" if level != "TRUSTED" else "trusted"

        print()
        cprint(f"  ┌─ Device {index}  {badge}", C.YELLOW + C.BOLD)

        rows = [
            ("Name        ", device.description,       C.WHITE + C.BOLD),
            ("VID:PID     ", device.vidpid(),           C.WHITE),
            ("Manufacturer", device.manufacturer,       C.WHITE),
            ("Serial      ", device.serial,             C.DIM),
        ]
        if device.speed not in ("", "Unknown"):
            rows.append(("Speed       ", f"{device.speed} Mbps", C.DIM))
        if device.bDeviceClass:
            cls_name = USB_CLASS_MAP.get(device.bDeviceClass.lower(), "Unknown")
            rows.append(("Device Class", f"{device.bDeviceClass} ({cls_name})", C.DIM))
        if device.bNumInterfaces not in ("", "Unknown"):
            rows.append(("Interfaces  ", device.bNumInterfaces,  C.DIM))
        rows.append(("Detected via", device.detection_method, C.DIM))
        rows.append(("Fingerprint ", device.fingerprint or "—",  C.DIM))

        for label, value, vc in rows:
            print(f"    {color(label + ' :', C.CYAN)} {color(plain(value), vc)}")

        if device.interfaces:
            iface_classes = set()
            for iface in device.interfaces:
                cls  = iface.get("bInterfaceClass", "?")
                name = USB_CLASS_MAP.get(cls.lower(), "?")
                iface_classes.add(f"{cls}={name}")
            print(f"    {color('If. Classes  :', C.CYAN)} {color(', '.join(sorted(iface_classes)), C.DIM)}")

        print()
        print(f"    {color('Risk Score   :', C.CYAN)} {bar}  "
              f"{color(score_str, RISK_COLORS.get(level, C.WHITE))}")

        if risk.reasons:
            print(f"    {color('Risk Factors :', C.CYAN)}")
            for r in risk.reasons:
                if level == "TRUSTED":
                    cprint(f"      ✔ {plain(r)}", C.GREEN)
                elif level in ("CRITICAL", "HIGH"):
                    cprint(f"      ✘ {plain(r)}", C.RED)
                elif level == "MEDIUM":
                    cprint(f"      ! {plain(r)}", C.YELLOW)
                else:
                    cprint(f"      • {plain(r)}", C.DIM)

        if risk.mitigations:
            print(f"    {color('Mitigation   :', C.CYAN)}")
            for m in risk.mitigations:
                cprint(f"      → {m}", C.DIM)

        print()
        rec_map = {
            "CRITICAL": (C.RED   + C.BOLD, "[!!!] CRITICAL",  "Unplug it and find out what it is."),
            "HIGH":     (C.ORANGE+ C.BOLD, "[!]   HIGH",      "Find out what it is before you use it."),
            "MEDIUM":   (C.YELLOW+ C.BOLD, "[~]   MEDIUM",    "Check it; whitelist it if it is yours."),
            "TRUSTED":  (C.CYAN  + C.BOLD, "[✔]   TRUSTED",   "Device is whitelisted."),
            "LOW":      (C.GREEN + C.BOLD, "[✔]   LOW",       "Nothing suspicious."),
        }
        clr, tag, msg = rec_map.get(level, (C.WHITE, "[?]", "Unknown risk."))
        print(f"    {color(tag+':', clr)} {color(msg, C.WHITE)}")
        cprint("  " + "─" * 60, C.DIM)

    @staticmethod
    def scan_summary(total, critical, high, medium, low, trusted, duration: str = "") -> None:
        section("Scan Summary")
        rows = [
            ("Total Devices", str(total),   C.WHITE),
            ("Critical",      str(critical), C.RED + C.BOLD   if critical else C.GREEN),
            ("High",          str(high),     C.ORANGE + C.BOLD if high     else C.GREEN),
            ("Medium",        str(medium),   C.YELLOW          if medium   else C.GREEN),
            ("Low",           str(low),      C.GREEN),
            ("Trusted",       str(trusted),  C.CYAN),
        ]
        if duration:
            rows.append(("Duration", duration, C.DIM))
        for label, val, clr in rows:
            print(f"    {cell(label + ' :', 16, C.CYAN)} {color(val, clr)}")
        print()
