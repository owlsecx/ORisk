from __future__ import annotations

from .colour_design_system import C, color
from .constants import CONFIG_FILE, DB_FILE, EXPORT_DIR, LOG_FILE, QUARANTINE_DIR

# ═══════════════════════════════════════════════════════════════
# Help
# ═══════════════════════════════════════════════════════════════


def _show_help() -> None:
    sections = [
        ("DESCRIPTION", [
            "ORisk is a professional USB threat detection and monitoring tool",
            "designed for Debian-based Linux systems. It detects BadUSB devices,",
            "HID emulators, spoofed VID/PID, composite attacks, and more.",
        ]),
        ("USAGE", [
            "sudo orisk                  Interactive TUI menu",
            "sudo orisk --scan           Scan all connected USB devices",
            "sudo orisk --monitor        Real-time monitoring",
            "sudo orisk --monitor -n 5   Monitor with 5s polling interval",
            "sudo orisk --forensic 1234:5678   Deep forensic dump",
            "sudo orisk --whitelist --add 8564:1000",
            "sudo orisk --blocklist --add 1234:5678 --desc 'BadUSB' --severity CRITICAL",
            "sudo orisk --quarantine --add 1234:5678",
            "sudo orisk --history        Show history",
            "sudo orisk --stats          Show statistics",
            "sudo orisk --export out.json",
            "sudo orisk --export-html report.html",
            "sudo orisk --test           Test detection methods",
            "sudo orisk --config         Configuration wizard",
            "sudo orisk --version        Show version",
        ]),
        ("RISK LEVELS", [
            "CRITICAL (70-100)  Blocklisted device or confirmed threat",
            "HIGH     (50-69)   HID emulator or strong threat indicators",
            "MEDIUM   (30-49)   Suspicious traits detected",
            "LOW      (0-29)    Appears safe, few indicators",
            "TRUSTED  (---)     Whitelisted by operator",
        ]),
        ("DETECTIONS", [
            "• 50+ known BadUSB / HID emulator VID:PIDs",
            "• Hak5 devices (Rubber Ducky, Bash Bunny, etc.)",
            "• Composite HID+Storage combos",
            "• USB network adapters (MITM / rogue gateway risk)",
            "• Unverifiable or missing manufacturer strings",
            "• Vendor-specific / wireless controller device classes",
            "• First-time-seen device fingerprinting",
            "• Interface-level HID class detection (sysfs)",
        ]),
        ("QUARANTINE", [
            "Writes udev rule to /etc/udev/rules.d/99-orisk-quarantine.rules",
            "Sets authorized=0 for matching devices (requires root + udev)",
            "Use --quarantine --remove XXXX:XXXX to release",
        ]),
        ("FILES", [
            f"Config    : {CONFIG_FILE}",
            f"Database  : {DB_FILE}",
            f"Logs      : {LOG_FILE}",
            f"Quarantine: {QUARANTINE_DIR}",
            f"Exports   : {EXPORT_DIR}",
        ]),
        ("DISCLAIMER", [
            "For use only on systems you own or are authorized to audit.",
            "Threat assessment is heuristic and not conclusive.",
            "Some features require root privileges.",
        ]),
    ]

    print(color("╔" + "═" * 74 + "╗", C.CYAN))
    title = "                    ORisk — Help & Usage Guide"
    print(color("║", C.CYAN) + color(title + " " * (74 - len(title)), C.BOLD + C.WHITE) + color("║", C.CYAN))
    print(color("╠" + "═" * 74 + "╣", C.CYAN))

    for title_s, lines in sections:
        header_line = f"  ┌─ {title_s}"
        pad = 74 - len(header_line)
        print(color("║", C.CYAN) + color(header_line, C.YELLOW) + " " * max(pad, 0) + color("║", C.CYAN))
        for line in lines:
            padded = f"  │  {line}"
            pad2   = 74 - len(padded)
            print(color("║", C.CYAN) + color(padded, C.WHITE) + " " * max(pad2, 0) + color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * 74 + color("║", C.CYAN))

    print(color("╚" + "═" * 74 + "╝", C.CYAN))
    print()
