from __future__ import annotations

from .colour_design_system import C, color
from .constants import CONFIG_FILE, DB_FILE, EXPORT_DIR, FEED_FILE, LOG_FILE, QUARANTINE_DIR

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
            "sudo ORisk                  Interactive TUI menu",
            "sudo ORisk --scan           Scan all connected USB devices",
            "ORisk --scan --export-html report.html",
            "sudo ORisk --monitor        Real-time monitoring",
            "ORisk --monitor -n 5        ... and a look every 5 s",
            "sudo ORisk --forensic 1234:5678   Deep forensic dump",
            "ORisk --whitelist --add 8564:1000 --label NAME --notes TEXT",
            "ORisk --blocklist --add 1234:5678 --desc TEXT --severity HIGH",
            "sudo ORisk --quarantine --add 1234:5678",
            "       --remove VID:PID, or neither (--show) for the list",
            "ORisk --history             Show history",
            "ORisk --stats               Show statistics",
            "ORisk --export out.json     Last scan as JSON",
            "ORisk --test                What works on this system",
            "ORisk --config              Configuration wizard",
            "ORisk --profile server      workstation, server or kiosk",
            "ORisk --self-test --version --verbose --help",
            "Exit: 0 fine, 3 HIGH or CRITICAL found, 1 failed, 2 wrong option",
        ]),
        ("RISK LEVELS", [
            "CRITICAL (70-100)  Known attack device, or behaves like one",
            "HIGH     (50-69)   Strong threat indicators",
            "MEDIUM   (30-49)   Worth a look",
            "LOW      (0-29)    Nothing suspicious",
            "TRUSTED  (---)     Whitelisted by operator",
        ]),
        ("DETECTIONS", [
            "• What a device can do, by its interfaces, not by its name",
            "• Storage that can type, or a keyboard that calls itself a stick",
            "• Keyboard together with a network card or a serial port",
            "• Known attack devices and programmable boards by their ID",
            "• Network adapters, missing maker, first time on this system",
            "• Profile server or kiosk: input, storage and network devices",
            "  that are not whitelisted count more",
        ]),
        ("QUARANTINE", [
            "Writes udev rule to /etc/udev/rules.d/99-orisk-quarantine.rules",
            "Sets authorized=0 for matching devices (requires root + udev)",
            "Asks whether everything still works and undoes it after 30 s",
            "without an answer; --quarantine --remove XXXX:XXXX releases",
        ]),
        ("FILES", [
            f"Config    : {CONFIG_FILE}",
            f"Own IDs   : {FEED_FILE}",
            '            "1234:5678": [description, HIGH]',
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
