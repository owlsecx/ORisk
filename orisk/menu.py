from __future__ import annotations

from datetime import datetime
import sys

from .banner import banner
from .colour_design_system import C, cell, color, hline
from .constants import WEBSITE
from .guardian import ORiskGuardian
from .help_text import _show_help
from .privilege import is_root
from .risk_display import clear_screen, fail, ok, pause, print_header

# ═══════════════════════════════════════════════════════════════
# Interactive menu
# ═══════════════════════════════════════════════════════════════


def interactive_menu() -> None:
    guardian = ORiskGuardian()

    MENU = [
        ("1",  "green",  "Scan Devices",            "Analyze all connected USB devices"),
        ("2",  "green",  "Monitor",                 "Real-time USB connect/remove alerts"),
        ("3",  "green",  "Whitelist — View",        "Show trusted devices"),
        ("4",  "green",  "Whitelist — Add",         "Trust a VID:PID device"),
        ("5",  "green",  "Whitelist — Remove",      "Untrust a device"),
        ("6",  "green",  "Blocklist — View",        "Show blocked devices"),
        ("7",  "green",  "Blocklist — Add",         "Block a VID:PID device"),
        ("8",  "green",  "History",                 "View scan & event history"),
        ("9",  "green",  "Known Devices DB",        "Browse device database"),
        ("10", "green",  "Statistics",              "ORisk analytics & summary"),
        ("11", "green",  "Export Last Scan — JSON", "Save results to JSON"),
        ("12", "green",  "Export Report — HTML",    "One self-contained page"),
        ("13", "green",  "Forensic Dump",           "Deep device forensics"),
        ("14", "green",  "Quarantine — View",       "Show quarantined devices"),
        ("15", "green",  "Quarantine — Add",        "Block device via udev"),
        ("16", "green",  "Quarantine — Remove",     "Release device from quarantine"),
        ("17", "green",  "Test Detection",          "Test USB detection methods"),
        ("18", "yellow", "Config Wizard",           "Interactive configuration"),
        ("H",  "yellow", "Help",                    "Full usage guide"),
        ("X",  "red",    "Exit",                    ""),
    ]

    CLR_MAP = {"green": C.GREEN, "yellow": C.YELLOW, "red": C.RED}

    while True:
        clear_screen()
        banner(compact=False)

        for num, tone, name, desc in MENU:
            print("  " + cell(f"[{num}]", 6, CLR_MAP[tone]) + cell(name, 26, C.WHITE) + (color(f"─ {desc}", C.DIM) if desc else ""))

        print()
        hline()
        choice = input(color("  [»] Select option: ", C.YELLOW)).strip().upper()
        print()

        if choice == "X":
            ok(f"Goodbye! — {WEBSITE}")
            print()
            sys.exit(0)

        elif choice == "H":
            clear_screen()
            banner(compact=True)
            _show_help()
            pause()

        elif choice == "1":
            clear_screen(); guardian.scan(); pause()

        elif choice == "2":
            clear_screen()
            raw = input(color(
                f"  [»] Also look every … seconds "
                f"[default: {guardian.cfg.get('monitor_interval',10)}]: ", C.CYAN
            )).strip()
            guardian.monitor(int(raw) if raw.isdigit() else 0)
            pause()

        elif choice == "3":
            clear_screen(); guardian.whitelist_show(); pause()

        elif choice == "4":
            clear_screen()
            print_header("Whitelist — Add Device")
            vidpid = input(color("  [»] VID:PID (e.g. 0951:1666): ", C.CYAN)).strip()
            label  = input(color("  [»] Label (e.g. 'Kingston 64GB'): ", C.CYAN)).strip()
            notes  = input(color("  [»] Notes (optional): ", C.CYAN)).strip()
            guardian.whitelist_add(vidpid, label=label, notes=notes)
            pause()

        elif choice == "5":
            clear_screen()
            print_header("Whitelist — Remove Device")
            guardian.whitelist_show()
            vidpid = input(color("  [»] VID:PID to remove: ", C.CYAN)).strip()
            guardian.whitelist_remove(vidpid)
            pause()

        elif choice == "6":
            clear_screen(); guardian.blocklist_show(); pause()

        elif choice == "7":
            clear_screen()
            print_header("Blocklist — Add Entry")
            vidpid = input(color("  [»] VID:PID to block (e.g. 1234:5678): ", C.CYAN)).strip()
            desc   = input(color("  [»] Description: ", C.CYAN)).strip()
            sev    = input(color("  [»] Severity [CRITICAL/HIGH/MEDIUM/LOW, default HIGH]: ", C.CYAN)).strip() or "HIGH"
            guardian.blocklist_add(vidpid, desc, sev)
            pause()

        elif choice == "8":
            clear_screen(); guardian.show_history(); pause()

        elif choice == "9":
            clear_screen(); guardian.show_devices_db(); pause()

        elif choice == "10":
            clear_screen(); guardian.show_stats(); pause()

        elif choice == "11":
            clear_screen()
            print_header("Export Last Scan — JSON")
            ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
            path = input(color(
                f"  [»] Output path [default: orisk_scan_{ts}.json]: ", C.CYAN
            )).strip() or f"orisk_scan_{ts}.json"
            guardian.export_last_scan(path)
            pause()

        elif choice == "12":
            clear_screen()
            ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
            path = input(color(
                f"  [»] Output path [default: orisk_report_{ts}.html]: ", C.CYAN
            )).strip() or f"orisk_report_{ts}.html"
            guardian.export_html(path)
            pause()

        elif choice == "13":
            clear_screen()
            print_header("Forensic Dump")
            vidpid = input(color("  [»] VID:PID to dump (e.g. 0951:1666): ", C.CYAN)).strip()
            if vidpid:
                guardian.forensic_device(vidpid)
            pause()

        elif choice == "14":
            clear_screen()
            guardian.quarantine_show()
            pause()

        elif choice == "15":
            clear_screen()
            if not is_root():
                fail("Quarantine requires root: start with sudo ORisk")
            else:
                vidpid = input(color("  [»] VID:PID to quarantine: ", C.CYAN)).strip()
                desc   = input(color("  [»] Description: ", C.CYAN)).strip()
                reason = input(color("  [»] Reason: ", C.CYAN)).strip()
                guardian.quarantine_add(vidpid, desc, reason)
            pause()

        elif choice == "16":
            clear_screen()
            guardian.quarantine_show()
            vidpid = input(color("  [»] VID:PID to release: ", C.CYAN)).strip()
            guardian.quarantine.remove(vidpid)
            pause()

        elif choice == "17":
            clear_screen(); guardian.test_detection(); pause()

        elif choice == "18":
            clear_screen(); guardian.config_wizard(); pause()

        else:
            fail("Invalid option. Press H for help."); pause()
