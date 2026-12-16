from __future__ import annotations

from datetime import datetime
import sys

from .banner import banner
from .colour_design_system import C, color, cprint, hline, term_width
from .constants import WEBSITE
from .guardian import ORiskGuardian
from .help_text import _show_help
from .privilege import require_root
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
        ("12", "green",  "Export Report — HTML",    "Generate HTML threat report"),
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

        cols  = min(term_width(), 80)
        half  = (len(MENU) + 1) // 2

        for i in range(half):
            left  = MENU[i]    if i < len(MENU) else None
            right = MENU[i+half] if i+half < len(MENU) else None

            def fmt_item(item):
                if not item:
                    return " " * 38
                num, clr_k, name, desc = item
                key_str  = color(f"  [{num}]", CLR_MAP.get(clr_k, C.WHITE))
                name_str = color(f"  {name:<22}", C.WHITE)
                desc_str = color(f"─ {desc}", C.DIM) if desc else ""
                return f"{key_str}{name_str}{desc_str}"

            left_str  = fmt_item(left)
            right_str = fmt_item(right) if right else ""
            print(left_str)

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
            print_header("Real-Time USB Monitor")
            raw = input(color(
                f"  [»] Polling interval in seconds "
                f"[default: {guardian.cfg.get('monitor_interval',10)}]: ", C.CYAN
            )).strip()
            interval = int(raw) if raw.isdigit() and int(raw) > 0 \
                else guardian.cfg.get("monitor_interval", 10)
            guardian.monitor(interval=interval)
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
            print_header("Quarantine — Active Entries")
            qlist = guardian.quarantine.list_quarantined()
            if not qlist:
                cprint("  No devices quarantined.", C.DIM)
            else:
                for vp, info_d in qlist.items():
                    print(
                        f"  {color(vp, C.CYAN):<16}"
                        f"  {color(info_d.get('description','')[:30], C.WHITE)}"
                        f"  {color(info_d.get('added_at','')[:19], C.DIM)}"
                    )
            pause()

        elif choice == "15":
            clear_screen()
            require_root("quarantine")
            vidpid = input(color("  [»] VID:PID to quarantine: ", C.CYAN)).strip()
            desc   = input(color("  [»] Description: ", C.CYAN)).strip()
            reason = input(color("  [»] Reason: ", C.CYAN)).strip()
            guardian.quarantine.add(vidpid, desc, reason)
            pause()

        elif choice == "16":
            clear_screen()
            require_root("quarantine removal")
            vidpid = input(color("  [»] VID:PID to release: ", C.CYAN)).strip()
            guardian.quarantine.remove(vidpid)
            pause()

        elif choice == "17":
            clear_screen(); guardian.test_detection(); pause()

        elif choice == "18":
            clear_screen(); guardian.config_wizard(); pause()

        else:
            fail("Invalid option. Press H for help."); pause()
