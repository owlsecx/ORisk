from __future__ import annotations

import argparse

# ═══════════════════════════════════════════════════════════════
# CLI argument parser
# ═══════════════════════════════════════════════════════════════


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="orisk",
        description="ORisk USB Guardian — Professional USB Threat Detection",
        add_help=False,
    )

    p.add_argument("--scan",        action="store_true",  help="Scan connected USB devices")
    p.add_argument("--monitor",     action="store_true",  help="Real-time USB monitoring")
    p.add_argument("-n",            type=int, default=10, metavar="SEC", help="Monitor polling interval (default: 10s)")
    p.add_argument("--history",     action="store_true",  help="Show history")
    p.add_argument("--stats",       action="store_true",  help="Show statistics")
    p.add_argument("--export",      metavar="FILE",       help="Export last scan to JSON")
    p.add_argument("--export-html", metavar="FILE",       help="Export last scan to HTML report")
    p.add_argument("--test",        action="store_true",  help="Test detection methods")
    p.add_argument("--self-test", dest="self_test", action="store_true", help="Run offline sandboxed self-test and exit")
    p.add_argument("--config",      action="store_true",  help="Interactive config wizard")
    p.add_argument("--version",     action="store_true",  help="Show version and exit")
    p.add_argument("--help", "-h",  action="store_true",  help="Show help")
    p.add_argument("--verbose", "-v", action="store_true", help="Verbose debug output")
    p.add_argument("--profile",     default="",           help="Use a specific profile")
    p.add_argument("--forensic",    metavar="VID:PID",    help="Run forensic dump on device")

    # Whitelist
    wl = p.add_argument_group("Whitelist")
    wl.add_argument("--whitelist",  action="store_true")
    wl.add_argument("--add",        metavar="VID:PID",   help="Add to whitelist/blocklist")
    wl.add_argument("--remove",     metavar="VID:PID",   help="Remove from whitelist/blocklist")
    wl.add_argument("--show",       action="store_true", help="Show whitelist/blocklist")
    wl.add_argument("--label",      default="",          help="Label for whitelist entry")
    wl.add_argument("--notes",      default="",          help="Notes for whitelist entry")

    # Blocklist
    bl = p.add_argument_group("Blocklist")
    bl.add_argument("--blocklist",  action="store_true")
    bl.add_argument("--desc",       default="Custom block", help="Blocklist entry description")
    bl.add_argument("--severity",   default="HIGH",         help="Severity level")

    # Quarantine
    q = p.add_argument_group("Quarantine")
    q.add_argument("--quarantine",  action="store_true")

    return p
