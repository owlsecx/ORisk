from __future__ import annotations

from pathlib import Path
from typing import Any, List
import argparse
import logging
import sys
import tempfile

from .banner import banner
from .cli_args import build_parser
from .colour_design_system import C, color, hline
from .constants import CONFIG_BASE
from .database import Database
from .fingerprint import device_fingerprint
from .guardian import ORiskGuardian
from .help_text import _show_help
from .menu import interactive_menu
from .models import USBDevice
from .privilege import require_root
from .risk_display import fail, ok, print_header
from .risk_engine import RiskEngine
# CLI dispatch
# ═══════════════════════════════════════════════════════════════


def run_self_test() -> int:
    """Gives the risk engine devices with a known answer, in an own temporary database."""
    results: List[bool] = []

    def check(name: str, good: bool) -> None:
        results.append(bool(good))
        print(f"  {color('[ OK ]', C.GREEN) if good else color('[FAIL]', C.RED)} {name}")

    def device(name: str, *classes: str, **more: Any) -> USBDevice:
        d = USBDevice(vid="1234", pid="ABCD", description=name, manufacturer="Maker", serial="S1", bDeviceClass="00",
                      interfaces=[dict(zip(("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"), c.split("/"))) for c in classes])
        for key, value in more.items():
            setattr(d, key, value)
        d.fingerprint = device_fingerprint(d.to_dict())
        return d

    print_header("ORisk Self-Test  (devices with a known answer)")
    with tempfile.TemporaryDirectory(prefix="orisk_selftest_") as folder:
        db  = Database(path=Path(folder) / "selftest.db")
        eng = RiskEngine(db, {"profile": "workstation"}, logging.getLogger("orisk-selftest"))
        level = lambda d, wl=None: eng.analyze(d, wl or {}).level
        check("an ordinary keyboard is LOW", level(device("Keyboard", "03/01/01", "03/00/00")) == "LOW")
        check("an ordinary stick is LOW", level(device("Flash Disk", "08/06/50")) == "LOW")
        check("a stick that can type is at least HIGH", level(device("Flash Disk", "08/06/50", "03/01/01")) in ("HIGH", "CRITICAL"))
        check("a keyboard that calls itself a stick is CRITICAL", level(device("USB Flash Drive", "03/01/01")) == "CRITICAL")
        ducky = device("HID", "03/01/01", vid="03EB", pid="2401")
        check("a known attack device is CRITICAL", level(ducky) == "CRITICAL")
        check("a whitelisted one is TRUSTED", level(ducky, {"03EB:2401": {"label": "lab"}}) == "TRUSTED")
        strict = RiskEngine(db, {"profile": "kiosk"}, logging.getLogger("orisk-selftest"))
        check("the kiosk profile is stricter", strict.analyze(device("Keyboard", "03/01/01"), {}).score > eng.analyze(device("Keyboard", "03/01/01"), {}).score)
        db.close()
    hline()
    if all(results):
        ok(f"all {len(results)} checks passed")
        return 0
    fail(f"{results.count(False)} of {len(results)} checks failed")
    return 1

def dispatch() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    actions = [n for n in ("scan", "monitor", "history", "stats", "export_html", "test", "config", "forensic", "whitelist", "blocklist", "quarantine") if getattr(args, n)]
    if len(actions) > 1 and not (set(actions) == {"scan", "export_html"}):
        parser.error(f"only one at a time: {', '.join('--' + a.replace('_', '-') for a in actions)}")
    if (args.add or args.remove) and not set(actions) & {"whitelist", "blocklist", "quarantine"}:
        parser.error("--add and --remove need --whitelist, --blocklist or --quarantine")
    if args.add and args.remove:
        parser.error("either --add or --remove")
    if args.n < 0:
        parser.error("-n needs a number of seconds above 0")
    if args.self_test:
        banner(compact=True)
        sys.exit(run_self_test())
    if args.help:
        banner()
        _show_help()
        return
    banner()
    CONFIG_BASE.mkdir(parents=True, exist_ok=True)
    if not actions and not args.export:
        interactive_menu()
        return
    sys.exit(_act(ORiskGuardian(verbose=args.verbose, profile=args.profile), args))

def _act(g: ORiskGuardian, args: argparse.Namespace) -> int:
    """Exit code"""
    if args.whitelist:
        if args.add:
            return 0 if g.whitelist_add(args.add, label=args.label, notes=args.notes) else 1
        if args.remove:
            return 0 if g.whitelist_remove(args.remove) else 1
        g.whitelist_show()
    elif args.blocklist:
        if args.add:
            return 0 if g.blocklist_add(args.add, description=args.desc, severity=args.severity) else 1
        if args.remove:
            return 0 if g.blocklist_remove(args.remove) else 1
        g.blocklist_show()
    elif args.quarantine:
        if args.add or args.remove:
            require_root("quarantine")
        if args.add:
            return 0 if g.quarantine_add(args.add, "" if args.desc == "Custom block" else args.desc) else 1
        if args.remove:
            return 0 if g.quarantine.remove(args.remove) else 1
        g.quarantine_show()
    elif args.scan:
        code = g.scan(export_path=args.export or "")
        return code if not args.export_html or g.export_html(args.export_html) else 1
    elif args.monitor:
        return g.monitor(interval=args.n)
    elif args.history:
        g.show_history()
    elif args.stats:
        g.show_stats()
    elif args.forensic:
        return 0 if g.forensic_device(args.forensic) else 1
    elif args.test:
        g.test_detection()
    elif args.config:
        g.config_wizard()
    else:
        good = not args.export or g.export_last_scan(args.export)
        return 0 if (not args.export_html or g.export_html(args.export_html)) and good else 1
    return 0
