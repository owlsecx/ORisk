from __future__ import annotations

from pathlib import Path
import sys
import tempfile

from .banner import banner
from .cli_args import build_parser
from .colour_design_system import C, color, cprint, hline
from .constants import AUTHOR, CODENAME, CONFIG_BASE, EXPORT_DIR, HOOK_DIR, VERSION, WEBSITE
from .database import Database
from .fingerprint import device_fingerprint
from .guardian import ORiskGuardian
from .help_text import _show_help
from .menu import interactive_menu
from .models import USBDevice
from .privilege import require_root
from .risk_display import fail, ok, print_header
from .risk_engine import RiskEngine

# ═══════════════════════════════════════════════════════════════
# CLI dispatch
# ═══════════════════════════════════════════════════════════════


def run_self_test() -> int:
    """Offline, sandboxed self-test of the risk engine. No USB access, no root,
    uses a throwaway SQLite DB under /tmp."""
    import tempfile, logging as _lg
    sandbox = Path(tempfile.mkdtemp(prefix="orisk_selftest_"))
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        mark = color("[ OK ]", C.GREEN) if cond else color("[FAIL]", C.RED)
        print(f"  {mark} {name}")
        if cond: passed += 1
        else:    failed += 1
    print_header("ORisk Self-Test  (offline / sandboxed)")
    logger = _lg.getLogger("orisk-selftest"); logger.addHandler(_lg.NullHandler())
    try:
        db  = Database(path=sandbox / "selftest.db")
        eng = RiskEngine(db, {}, logger)

        # Benign storage device -> LOW
        benign = USBDevice(vid="0781", pid="5567", description="SanDisk Cruzer",
                           manufacturer="SanDisk", bDeviceClass="08")
        r1 = eng.analyze(benign, {})
        check(f"Storage device scored (score={r1.score})", isinstance(r1.score, int) and r1.score >= 0)

        # HID keyboard (BadUSB vector) -> elevated
        hid = USBDevice(vid="dead", pid="beef",
                        description="USB Keyboard HID", manufacturer="Unknown",
                        bDeviceClass="03",
                        interfaces=[{"name":"if0","class":"03"}])
        r2 = eng.analyze(hid, {})
        check(f"HID keyboard flagged (score={r2.score})", r2.score >= 30)
        check(f"HID scores higher than plain storage ({r2.score} > {r1.score})", r2.score > r1.score)
        check("HID risk has reasons + mitigations",
              len(r2.reasons) > 0 and len(r2.mitigations) > 0)

        # Whitelist overrides to TRUSTED
        r3 = eng.analyze(hid, {"DEAD:BEEF": {"label":"lab-keyboard"}})
        check("Whitelist forces TRUSTED", r3.level == "TRUSTED" and r3.score == 0)

        # Fingerprint stable + deterministic
        fp1 = device_fingerprint(benign.to_dict())
        fp2 = device_fingerprint(benign.to_dict())
        check("Device fingerprint deterministic", fp1 == fp2 and len(fp1) > 0)
    except Exception as e:
        fail(f"Self-test crashed: {e}")
        failed += 1
    finally:
        try:
            import shutil as _sh; _sh.rmtree(sandbox, ignore_errors=True)
        except Exception: pass

    hline()
    if failed == 0:
        ok(f"ALL {passed} CHECKS PASSED — risk engine healthy.")
        return 0
    fail(f"{failed} FAILED, {passed} passed.")
    return 1

def main() -> None:
    CONFIG_BASE.mkdir(parents=True, exist_ok=True)
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    HOOK_DIR.mkdir(parents=True, exist_ok=True)

    parser = build_parser()
    args   = parser.parse_args()

    if getattr(args, "self_test", False):
        banner(compact=True)
        sys.exit(run_self_test())

    if args.version:
        print(f"ORisk USB Guardian v{VERSION} — {CODENAME}")
        print(f"Author : {AUTHOR}")
        print(f"Website: {WEBSITE}")
        sys.exit(0)

    if args.help:
        banner()
        _show_help()
        sys.exit(0)

    banner()

    # No args → interactive menu
    no_action = not any([
        args.scan, args.monitor, args.history, args.stats, args.export,
        getattr(args, "export_html", None), args.test, args.config, args.forensic,
        args.whitelist, args.blocklist, args.quarantine,
    ])
    if no_action:
        interactive_menu()
        return

    g = ORiskGuardian(verbose=args.verbose, profile=args.profile)

    # ── Whitelist
    if args.whitelist:
        if args.add:
            g.whitelist_add(args.add, label=args.label, notes=args.notes)
        elif args.remove:
            g.whitelist_remove(args.remove)
        else:
            g.whitelist_show()
        return

    # ── Blocklist
    if args.blocklist:
        if args.add:
            g.blocklist_add(args.add, description=args.desc, severity=args.severity)
        elif args.remove:
            g.db.execute("DELETE FROM blocklist WHERE vidpid=?", (args.remove.upper(),))
            ok(f"Removed {args.remove} from blocklist.")
        else:
            g.blocklist_show()
        return

    # ── Quarantine
    if args.quarantine:
        require_root("quarantine")
        if args.add:
            g.quarantine.add(args.add, description=args.desc)
        elif args.remove:
            g.quarantine.remove(args.remove)
        else:
            qlist = g.quarantine.list_quarantined()
            if not qlist:
                cprint("  No quarantined devices.", C.DIM)
            for vp, info_d in qlist.items():
                print(f"  {color(vp, C.CYAN)}  {info_d.get('description','')}  {info_d.get('added_at','')}")
        return

    # ── Scan
    if args.scan:
        g.scan(export_path=args.export or "")
        return

    # ── Monitor
    if args.monitor:
        g.monitor(interval=args.n)
        return

    # ── History
    if args.history:
        g.show_history()
        return

    # ── Stats
    if args.stats:
        g.show_stats()
        return

    # ── Export
    if args.export:
        g.export_last_scan(args.export)
        return

    # ── Export HTML
    if getattr(args, "export_html", None):
        g.export_html(args.export_html)
        return

    # ── Forensic
    if args.forensic:
        g.forensic_device(args.forensic)
        return

    # ── Test
    if args.test:
        g.test_detection()
        return

    # ── Config
    if args.config:
        g.config_wizard()
        return
