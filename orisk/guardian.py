from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
import json
import os
import platform
import pwd
import shutil
import socket
import sys
import time

from .colour_design_system import C, cell, color, cprint, hline, plain
from .config import fits, load_config, save_config
from .constants import DB_FILE, SYS_USB, VERSION
from .database import Database
from .device_map import USB_CLASS_MAP
from .display import DisplayEngine
from .forensics import ForensicDump
from .hooks import run_hook
from .logging_setup import elapsed, setup_logging, stamp
from .models import RiskResult, USBDevice
from .notifications import notify_desktop, notify_sound
from .page import scan_page
from .privilege import is_root
from .proc_lock import single_instance
from .quarantine import QuarantineManager
from .risk_display import RISK_COLORS, alert, fail, info, ok, print_header, risk_badge, section, warn
from .risk_engine import RiskEngine, functions
from .runner import clean_env, run
from .scanner import ScanError, USBScanner
from .threat_intel import BUILTIN_BLOCKLIST, SEVERITIES, VIDPID
from .uevents import PlugEvents
from .undo import keep_or_undo
# Guardian — core orchestrator
# ═══════════════════════════════════════════════════════════════


class ORiskGuardian:

    def __init__(self, verbose: bool = False, profile: str = ""):
        self.verbose  = verbose
        self.log      = setup_logging(verbose)
        self.db       = Database(DB_FILE)
        self.cfg      = load_config()
        if profile:
            self.cfg["profile"] = profile
        self.scanner  = USBScanner(self.log)
        self.risk_eng = RiskEngine(self.db, self.cfg, self.log)
        self.display  = DisplayEngine()
        self.forensic = ForensicDump()
        self.quarantine = QuarantineManager()
        for problem in self.risk_eng.problems:
            warn(problem)

    def _devices(self) -> Optional[List[USBDevice]]:
        """None (and a word) if they cannot be listed."""
        try:
            return self.scanner.scan()
        except ScanError as e:
            fail(f"USB devices cannot be listed: {e}")
            return None

    @staticmethod
    def _checked(vidpid: str) -> str:
        """"" (and a word) if it is no VID:PID"""
        vidpid = vidpid.strip().upper()
        if VIDPID.fullmatch(vidpid):
            return vidpid
        fail(f"Invalid format: {plain(vidpid)}  (expected XXXX:XXXX)")
        return ""

    def _remember(self, device: USBDevice, risk: RiskResult) -> Dict[str, Any]:
        """Keep the device in the database; what a report says about it."""
        data = {**device.to_dict(), "vidpid": device.vidpid(), "functions": sorted(functions(device)), "risk_level": risk.level, "risk_score": risk.score,
                "reasons": risk.reasons, "mitigations": risk.mitigations}
        with self.db.tx() as conn:
            conn.execute(
                "INSERT INTO devices(fingerprint,vidpid,description,manufacturer,serial,first_seen,last_seen,seen_count,risk_level,risk_score,raw_json) "
                "VALUES(?,?,?,?,?,?,?,1,?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET last_seen=excluded.last_seen, seen_count=seen_count+1, "
                "risk_level=excluded.risk_level, risk_score=excluded.risk_score, raw_json=excluded.raw_json",
                (device.fingerprint, device.vidpid(), device.description, device.manufacturer, device.serial, stamp(), stamp(), risk.level, risk.score, json.dumps(data)))
        return data

    def _event(self, kind: str, device: USBDevice, risk: Optional[RiskResult] = None) -> None:
        with self.db.tx() as conn:
            conn.execute("INSERT INTO events(timestamp,event_type,fingerprint,vidpid,description,risk_level,risk_score) VALUES(?,?,?,?,?,?,?)",
                         (stamp(), kind, device.fingerprint, device.vidpid(), device.description, risk.level if risk else None, risk.score if risk else None))
            conn.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", (self.cfg["max_history_events"],))

    def _react(self, device: USBDevice, risk: RiskResult) -> None:
        """Notification, sound, hook and quarantine for dangerous devices."""
        if risk.level not in ("CRITICAL", "HIGH"):
            return
        self.log.warning(f"{risk.level}: {device.vidpid()} {plain(device.description)} score={risk.score}")
        if self.cfg["notify_desktop"]:
            notify_desktop(f"{risk.level} USB risk: {device.description}", f"VID:PID {device.vidpid()} — Score {risk.score}/100", "critical" if risk.level == "CRITICAL" else "normal")
        hook = self.cfg["hook_on_critical" if risk.level == "CRITICAL" else "hook_on_high"]
        if hook:
            run_hook(hook, device, risk)
        if risk.level == "CRITICAL":
            if self.cfg["alert_sound"]:
                notify_sound()
            if self.cfg["auto_quarantine"]:
                if is_root():
                    self.quarantine.add(device.vidpid(), device.description, "auto-quarantine")
                else:
                    warn("auto_quarantine needs root: the device stays active")

    # ── Whitelist helpers ────────────────────────────────────────────────────
    def _get_whitelist(self) -> dict:
        rows = self.db.fetchall("SELECT vidpid, label, added_at, notes FROM whitelist")
        return {r["vidpid"]: dict(r) for r in rows}

    def whitelist_add(self, vidpid: str, label: str = "", notes: str = "") -> bool:
        print_header("Whitelist — Add Device")
        vidpid = self._checked(vidpid)
        if not vidpid:
            return False
        user = pwd.getpwuid(os.getuid()).pw_name
        with self.db.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO whitelist(vidpid,label,added_at,added_by,notes) VALUES(?,?,?,?,?)",
                (vidpid, label or "user-trusted", stamp(), user, notes),
            )
        section("Added to Whitelist")
        print(f"    {color('[✔] VID:PID :', C.GREEN + C.BOLD)} {color(vidpid, C.CYAN)}")
        print(f"    {color('Label      :', C.CYAN)} {color(plain(label or 'user-trusted'), C.WHITE)}")
        if notes:
            print(f"    {color('Notes      :', C.CYAN)} {color(plain(notes), C.DIM)}")
        print(f"    {color('Added at   :', C.CYAN)} {color(stamp(), C.DIM)}")
        print()
        info("It counts for every device with this ID, and an ID can be copied.")
        self.log.info(f"WHITELIST ADD: {vidpid} label={label!r}")
        return True

    def whitelist_remove(self, vidpid: str) -> bool:
        print_header("Whitelist — Remove Device")
        vidpid = plain(vidpid.strip().upper())
        r = self.db.fetchone("SELECT * FROM whitelist WHERE vidpid=?", (vidpid,))
        if not r:
            fail(f"{vidpid} not found in whitelist.")
            return False
        self.db.execute("DELETE FROM whitelist WHERE vidpid=?", (vidpid,))
        ok(f"Removed {vidpid} from whitelist.")
        self.log.info(f"WHITELIST REMOVE: {vidpid}")
        print()
        return True

    def whitelist_show(self) -> None:
        print_header("Trusted Device Whitelist")
        rows = self.db.fetchall(
            "SELECT vidpid, label, added_at, added_by, notes FROM whitelist ORDER BY added_at"
        )
        if not rows:
            cprint("  [✘] Whitelist is empty.", C.DIM)
            cprint("  [»] Add a device: sudo orisk --whitelist --add XXXX:XXXX", C.DIM)
            print()
            return
        section(f"Entries — {len(rows)} total")
        hdr = f"  {'VID:PID':<14}{'Label':<26}{'Added By':<14}{'Added At':<22}{'Notes'}"
        cprint(hdr, C.DIM)
        cprint("  " + "─" * 78, C.DIM)
        for r in rows:
            vidpid_s   = f"{r['vidpid']:<14}"
            label_s    = f"{plain(r['label'] or '')[:24]:<26}"
            added_by_s = f"{(r['added_by'] or '')[:12]:<14}"
            added_at_s = f"{(r['added_at'] or '')[:19]:<22}"
            print(
                f"  {color(vidpid_s, C.CYAN)}"
                f"{color(label_s, C.WHITE)}"
                f"{color(added_by_s, C.DIM)}"
                f"{color(added_at_s, C.DIM)}"
                f"{color(plain(r['notes'] or ''), C.DIM)}"
            )
        print()

    # ── Scan ──
    def scan(self, export_path: str = "") -> int:
        """0 nothing dangerous, 1 failed, 3 HIGH or CRITICAL devices"""
        print_header("USB Device Scan")
        info(f"Platform : {platform.system()} {platform.release()}")
        info(f"Time     : {stamp()}")
        info(f"Profile  : {self.cfg['profile']}")
        t0 = time.monotonic()
        devices = self._devices()
        if devices is None:
            return 1
        ok(f"Found {len(devices)} USB device(s) besides hubs")
        whitelist = self._get_whitelist()
        counters  = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "TRUSTED")}
        report: List[Dict[str, Any]] = []
        for i, device in enumerate(devices, 1):
            risk = self.risk_eng.analyze(device, whitelist)
            counters[risk.level] += 1
            self.display.device_card(device, risk, i)
            report.append(self._remember(device, risk))
            self._react(device, risk)
        self.display.scan_summary(len(devices), *counters.values(), elapsed(t0))
        if counters["CRITICAL"]:
            alert(f"{counters['CRITICAL']} CRITICAL device(s) — look at them now.", "HIGH")
        elif counters["HIGH"]:
            alert(f"{counters['HIGH']} HIGH risk device(s) — review required.", "MED")
        with self.db.tx() as conn:
            conn.execute("INSERT INTO scans(timestamp,duration_s,total,critical,high,medium,low,trusted,raw_json) VALUES(?,?,?,?,?,?,?,?,?)",
                         (stamp(), time.monotonic() - t0, len(devices), *counters.values(), json.dumps({"devices": report})))
            conn.execute("DELETE FROM scans WHERE id <= (SELECT MAX(id) FROM scans) - ?", (self.cfg["max_history_scans"],))
        good = not export_path or self.export_last_scan(export_path)
        hline()
        return 1 if not good else 3 if counters["CRITICAL"] or counters["HIGH"] else 0

    # ── Monitor ──
    def monitor(self, interval: int = 0) -> int:
        interval = interval or self.cfg["monitor_interval"]
        with single_instance():
            events = PlugEvents()
            print_header("Real-Time USB Monitor")
            info("Told by the kernel at once" + (f", and a look every {interval}s" if events.sock else f" is not possible here: looking every {interval}s"))
            info("Ctrl+C to stop")
            hline()
            known = {d.uid(): d for d in self._devices() or []}
            now   = lambda: color(f"[{datetime.now().strftime('%H:%M:%S')}]", C.CYAN)
            print(f"  {now()} {len(known)} device(s) connected already")
            whitelist = self._get_whitelist()
            for dev in known.values():
                risk = self.risk_eng.analyze(dev, whitelist)
                print(f"    {risk_badge(risk.level)}  {color(plain(dev.description), C.WHITE)}  {color(dev.vidpid(), C.DIM)}")
                self._remember(dev, risk)
            try:
                while True:
                    events.wait(interval)
                    try:
                        present = {d.uid(): d for d in self.scanner.scan()}
                    except ScanError as e:      # not the same as everything unplugged
                        self.log.error(f"scan failed: {e}")
                        continue
                    whitelist = self._get_whitelist()
                    for uid in [u for u in present if u not in known]:
                        dev  = present[uid]
                        risk = self.risk_eng.analyze(dev, whitelist)
                        print(f"\n  {now()} {color('CONNECTED', C.GREEN + C.BOLD)}  {risk_badge(risk.level)}  {color(plain(dev.description), C.WHITE + C.BOLD)}")
                        print(f"    {color('VID:PID :', C.DIM)} {color(dev.vidpid(), C.CYAN)}  {color('Score:', C.DIM)} {color(f'{risk.score}/100', RISK_COLORS[risk.level])}")
                        for reason in risk.reasons:
                            cprint(f"    • {plain(reason)}", C.DIM)
                        self._remember(dev, risk)
                        self._event("connected", dev, risk)
                        self._react(dev, risk)
                    for uid in [u for u in known if u not in present]:
                        print(f"\n  {now()} {color('REMOVED', C.YELLOW + C.BOLD)}    {color(plain(known[uid].description), C.WHITE)}  {color(known[uid].vidpid(), C.DIM)}")
                        self._event("removed", known[uid])
                    known = present
                    sys.stdout.flush()
            except KeyboardInterrupt:
                print("\n")
                ok("Monitoring stopped.")
        return 0

    # ── History ──────────────────────────────────────────────────────────────
    def show_history(self, limit: int = 20) -> None:
        print_header("Scan & Event History")

        scans = self.db.fetchall(
            "SELECT timestamp,total,critical,high,medium,low,trusted,duration_s "
            "FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        )
        events = self.db.fetchall(
            "SELECT timestamp,event_type,vidpid,description,risk_level,risk_score "
            "FROM events ORDER BY id DESC LIMIT ?", (limit,)
        )

        if not scans and not events:
            cprint("  [✘] No history found.", C.DIM)
            print()
            return

        if scans:
            section(f"Past Scans — {len(scans)} shown (most recent first)")
            hdr = color(
                f"    {'Timestamp':<22}{'Total':<8}{'Crit':<7}{'High':<7}"
                f"{'Med':<7}{'Low':<7}{'Duration'}", C.DIM
            )
            print(hdr)
            cprint("  " + "─" * 60, C.DIM)
            for s in scans:
                print("    " + cell(s["timestamp"], 22, C.WHITE) + cell(s["total"], 8, C.CYAN) + cell(s["critical"], 7, C.RED if s["critical"] else C.DIM) + cell(s["high"], 7, C.ORANGE if s["high"] else C.DIM) +
                      cell(s["medium"], 7, C.YELLOW if s["medium"] else C.DIM) + cell(s["low"], 7, C.GREEN) + color(f"{s['duration_s'] or 0:.1f}s", C.DIM))

        if events:
            section(f"Connect/Remove Events — {len(events)} shown")
            hdr = color(
                f"    {'Timestamp':<22}{'Event':<12}{'VID:PID':<14}"
                f"{'Description':<28}{'Risk'}", C.DIM
            )
            print(hdr)
            cprint("  " + "─" * 78, C.DIM)
            for ev in events:
                kind = ev["event_type"] or ""
                print("    " + cell(ev["timestamp"], 22, C.WHITE) + cell(kind.upper(), 12, C.GREEN if kind == "connected" else C.YELLOW) + cell(ev["vidpid"] or "", 14, C.CYAN) +
                      cell(ev["description"] or "", 28, C.WHITE) + (risk_badge(ev["risk_level"]) if ev["risk_level"] else ""))
        print()

    # ── Device database browser ───────────────────────────────────────────────
    def show_devices_db(self, limit: int = 30) -> None:
        print_header("Known Devices Database")
        rows = self.db.fetchall(
            "SELECT fingerprint, vidpid, description, manufacturer, serial, "
            "first_seen, last_seen, seen_count, risk_level, risk_score "
            "FROM devices ORDER BY last_seen DESC LIMIT ?", (limit,)
        )
        if not rows:
            cprint("  [✘] No devices in database yet.", C.DIM)
            print()
            return
        section(f"{len(rows)} most recently seen devices")
        for r in rows:
            print("  " + risk_badge(r["risk_level"] or "UNKNOWN") + "  " + cell(r["vidpid"], 11, C.CYAN) + cell(r["description"] or "", 32, C.WHITE) + cell(f"×{r['seen_count']}", 7, C.DIM) +
                  color(f"{(r['first_seen'] or '')[:10]} – {(r['last_seen'] or '')[:10]}", C.DIM))
        print()

    # ── Blocklist management ──────────────────────────────────────────────────
    def blocklist_add(self, vidpid: str, description: str, severity: str = "HIGH") -> bool:
        print_header("Blocklist — Add Entry")
        vidpid, severity = self._checked(vidpid), severity.strip().upper()
        if not vidpid:
            return False
        if severity not in SEVERITIES:
            fail(f"Severity must be one of {', '.join(SEVERITIES)}")
            return False
        self._set_blocked(vidpid, description or "Custom block", severity)
        ok(f"On the list: {vidpid}  ({plain(description)}  [{severity}])")
        info("The list raises the risk of a device; --quarantine switches it off.")
        self.log.info(f"BLOCKLIST ADD: {vidpid} {plain(description)} {severity}")
        return True

    def _set_blocked(self, vidpid: str, description: str, severity: str) -> None:
        with self.db.tx() as conn:
            conn.execute("INSERT OR REPLACE INTO blocklist(vidpid,description,severity,source,added_at) VALUES(?,?,?,'user',?)", (vidpid, description, severity, stamp()))
        self.risk_eng.reload()

    def blocklist_remove(self, vidpid: str) -> bool:
        vidpid = self._checked(vidpid)
        if not vidpid:
            return False
        entry = self.risk_eng.blocklist().get(vidpid)
        if not entry:
            fail(f"{vidpid} is not on the blocklist.")
            return False
        self.db.execute("DELETE FROM blocklist WHERE vidpid = ? AND source = 'user'", (vidpid,))
        self.risk_eng.reload()
        if vidpid in self.risk_eng.blocklist():     # built-in or in a file: remembered, or it would be back
            self._set_blocked(vidpid, entry[0], "OFF")
        ok(f"Removed {vidpid} from the blocklist.")
        self.log.info(f"BLOCKLIST REMOVE: {vidpid}")
        return True

    def blocklist_show(self) -> None:
        print_header("USB Blocklist")
        own  = {r["vidpid"] for r in self.db.fetchall("SELECT vidpid FROM blocklist WHERE source = 'user'")}
        rows = sorted(self.risk_eng.blocklist().items(), key=lambda x: (SEVERITIES.index(x[1][1]), x[0]))
        section(f"Entries — {len(rows)} total")
        cprint(f"  {'VID:PID':<14}{'Severity':<12}{'Source':<10}{'Description'}", C.DIM)
        cprint("  " + "─" * 70, C.DIM)
        for vidpid, (description, severity) in rows:
            source = "user" if vidpid in own else "built-in" if BUILTIN_BLOCKLIST.get(vidpid) == (description, severity) else "file"
            print("  " + cell(vidpid, 14, C.CYAN) + cell(severity, 12, RISK_COLORS[severity]) + cell(source, 10, C.DIM) + color(plain(description), C.WHITE))
        print()

    # ── Quarantine ──
    def quarantine_add(self, vidpid: str, description: str = "", reason: str = "") -> bool:
        """With a way back: a quarantined keyboard cannot type any more."""
        vidpid = self._checked(vidpid)
        if not vidpid:
            return False
        for dev in self._devices() or []:
            if dev.vidpid() == vidpid:
                can = functions(dev)
                warn(f"Connected now: {plain(dev.description)}" + (" — an input device; if it is yours, you cannot type afterwards" if "input" in can else ""))
                description = description or dev.description
        if not self.quarantine.add(vidpid, description, reason):
            return False
        return keep_or_undo(lambda: self.quarantine.remove(vidpid))

    def quarantine_show(self) -> None:
        print_header("Quarantine — Active Entries")
        entries = self.quarantine.list_quarantined()
        if not entries:
            cprint("  No quarantined devices.", C.DIM)
        for vidpid, e in entries.items():
            print("  " + cell(vidpid, 14, C.CYAN) + cell(e.get("description", ""), 34, C.WHITE) + cell(e.get("added_at", ""), 22, C.DIM) + color(plain(e.get("reason", "")), C.DIM))

    # ── Forensics ──
    def forensic_device(self, vidpid: str) -> bool:
        print_header(f"Forensic Analysis — {plain(vidpid)}")
        vidpid  = self._checked(vidpid)
        devices = self._devices() if vidpid else None
        if devices is None:
            return False
        found = [d for d in devices if d.vidpid() == vidpid]
        if not found:
            fail(f"Device {vidpid} not found. Is it connected?")
            return False
        good = True
        for dev in found:
            dump = self.forensic.collect(dev)
            good = self.forensic.save(dump) is not None and good
            section(f"{plain(dev.description)} at port {dev.port}")
            info(f"Fingerprint : {dev.fingerprint}")
            for i in dev.interfaces:
                kind = USB_CLASS_MAP.get(i["bInterfaceClass"], "Unknown")
                cprint(f"    {i['name']}  class {i['bInterfaceClass']} ({kind})  driver {i['driver'] or 'none'}  {len(i['endpoints'])} endpoint(s)", C.DIM)
            for m in dump["not_collected"]:
                warn(f"not collected: {m}")
        return good

    # ── Export ──
    def _last_scan(self) -> Optional[Dict[str, Any]]:
        row = self.db.fetchone("SELECT * FROM scans ORDER BY id DESC LIMIT 1")
        if not row:
            fail("No scan data. Run --scan first.")
            return None
        last = dict(row)
        last["devices"] = json.loads(last.pop("raw_json") or "{}").get("devices", [])
        return last

    def _write(self, path: str, text: str) -> bool:
        out = Path(path).expanduser()
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8", errors="replace")
        except OSError as e:
            fail(f"Not exported: {e}")
            return False
        ok(f"Exported to: {out}")
        return True

    def export_last_scan(self, path: str) -> bool:
        last = self._last_scan()
        return bool(last) and self._write(path, json.dumps({"tool": f"ORisk {VERSION}", "exported_at": stamp(), "host": socket.gethostname(), "scan": last}, indent=2, ensure_ascii=False))

    def export_html(self, path: str) -> bool:
        last = self._last_scan()
        return bool(last) and self._write(path, scan_page(last, last["devices"], self.cfg["profile"]))

    # ── Test detection ────────────────────────────────────────────────────────
    def test_detection(self) -> None:
        print_header("Detection Method Tests")
        info(f"Platform : {platform.system()} {platform.release()}")
        info(f"Python   : {sys.version.split()[0]}")
        info(f"ORisk    : v{VERSION}")
        info(f"Root     : {'yes' if is_root() else 'no (limited functionality)'}")
        print()

        section("Test 1 — lsusb (fallback and forensic dump)")
        try:
            ok(f"lsusb works — {len(run(['lsusb']).splitlines())} devices, hubs included")
        except RuntimeError as e:
            warn(f"{e} — install usbutils: sudo apt install usbutils")

        section(f"Test 2 — {SYS_USB}")
        if SYS_USB.is_dir():
            ok("The kernel's list of USB devices is there")
        else:
            fail("not found: only lsusb is left, without interfaces")

        section("Test 3 — Devices")
        devices = self._devices() or []
        ok(f"{len(devices)} device(s) besides hubs")
        for dev in devices:
            print("  │    " + cell(dev.vidpid(), 11, C.CYAN) + cell(dev.description, 36, C.WHITE) + color(", ".join(sorted(functions(dev))) or "no known function", C.DIM))

        section("Test 4 — Kernel events")
        if PlugEvents().sock:
            ok("The monitor is told at once when something is plugged in")
        else:
            warn("Not available here: the monitor looks at intervals")

        section("Test 5 — Blocklist")
        known = self.risk_eng.blocklist()
        ok(f"{len(known)} entries")
        for dev in devices:
            if dev.vidpid() in known:
                cprint(f"  │  [!] MATCH: {dev.vidpid()} → {plain(known[dev.vidpid()][0])} ({known[dev.vidpid()][1]})", C.RED + C.BOLD)

        # Test 6: DB
        section("Test 6 — Database Connectivity")
        n = self.db.fetchone("SELECT COUNT(*) AS n FROM devices")
        ok(f"SQLite DB operational — {n['n']} known devices")
        info(f"DB path: {DB_FILE}")

        # Test 7: udev (quarantine support)
        section("Test 7 — udev / Quarantine Support")
        udev = shutil.which("udevadm", path=clean_env()["PATH"])
        if udev:
            ok(f"udevadm found: {udev}")
        else:
            warn("udevadm not found — quarantine feature will be unavailable")

        # Test 8: notify-send
        section("Test 8 — Desktop Notifications")
        ns = shutil.which("notify-send")
        if ns:
            ok(f"notify-send found: {ns}")
        else:
            warn("notify-send not found — desktop alerts disabled")

        print()
        hline()
        print()

    # ── Config wizard ─────────────────────────────────────────────────────────
    def config_wizard(self) -> None:
        print_header("Configuration Wizard")
        cfg = dict(self.cfg)

        print(color("  Press Enter to keep current value.\n", C.DIM))

        def ask(prompt: str, key: str) -> None:
            raw = input(color(f"  {prompt} [{cfg[key]}]: ", C.CYAN)).strip()
            if not raw:
                return
            value: Any = "" if raw == "-" else raw
            if isinstance(cfg[key], bool):
                value = {"true": True, "yes": True, "1": True, "false": False, "no": False, "0": False}.get(raw.lower(), raw)
            elif isinstance(cfg[key], int):
                value = int(raw) if raw.isdigit() else raw
            if fits(key, value):
                cfg[key] = value
            else:
                warn(f"{key} cannot be '{plain(raw)}', keeping '{cfg[key]}'")

        ask("Profile (workstation/server/kiosk)", "profile")
        ask("Monitor: also look every … seconds", "monitor_interval")
        ask("Desktop notifications (true/false)", "notify_desktop")
        ask("Alert sound (true/false)", "alert_sound")
        ask("Auto-quarantine CRITICAL devices (true/false)", "auto_quarantine")
        ask("Hook command on CRITICAL (- for none)", "hook_on_critical")
        ask("Hook command on HIGH (- for none)", "hook_on_high")
        if save_config(cfg):
            self.cfg.clear()
            self.cfg.update(cfg)
            self.risk_eng.reload()

    # ── Stats ─────────────────────────────────────────────────────────────────
    def show_stats(self) -> None:
        print_header("ORisk Statistics")

        total_devs = self.db.fetchone("SELECT COUNT(*) AS n FROM devices")
        total_scans= self.db.fetchone("SELECT COUNT(*) AS n FROM scans")
        total_evts = self.db.fetchone("SELECT COUNT(*) AS n FROM events")
        wl_count   = self.db.fetchone("SELECT COUNT(*) AS n FROM whitelist")
        top_risk   = self.db.fetchall(
            "SELECT vidpid,description,risk_level,risk_score FROM devices "
            "ORDER BY risk_score DESC LIMIT 5"
        )
        last_scan  = self.db.fetchone(
            "SELECT timestamp,total,critical,high FROM scans ORDER BY id DESC LIMIT 1"
        )

        section("Database Summary")
        stats = [
            ("Known Devices",    total_devs["n"]  if total_devs  else 0, C.CYAN),
            ("Total Scans",      total_scans["n"] if total_scans else 0, C.WHITE),
            ("Total Events",     total_evts["n"]  if total_evts  else 0, C.WHITE),
            ("Whitelisted",      wl_count["n"]    if wl_count    else 0, C.CYAN),
            ("Blocklist Entries",len(self.risk_eng.blocklist()), C.RED),
        ]
        for label, val, clr in stats:
            print("    " + cell(label + ":", 22, C.DIM) + color(str(val), clr))

        if last_scan:
            section("Last Scan")
            print(f"    {color('Time     :', C.DIM)} {color(last_scan['timestamp'][:19], C.WHITE)}")
            print(f"    {color('Total    :', C.DIM)} {color(str(last_scan['total']), C.WHITE)}")
            print(f"    {color('Critical :', C.DIM)} {color(str(last_scan['critical']), C.RED)}")
            print(f"    {color('High     :', C.DIM)} {color(str(last_scan['high']), C.ORANGE)}")

        if top_risk:
            section("Highest Risk Devices (ever seen)")
            for r in top_risk:
                print("    " + risk_badge(r["risk_level"] or "UNKNOWN") + "  " + cell(r["vidpid"], 12, C.CYAN) + color(plain(r["description"] or ""), C.WHITE))
        print()
