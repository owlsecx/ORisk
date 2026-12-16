from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import List, Tuple
import json
import os
import platform
import pwd
import re
import shutil
import socket
import subprocess
import sys
import time

from .colour_design_system import C, color, cprint, hline
from .config import load_config, save_config
from .constants import AUTHOR, DB_FILE, EXPORT_DIR, VERSION, WEBSITE
from .database import Database
from .device_map import USB_CLASS_MAP
from .display import DisplayEngine
from .forensics import ForensicDump
from .hooks import run_hook
from .logging_setup import elapsed, setup_logging, stamp
from .models import RiskResult, USBDevice
from .notifications import notify_desktop, notify_sound
from .privilege import is_root
from .quarantine import QuarantineManager
from .risk_display import RISK_COLORS, alert, fail, info, ok, print_header, risk_badge, section, warn
from .risk_engine import RiskEngine
from .scanner import USBScanner
from .threat_intel import BUILTIN_BLOCKLIST

# ═══════════════════════════════════════════════════════════════
# Guardian — core orchestrator
# ═══════════════════════════════════════════════════════════════


class ORiskGuardian:

    def __init__(self, verbose: bool = False, profile: str = ""):
        self.verbose  = verbose
        self.log      = setup_logging(verbose)
        self.db       = Database(DB_FILE)
        self.cfg      = load_config()
        self.scanner  = USBScanner(self.log)
        self.risk_eng = RiskEngine(self.db, self.cfg, self.log)
        self.display  = DisplayEngine()
        self.forensic = ForensicDump()
        self.quarantine = QuarantineManager()

        if profile:
            self.cfg["profile"] = profile

        # Seed blocklist from DB (in case user added custom entries)
        self._init_db_blocklist()

    # ── Init / Seed ───────────────────────────────────────────────────────────
    def _init_db_blocklist(self) -> None:
        with self.db.tx() as conn:
            for vidpid, (desc, sev) in BUILTIN_BLOCKLIST.items():
                conn.execute(
                    "INSERT OR IGNORE INTO blocklist(vidpid,description,severity,source,added_at) "
                    "VALUES(?,?,?,'builtin',?)",
                    (vidpid, desc, sev, stamp()),
                )

    # ── Whitelist helpers ────────────────────────────────────────────────────
    def _get_whitelist(self) -> dict:
        rows = self.db.fetchall("SELECT vidpid, label, added_at, notes FROM whitelist")
        return {r["vidpid"]: dict(r) for r in rows}

    def whitelist_add(self, vidpid: str, label: str = "", notes: str = "") -> None:
        print_header("Whitelist — Add Device")
        vidpid = vidpid.strip().upper()
        if not re.match(r"^[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}$", vidpid):
            fail(f"Invalid format: {vidpid}  (expected XXXX:XXXX)")
            return
        user = pwd.getpwuid(os.getuid()).pw_name
        with self.db.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO whitelist(vidpid,label,added_at,added_by,notes) VALUES(?,?,?,?,?)",
                (vidpid, label or "user-trusted", stamp(), user, notes),
            )
        section("Added to Whitelist")
        print(f"    {color('[✔] VID:PID :', C.GREEN + C.BOLD)} {color(vidpid, C.CYAN)}")
        print(f"    {color('Label      :', C.CYAN)} {color(label or 'user-trusted', C.WHITE)}")
        if notes:
            print(f"    {color('Notes      :', C.CYAN)} {color(notes, C.DIM)}")
        print(f"    {color('Added at   :', C.CYAN)} {color(stamp(), C.DIM)}")
        print()
        self.log.info(f"WHITELIST ADD: {vidpid} label={label!r}")

    def whitelist_remove(self, vidpid: str) -> None:
        print_header("Whitelist — Remove Device")
        vidpid = vidpid.strip().upper()
        r = self.db.fetchone("SELECT * FROM whitelist WHERE vidpid=?", (vidpid,))
        if not r:
            fail(f"{vidpid} not found in whitelist.")
            return
        self.db.execute("DELETE FROM whitelist WHERE vidpid=?", (vidpid,))
        ok(f"Removed {vidpid} from whitelist.")
        self.log.info(f"WHITELIST REMOVE: {vidpid}")
        print()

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
            label_s    = f"{(r['label'] or '')[:24]:<26}"
            added_by_s = f"{(r['added_by'] or '')[:12]:<14}"
            added_at_s = f"{(r['added_at'] or '')[:19]:<22}"
            print(
                f"  {color(vidpid_s, C.CYAN)}"
                f"{color(label_s, C.WHITE)}"
                f"{color(added_by_s, C.DIM)}"
                f"{color(added_at_s, C.DIM)}"
                f"{color((r['notes'] or '')[:30], C.DIM)}"
            )
        print()

    # ── Scan ─────────────────────────────────────────────────────────────────
    def scan(self, export_path: str = "") -> List[Tuple[USBDevice, RiskResult]]:
        print_header("USB Device Scan")
        info(f"Platform : {platform.system()} {platform.release()}")
        info(f"Time     : {stamp()}")
        info(f"Profile  : {self.cfg.get('profile','workstation')}")
        print()

        t0 = time.monotonic()
        devices = self.scanner.scan()
        whitelist = self._get_whitelist()

        if not devices:
            fail("No USB devices detected.")
            print()
            warn("Troubleshooting tips:")
            for tip in [
                "Connect a USB device (flash drive, keyboard, etc.)",
                "Verify with: lsusb",
                "Run with root: sudo orisk --scan",
                "Test detection: sudo orisk --test",
            ]:
                cprint(f"  │  • {tip}", C.WHITE)
            print()
            return []

        ok(f"Found {len(devices)} USB device(s)")

        results: List[Tuple[USBDevice, RiskResult]] = []
        counters = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "TRUSTED": 0}
        scan_devices_json = []

        for i, device in enumerate(devices, 1):
            risk = self.risk_eng.analyze(device, whitelist)
            counters[risk.level] = counters.get(risk.level, 0) + 1

            self.display.device_card(device, risk, i)
            results.append((device, risk))

            # DB upsert
            existing = self.db.fetchone(
                "SELECT first_seen, seen_count FROM devices WHERE fingerprint=?",
                (device.fingerprint,)
            )
            with self.db.tx() as conn:
                if existing:
                    conn.execute(
                        "UPDATE devices SET last_seen=?, seen_count=seen_count+1, "
                        "risk_level=?, risk_score=?, raw_json=? WHERE fingerprint=?",
                        (stamp(), risk.level, risk.score,
                         json.dumps({**device.to_dict(), **risk.to_dict()}, default=str),
                         device.fingerprint),
                    )
                else:
                    conn.execute(
                        "INSERT INTO devices(fingerprint,vidpid,description,manufacturer,"
                        "serial,first_seen,last_seen,seen_count,risk_level,risk_score,raw_json) "
                        "VALUES(?,?,?,?,?,?,?,1,?,?,?)",
                        (device.fingerprint, device.vidpid(), device.description,
                         device.manufacturer, device.serial, stamp(), stamp(),
                         risk.level, risk.score,
                         json.dumps({**device.to_dict(), **risk.to_dict()}, default=str)),
                    )

            scan_devices_json.append({
                "vid": device.vid, "pid": device.pid,
                "vidpid": device.vidpid(),
                "description": device.description,
                "manufacturer": device.manufacturer,
                "serial": device.serial,
                "fingerprint": device.fingerprint,
                "risk_level": risk.level, "risk_score": risk.score,
                "reasons": risk.reasons, "mitigations": risk.mitigations,
            })

            # Alert hooks
            if risk.level == "CRITICAL":
                hook = self.cfg.get("hook_on_critical", "")
                if hook:
                    run_hook(hook, device, risk)
                if self.cfg.get("notify_desktop"):
                    notify_desktop(
                        f"CRITICAL USB Threat: {device.description}",
                        f"VID:PID {device.vidpid()} — Score {risk.score}/100",
                        "critical",
                    )
                if self.cfg.get("alert_sound"):
                    notify_sound()
                if self.cfg.get("auto_quarantine") and is_root():
                    self.quarantine.add(
                        device.vidpid(), device.description, "auto-quarantine:CRITICAL"
                    )
            elif risk.level == "HIGH":
                hook = self.cfg.get("hook_on_high", "")
                if hook:
                    run_hook(hook, device, risk)
                if self.cfg.get("notify_desktop"):
                    notify_desktop(
                        f"HIGH USB Risk: {device.description}",
                        f"VID:PID {device.vidpid()} — Score {risk.score}/100",
                        "normal",
                    )

        dur = elapsed(t0)
        self.display.scan_summary(
            len(devices),
            counters["CRITICAL"], counters["HIGH"],
            counters["MEDIUM"],   counters["LOW"],
            counters.get("TRUSTED", 0), dur,
        )

        if counters["CRITICAL"]:
            alert(f"{counters['CRITICAL']} CRITICAL device(s) — immediate action required!", "HIGH")
        elif counters["HIGH"]:
            alert(f"{counters['HIGH']} HIGH risk device(s) — review required.", "MED")

        # Save scan record
        with self.db.tx() as conn:
            conn.execute(
                "INSERT INTO scans(timestamp,duration_s,total,critical,high,medium,low,trusted,raw_json) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (stamp(), time.monotonic() - t0,
                 len(devices), counters["CRITICAL"], counters["HIGH"],
                 counters["MEDIUM"], counters["LOW"], counters.get("TRUSTED", 0),
                 json.dumps({"devices": scan_devices_json}, default=str)),
            )

        if export_path:
            self.export_json({"timestamp": stamp(), "devices": scan_devices_json}, export_path)

        hline()
        print()
        return results

    # ── Monitor ──────────────────────────────────────────────────────────────
    def monitor(self, interval: int = 10) -> None:
        print_header("Real-Time USB Monitor")
        info(f"Polling every {interval}s — Ctrl+C to stop")
        info(f"Platform : {platform.system()} {platform.release()}")
        print()
        hline()

        last_ids:  set = set()
        scan_count: int = 0
        whitelist = self._get_whitelist()

        # Refresh whitelist every N scans
        WL_REFRESH = 30

        def _scan_tick() -> None:
            nonlocal last_ids, scan_count, whitelist
            if scan_count % WL_REFRESH == 0:
                whitelist = self._get_whitelist()

            devices = self.scanner.scan()
            cur_ids = {d.uid() for d in devices}
            new_ids     = cur_ids - last_ids
            removed_ids = last_ids - cur_ids
            ts = datetime.now().strftime("%H:%M:%S")

            if new_ids or removed_ids or scan_count == 0:
                for dev in devices:
                    if dev.uid() in new_ids:
                        risk  = self.risk_eng.analyze(dev, whitelist)
                        badge = risk_badge(risk.level)
                        print(
                            f"\n  {color(f'[{ts}]', C.CYAN)} "
                            f"{color('CONNECTED', C.GREEN + C.BOLD)}  "
                            f"{badge}  {color(dev.description, C.WHITE + C.BOLD)}"
                        )
                        print(
                            f"    {color('VID:PID :', C.DIM)} {color(dev.vidpid(), C.CYAN)}  "
                            f"{color('Score:', C.DIM)} "
                            f"{color(str(risk.score)+'/100', RISK_COLORS.get(risk.level,C.WHITE))}"
                        )
                        if risk.reasons:
                            for r in risk.reasons[:4]:
                                cprint(f"    • {r}", C.DIM)

                        if risk.level in ("CRITICAL", "HIGH"):
                            print()
                            alert(
                                f"Threat detected: {dev.description} — {risk.level}",
                                "HIGH" if risk.level == "CRITICAL" else "MED",
                            )
                            if self.cfg.get("notify_desktop"):
                                notify_desktop(
                                    f"USB Threat [{risk.level}]: {dev.description}",
                                    f"VID:PID {dev.vidpid()} — Score {risk.score}/100",
                                    "critical",
                                )
                            if self.cfg.get("alert_sound"):
                                notify_sound()
                            hook = self.cfg.get(
                                "hook_on_critical" if risk.level == "CRITICAL" else "hook_on_high", ""
                            )
                            if hook:
                                run_hook(hook, dev, risk)
                            if self.cfg.get("auto_quarantine") and is_root():
                                self.quarantine.add(
                                    dev.vidpid(), dev.description, f"auto-quarantine:{risk.level}"
                                )

                        # Log to DB
                        with self.db.tx() as conn:
                            conn.execute(
                                "INSERT INTO events(timestamp,event_type,fingerprint,vidpid,"
                                "description,risk_level,risk_score,raw_json) VALUES(?,?,?,?,?,?,?,?)",
                                (stamp(), "connected", dev.fingerprint, dev.vidpid(),
                                 dev.description, risk.level, risk.score,
                                 json.dumps({**dev.to_dict(), **risk.to_dict()}, default=str)),
                            )

                for uid in removed_ids:
                    print(
                        f"\n  {color(f'[{ts}]', C.CYAN)} "
                        f"{color('REMOVED', C.YELLOW + C.BOLD)}  "
                        f"{color(uid, C.DIM)}"
                    )
                    with self.db.tx() as conn:
                        conn.execute(
                            "INSERT INTO events(timestamp,event_type,vidpid,description) "
                            "VALUES(?,'removed',?,?)",
                            (stamp(), uid, uid),
                        )

                if scan_count == 0 and not new_ids:
                    if devices:
                        print(
                            f"  {color(f'[{ts}]', C.CYAN)} "
                            f"{color(str(len(devices))+' device(s) already connected', C.DIM)}"
                        )
                        for dev in devices:
                            risk = self.risk_eng.analyze(dev, whitelist)
                            print(f"    {risk_badge(risk.level)}  {color(dev.description, C.WHITE)}")
                    else:
                        print(
                            f"  {color(f'[{ts}]', C.CYAN)} "
                            f"{color('No USB devices connected', C.DIM)}"
                        )

                last_ids = cur_ids
            else:
                sys.stdout.write(
                    f"\r  {color('[⟳]', C.DIM)} "
                    f"Scanning...  {color(datetime.now().strftime('%H:%M:%S'), C.DIM)}  "
                    f"{color(str(len(devices))+' device(s)', C.DIM)}          "
                )
                sys.stdout.flush()

            scan_count += 1

        try:
            while True:
                _scan_tick()
                time.sleep(interval)
        except KeyboardInterrupt:
            print()
            print()
            hline()
            ok("Monitoring stopped.")
            print()

    # ── History ──────────────────────────────────────────────────────────────
    def show_history(self, limit: int = 20) -> None:
        print_header("Scan & Event History")

        scans = self.db.fetchall(
            "SELECT timestamp,total,critical,high,medium,low,trusted,duration_s "
            "FROM scans ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        events = self.db.fetchall(
            "SELECT timestamp,event_type,vidpid,description,risk_level,risk_score "
            "FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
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
                dur = f"{s['duration_s']:.1f}s" if s['duration_s'] else "—"
                print(
                    f"    {color(s['timestamp'][:19], C.WHITE):<22}"
                    f"{color(str(s['total']), C.CYAN):<8}"
                    f"{color(str(s['critical']), C.RED   if s['critical'] else C.DIM):<7}"
                    f"{color(str(s['high']),     C.ORANGE if s['high']     else C.DIM):<7}"
                    f"{color(str(s['medium']),   C.YELLOW if s['medium']   else C.DIM):<7}"
                    f"{color(str(s['low']),       C.GREEN):<7}"
                    f"{color(dur, C.DIM)}"
                )

        if events:
            section(f"Connect/Remove Events — {len(events)} shown")
            hdr = color(
                f"    {'Timestamp':<22}{'Event':<12}{'VID:PID':<14}"
                f"{'Description':<28}{'Risk'}", C.DIM
            )
            print(hdr)
            cprint("  " + "─" * 78, C.DIM)
            for ev in events:
                evt = ev["event_type"] or ""
                ec  = color("CONNECTED", C.GREEN)  if evt == "connected" else \
                      color("REMOVED",   C.YELLOW) if evt == "removed"  else \
                      color(evt[:10].upper(), C.DIM)
                rl_badge = risk_badge(ev["risk_level"]) if ev["risk_level"] else color("[  —  ]", C.DIM)
                desc = (ev["description"] or "")[:25]
                vp   = (ev["vidpid"] or "")[:13]
                print(
                    f"    {color(ev['timestamp'][:19], C.WHITE):<22}"
                    f"{ec:<20}"
                    f"{color(vp, C.CYAN):<14}"
                    f"{color(desc, C.WHITE):<28}"
                    f"{rl_badge}"
                )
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
            badge = risk_badge(r["risk_level"] or "UNKNOWN")
            print(
                f"  {badge}  "
                f"{color(r['vidpid'], C.CYAN):<16}"
                f"{color((r['description'] or '')[:28], C.WHITE):<30}"
                f"{color('×'+str(r['seen_count']), C.DIM):<8}"
                f"{color((r['last_seen'] or '')[:10], C.DIM)}"
            )
        print()

    # ── Blocklist management ──────────────────────────────────────────────────
    def blocklist_add(self, vidpid: str, description: str, severity: str = "HIGH") -> None:
        print_header("Blocklist — Add Entry")
        vidpid = vidpid.strip().upper()
        severity = severity.upper()
        if not re.match(r"^[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}$", vidpid):
            fail(f"Invalid format: {vidpid}"); return
        if severity not in ("LOW","MEDIUM","HIGH","CRITICAL"):
            warn(f"Unknown severity '{severity}', defaulting to HIGH.")
            severity = "HIGH"
        with self.db.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO blocklist(vidpid,description,severity,source,added_at) "
                "VALUES(?,?,?,'user',?)",
                (vidpid, description, severity, stamp()),
            )
        ok(f"Blocked: {vidpid}  ({description}  [{severity}])")
        self.log.info(f"BLOCKLIST ADD: {vidpid} {description} {severity}")
        print()

    def blocklist_show(self, source_filter: str = "") -> None:
        print_header("USB Blocklist")
        q = "SELECT vidpid,description,severity,source,added_at FROM blocklist"
        params: tuple = ()
        if source_filter:
            q += " WHERE source=?"
            params = (source_filter,)
        q += " ORDER BY severity DESC, vidpid"
        rows = self.db.fetchall(q, params)
        if not rows:
            cprint("  [✘] Blocklist is empty.", C.DIM)
            print()
            return
        section(f"Entries — {len(rows)} total")
        cprint(f"  {'VID:PID':<14}{'Severity':<12}{'Source':<10}{'Description'}", C.DIM)
        cprint("  " + "─" * 70, C.DIM)
        for r in rows:
            sev_col  = RISK_COLORS.get(r["severity"], C.WHITE)
            vidpid_s = f"{r['vidpid']:<14}"
            sev_s    = f"{r['severity']:<12}"
            source_s = f"{(r['source'] or '')[:9]:<10}"
            print(
                f"  {color(vidpid_s, C.CYAN)}"
                f"{color(sev_s, sev_col)}"
                f"{color(source_s, C.DIM)}"
                f"{color(r['description'] or '', C.WHITE)}"
            )
        print()

    # ── Forensics ─────────────────────────────────────────────────────────────
    def forensic_device(self, vidpid: str) -> None:
        print_header(f"Forensic Analysis — {vidpid}")
        devices = self.scanner.scan()
        target = [d for d in devices if d.vidpid().upper() == vidpid.upper()]
        if not target:
            fail(f"Device {vidpid} not found. Is it connected?")
            return
        dev   = target[0]
        dump  = self.forensic.collect(dev)
        path  = self.forensic.save(dump)
        section("Forensic Summary")
        info(f"Fingerprint : {dev.fingerprint}")
        info(f"Saved to    : {path}")
        info(f"Interfaces  : {len(dev.interfaces)}")
        if dev.interfaces:
            for iface in dev.interfaces:
                cls  = iface.get("bInterfaceClass", "?")
                name = USB_CLASS_MAP.get(cls.lower(), "Unknown")
                cprint(f"    {iface['name']}  Class={cls} ({name})", C.DIM)
        print()

    # ── Export ────────────────────────────────────────────────────────────────
    def export_json(self, data: dict, path: str) -> None:
        try:
            out = Path(path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(data, indent=2, default=str))
            ok(f"Exported JSON to: {out}")
        except Exception as e:
            fail(f"JSON export failed: {e}")

    def export_html(self, path: str = "") -> None:
        print_header("HTML Report Export")
        scans = self.db.fetchall(
            "SELECT timestamp, total, critical, high, medium, low, trusted, raw_json "
            "FROM scans ORDER BY timestamp DESC LIMIT 1"
        )
        if not scans:
            fail("No scan data. Run --scan first."); return

        last = scans[0]
        ts   = last["timestamp"]
        data = json.loads(last["raw_json"] or "{}")
        devs = data.get("devices", [])

        out = Path(path) if path else (
            EXPORT_DIR / f"orisk_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        )
        out.parent.mkdir(parents=True, exist_ok=True)

        RISK_CSS = {
            "CRITICAL": "border-left:4px solid #ef4444;background:#1f1212",
            "HIGH":     "border-left:4px solid #f97316;background:#1f1710",
            "MEDIUM":   "border-left:4px solid #eab308;background:#1a1a0a",
            "LOW":      "border-left:4px solid #22c55e;background:#0d1a0d",
            "TRUSTED":  "border-left:4px solid #06b6d4;background:#0a1520",
        }
        RISK_BADGE = {
            "CRITICAL": "#ef4444",
            "HIGH":     "#f97316",
            "MEDIUM":   "#eab308",
            "LOW":      "#22c55e",
            "TRUSTED":  "#06b6d4",
        }

        def device_html(d: dict) -> str:
            level  = d.get("risk_level", "LOW")
            score  = d.get("risk_score", 0)
            pct    = score
            badge_col = RISK_BADGE.get(level, "#fff")
            card_css  = RISK_CSS.get(level, "")
            reasons   = "".join(
                f"<li>{r}</li>" for r in d.get("reasons", [])
            )
            mits = "".join(
                f"<li>{m}</li>" for m in d.get("mitigations", [])
            )
            return f"""
            <div class="device-card" style="{card_css}">
              <div class="device-header">
                <span class="device-name">{d.get('description','USB Device')}</span>
                <span class="badge" style="background:{badge_col}">{level}</span>
              </div>
              <div class="device-meta">
                <span>VID:PID: <b>{d.get('vidpid','?')}</b></span>
                <span>Manufacturer: <b>{d.get('manufacturer','Unknown')}</b></span>
                <span>Serial: <b>{d.get('serial','N/A')}</b></span>
                <span>Fingerprint: <code>{d.get('fingerprint','—')}</code></span>
              </div>
              <div class="risk-bar-wrap">
                <div class="risk-label">Risk Score: {score}/100</div>
                <div class="risk-bar-bg">
                  <div class="risk-bar-fill" style="width:{pct}%;background:{badge_col}"></div>
                </div>
              </div>
              <ul class="reasons">{reasons}</ul>
              {f'<ul class="mits">{mits}</ul>' if mits else ''}
            </div>"""

        devices_html = "\n".join(device_html(d) for d in devs)

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ORisk USB Guardian Report — {ts}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0d0d0d;color:#e2e8f0;padding:2rem}}
  h1{{font-size:2rem;color:#06b6d4;margin-bottom:.5rem}}
  .subtitle{{color:#64748b;margin-bottom:2rem}}
  .summary-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:1rem;margin-bottom:2rem}}
  .stat-card{{background:#1e293b;border-radius:.5rem;padding:1rem;text-align:center}}
  .stat-card .val{{font-size:2rem;font-weight:700}}
  .stat-card .lbl{{font-size:.75rem;color:#64748b;text-transform:uppercase}}
  .device-card{{border-radius:.5rem;padding:1.2rem;margin-bottom:1rem}}
  .device-header{{display:flex;justify-content:space-between;align-items:center;margin-bottom:.75rem}}
  .device-name{{font-size:1.1rem;font-weight:600}}
  .badge{{padding:.25rem .75rem;border-radius:999px;font-size:.75rem;font-weight:700;color:#fff}}
  .device-meta{{display:flex;flex-wrap:wrap;gap:1rem;font-size:.85rem;color:#94a3b8;margin-bottom:.75rem}}
  .device-meta b{{color:#e2e8f0}}
  .device-meta code{{background:#1e293b;padding:.1rem .4rem;border-radius:.25rem;font-size:.75rem}}
  .risk-bar-wrap{{margin-bottom:.75rem}}
  .risk-label{{font-size:.8rem;color:#94a3b8;margin-bottom:.3rem}}
  .risk-bar-bg{{background:#1e293b;border-radius:999px;height:8px}}
  .risk-bar-fill{{height:8px;border-radius:999px;transition:width .3s}}
  .reasons,.mits{{font-size:.85rem;padding-left:1.25rem;color:#94a3b8;margin-top:.25rem}}
  .reasons li{{color:#fca5a5}}
  .mits li{{color:#6ee7b7}}
  footer{{margin-top:3rem;font-size:.8rem;color:#334155;text-align:center}}
</style>
</head>
<body>
<h1>ORisk USB Guardian</h1>
<div class="subtitle">Report generated: {ts} | Profile: {self.cfg.get('profile','workstation')} | Host: {socket.gethostname()}</div>
<div class="summary-grid">
  <div class="stat-card"><div class="val" style="color:#e2e8f0">{last['total']}</div><div class="lbl">Total</div></div>
  <div class="stat-card"><div class="val" style="color:#ef4444">{last['critical']}</div><div class="lbl">Critical</div></div>
  <div class="stat-card"><div class="val" style="color:#f97316">{last['high']}</div><div class="lbl">High</div></div>
  <div class="stat-card"><div class="val" style="color:#eab308">{last['medium']}</div><div class="lbl">Medium</div></div>
  <div class="stat-card"><div class="val" style="color:#22c55e">{last['low']}</div><div class="lbl">Low</div></div>
  <div class="stat-card"><div class="val" style="color:#06b6d4">{last['trusted']}</div><div class="lbl">Trusted</div></div>
</div>
<section>{devices_html}</section>
<footer>ORisk v{VERSION} — {AUTHOR} — {WEBSITE}</footer>
</body>
</html>"""

        out.write_text(html, encoding="utf-8")
        ok(f"HTML report saved: {out}")
        print()

    def export_last_scan(self, path: str) -> None:
        print_header("Export Last Scan")
        row = self.db.fetchone(
            "SELECT raw_json, timestamp FROM scans ORDER BY timestamp DESC LIMIT 1"
        )
        if not row:
            fail("No scan data. Run --scan first."); return
        data = json.loads(row["raw_json"] or "{}")
        data["exported_at"] = stamp()
        data["scan_timestamp"] = row["timestamp"]
        self.export_json(data, path)
        print()

    # ── Test detection ────────────────────────────────────────────────────────
    def test_detection(self) -> None:
        print_header("Detection Method Tests")
        info(f"Platform : {platform.system()} {platform.release()}")
        info(f"Python   : {sys.version.split()[0]}")
        info(f"ORisk    : v{VERSION}")
        info(f"Root     : {'yes' if is_root() else 'no (limited functionality)'}")
        print()

        # Test 1: lsusb
        section("Test 1 — lsusb availability")
        try:
            r = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=5)
            lines = r.stdout.splitlines()
            ok(f"lsusb available — {len(lines)} lines output")
            for line in lines[:6]:
                cprint(f"  │    {line}", C.DIM)
            if len(lines) > 6:
                cprint(f"  │    ... and {len(lines)-6} more", C.DIM)
        except FileNotFoundError:
            fail("lsusb not found — install usbutils: sudo apt install usbutils")
        except Exception as e:
            fail(f"lsusb error: {e}")

        # Test 2: sysfs
        section("Test 2 — /sys/bus/usb/devices")
        sys_path = Path("/sys/bus/usb/devices")
        if sys_path.exists():
            items = list(sys_path.iterdir())
            ok(f"Path exists — {len(items)} entries")
            for item in sorted(items)[:8]:
                cprint(f"  │    {item.name}", C.DIM)
        else:
            fail("/sys/bus/usb/devices not found (non-Linux system?)")

        # Test 3: device detection
        section("Test 3 — Real Device Detection")
        devices = self.scanner.scan()
        ok(f"{len(devices)} real device(s) found")
        for dev in devices:
            print(
                f"  │    {color(dev.description, C.WHITE)}"
                f"  {color(dev.vidpid(), C.CYAN)}"
                f"  {color('['+dev.detection_method+']', C.DIM)}"
            )

        # Test 4: count
        section("Test 4 — Quick USB Count")
        count = self.scanner.count_nonhub()
        ok(f"Connected (non-hub): {count}")

        # Test 5: blocklist
        section("Test 5 — Blocklist Check")
        whitelist = self._get_whitelist()
        for dev in devices:
            vp = dev.vidpid().upper()
            if vp in self.risk_eng._blocklist:
                desc, sev = self.risk_eng._blocklist[vp]
                cprint(f"  │  [!] MATCH: {vp} → {desc} ({sev})", C.RED + C.BOLD)
        bl_count = self.db.fetchone("SELECT COUNT(*) AS n FROM blocklist")
        cprint(f"  │  Total blocklist entries: {bl_count['n'] if bl_count else '?'}", C.DIM)

        # Test 6: DB
        section("Test 6 — Database Connectivity")
        try:
            n = self.db.fetchone("SELECT COUNT(*) AS n FROM devices")
            ok(f"SQLite DB operational — {n['n']} known devices")
            info(f"DB path: {DB_FILE}")
        except Exception as e:
            fail(f"DB error: {e}")

        # Test 7: udev (quarantine support)
        section("Test 7 — udev / Quarantine Support")
        udev = shutil.which("udevadm")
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

        def ask(prompt: str, key: str, cast=str) -> None:
            cur = cfg.get(key, "")
            raw = input(color(f"  {prompt} [{cur}]: ", C.CYAN)).strip()
            if raw:
                try:
                    cfg[key] = cast(raw)
                except Exception:
                    warn(f"Invalid value for {key}, keeping '{cur}'")

        ask("Profile (workstation/server/kiosk)", "profile")
        ask("Monitor polling interval (seconds)", "monitor_interval", int)
        ask("Desktop notifications (true/false)", "notify_desktop",
            lambda x: x.lower() in ("true","1","yes"))
        ask("Alert sound (true/false)", "alert_sound",
            lambda x: x.lower() in ("true","1","yes"))
        ask("Auto-quarantine CRITICAL devices (true/false)", "auto_quarantine",
            lambda x: x.lower() in ("true","1","yes"))
        ask("Hook command on CRITICAL (or leave blank)", "hook_on_critical")
        ask("Hook command on HIGH (or leave blank)", "hook_on_high")
        ask("Log level (DEBUG/INFO/WARNING)", "log_level")

        save_config(cfg)
        self.cfg = cfg
        print()

    # ── Stats ─────────────────────────────────────────────────────────────────
    def show_stats(self) -> None:
        print_header("ORisk Statistics")

        total_devs = self.db.fetchone("SELECT COUNT(*) AS n FROM devices")
        total_scans= self.db.fetchone("SELECT COUNT(*) AS n FROM scans")
        total_evts = self.db.fetchone("SELECT COUNT(*) AS n FROM events")
        wl_count   = self.db.fetchone("SELECT COUNT(*) AS n FROM whitelist")
        bl_count   = self.db.fetchone("SELECT COUNT(*) AS n FROM blocklist")
        top_risk   = self.db.fetchall(
            "SELECT vidpid,description,risk_level,risk_score FROM devices "
            "ORDER BY risk_score DESC LIMIT 5"
        )
        last_scan  = self.db.fetchone(
            "SELECT timestamp,total,critical,high FROM scans ORDER BY timestamp DESC LIMIT 1"
        )

        section("Database Summary")
        stats = [
            ("Known Devices",    total_devs["n"]  if total_devs  else 0, C.CYAN),
            ("Total Scans",      total_scans["n"] if total_scans else 0, C.WHITE),
            ("Total Events",     total_evts["n"]  if total_evts  else 0, C.WHITE),
            ("Whitelisted",      wl_count["n"]    if wl_count    else 0, C.CYAN),
            ("Blocklist Entries",bl_count["n"]    if bl_count    else 0, C.RED),
        ]
        for label, val, clr in stats:
            print(f"    {color(label+':', C.DIM):<30} {color(str(val), clr)}")

        if last_scan:
            section("Last Scan")
            print(f"    {color('Time     :', C.DIM)} {color(last_scan['timestamp'][:19], C.WHITE)}")
            print(f"    {color('Total    :', C.DIM)} {color(str(last_scan['total']), C.WHITE)}")
            print(f"    {color('Critical :', C.DIM)} {color(str(last_scan['critical']), C.RED)}")
            print(f"    {color('High     :', C.DIM)} {color(str(last_scan['high']), C.ORANGE)}")

        if top_risk:
            section("Highest Risk Devices (ever seen)")
            for r in top_risk:
                badge = risk_badge(r["risk_level"] or "UNKNOWN")
                print(
                    f"    {badge}  "
                    f"{color(r['vidpid'], C.CYAN):<16}"
                    f"{color(r['description'] or '', C.WHITE)}"
                )
        print()
