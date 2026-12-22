<h1 align="center">🦉 ORisk</h1>

<p align="center"><b>USB Guardian — Professional Edition</b><br/>
Scan · Monitor · Analyze · Whitelist · Quarantine · Forensics · Export</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-USB%20Security-0a0a0a?style=flat-square&labelColor=b30000" alt="Category USB Security"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ORisk/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use ORisk only on systems you own or are authorised to protect. Quarantine blocks devices via udev rules — review before enabling. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard-library core; PyYAML and dbus are optional.

ORisk ("USB Guardian") is a USB **threat-protection and forensics** tool for
Linux. It performs **deep device analysis** — BadUSB / HID emulation, spoofed
VID:PID, suspicious manufacturers and device-class red flags — and scores each
device's risk. It can **monitor** in real time (inotify with a polling fallback),
**quarantine** a device by writing a udev block rule (with auto-undo), take a
**forensic dump** (device tree, interfaces, endpoints), and keep a full **audit
log** with SHA-256 device fingerprints in a persistent **SQLite** database. It
ships a local **threat-intelligence feed** with a built-in blocklist, sends
desktop **notifications** (libnotify / dbus), runs configurable **alert hooks**,
supports **multi-profile** operation (server / workstation / kiosk), and exports
**HTML + JSON** reports. Full **CLI** plus an interactive **TUI** menu.

## 💭 Why I built this

USB is still one of the easiest physical attack surfaces: a "keyboard" that types
a payload, a flash drive that enumerates as a network adapter to hijack DNS, a
cable with spoofed IDs. Most desktops happily trust all of it. I wanted one
offline guardian that fingerprints every device, scores the BadUSB/HID red flags,
can block a rogue device with a udev rule on the spot, and keeps a tamper-evident
SQLite audit trail — with notifications and hooks so it works headless on a server
as well as on a workstation.

## ✨ Features

- **Deep analysis** — BadUSB, HID emulation, spoofed VID:PID, suspicious vendors, class red flags
- **Risk dashboard** — colour-coded per-device score
- **Real-time monitoring** (inotify, polling fallback)
- **Quarantine** via udev rules with auto-undo
- **Forensic dump** — device tree, interfaces, endpoints
- **SQLite** audit log with SHA-256 device fingerprints
- **Threat-intel feed** (local YAML + built-in blocklist); whitelist / blocklist management
- Desktop **notifications** and configurable **alert hooks**
- **Multi-profile** (server / workstation / kiosk); **HTML + JSON** export
- Full **CLI** + interactive **TUI** menu

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only
- Optional (`pip install .[full]`): `PyYAML`, `dbus-python`
- System tools: `udevadm` and `notify-send` (optional, for USB monitoring and desktop alerts)

## 📥 Install

```bash
git clone https://github.com/owlsecx/ORisk.git
cd ORisk
pip install .          # stdlib core
pip install '.[full]'  # + PyYAML, dbus-python (feed files & notifications)
# or: sudo python3 -m orisk
```

## 🚀 Usage

```bash
ORisk                                    # interactive menu
sudo ORisk --scan                        # scan connected USB devices
sudo ORisk --monitor                     # real-time monitoring
sudo ORisk --forensic <device>           # forensic dump of a device
sudo ORisk --quarantine --add <VID:PID>  # block a device via udev
ORisk --blocklist --add <VID:PID> --desc "..." --severity high
ORisk --history            # audit history
ORisk --stats              # dashboard
ORisk --export-html out.html
ORisk --test               # detection self-test
```

## 🗂️ Project layout

A Python package (`orisk/`): `colour_design_system`, `deps` (PyYAML / dbus),
`constants`, `banner`, `logging_setup`, `privilege`, `proc_lock`, `risk_display`,
`fingerprint`, `models`, `database`, `threat_intel`, `device_map`, `config`,
`notifications`, `hooks`, `sysfs`, `quarantine`, `forensics`, `scanner`,
`risk_engine`, `display`, `guardian` (core orchestrator), `menu`, `help_text`,
`cli_args`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ORisk/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
