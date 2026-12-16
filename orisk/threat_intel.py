from __future__ import annotations

from typing import Dict, Tuple

# ═══════════════════════════════════════════════════════════════
# Built-in threat intelligence
# ═══════════════════════════════════════════════════════════════


BUILTIN_BLOCKLIST: Dict[str, Tuple[str, str]] = {
    # BadUSB / HID Emulators
    "16C0:0483": ("VUSB/Teensyduino HID Emulator",     "CRITICAL"),
    "1D50:6089": ("Teensy++ 2.0 BadUSB",                "CRITICAL"),
    "1F75:0888": ("Innostor Rubber Ducky Clone",        "CRITICAL"),
    "1781:0C9F": ("USB Rubber Ducky (original)",        "CRITICAL"),
    "2B04:C00A": ("Particle USB HID",                   "HIGH"),
    "1B4F:9204": ("SparkFun Pro Micro HID",             "HIGH"),
    "04D8:EB67": ("Microchip HID Emulator",             "HIGH"),
    "03EB:2042": ("Atmel LUFA HID",                     "HIGH"),
    "03EB:2044": ("Atmel LUFA Composite HID",           "HIGH"),
    "239A:000C": ("Adafruit Trinket M0 HID",            "HIGH"),
    "239A:0018": ("Adafruit Feather M0 HID",            "HIGH"),
    "2341:0036": ("Arduino Leonardo as HID",            "HIGH"),
    "2341:0043": ("Arduino Uno R3 (HID firmware)",      "HIGH"),
    "2341:8036": ("Arduino Leonardo CDC+HID",           "HIGH"),
    "2A03:0036": ("Arduino.org Leonardo HID",           "HIGH"),
    "1B4F:9203": ("SparkFun Pro Micro 3.3V HID",        "HIGH"),
    "04D8:003F": ("Microchip CDC+HID",                  "HIGH"),
    "16C0:05DC": ("V-USB HID (Unofficial)",             "HIGH"),
    "16C0:27DB": ("V-USB Generic HID",                  "HIGH"),
    "1A86:7523": ("CH340 BadUSB Clone",                 "HIGH"),
    # Network / MITM
    "0B95:7720": ("ASIX USB→Ethernet (MITM risk)",      "HIGH"),
    "0B95:772A": ("ASIX AX88772A Network",              "HIGH"),
    "0B95:7E2B": ("ASIX AX88178A Network",              "MEDIUM"),
    "0FE6:9700": ("ICS USB→Ethernet MITM",              "HIGH"),
    "13B1:0041": ("Linksys USB3GIG Network Adapter",    "MEDIUM"),
    # Known Clones / Suspicious
    "058F:6387": ("Alcor Micro Flash Clone",            "HIGH"),
    "13FE:5200": ("Kingston Flash Clone",               "HIGH"),
    "8564:1000": ("Transcend JetFlash Clone",           "HIGH"),
    "090C:1000": ("Silicon Motion Fake Flash",          "MEDIUM"),
    "1307:0163": ("USBest Clone Flash",                 "MEDIUM"),
    # Flipper Zero and pentest devices
    "0483:5740": ("Flipper Zero — Multi-protocol",      "CRITICAL"),
    "0483:DFOO": ("STM DFU / BadUSB candidate",         "HIGH"),
    # RFID / NFC attack devices
    "072F:2200": ("ACS ACR122 NFC (pentest use)",       "MEDIUM"),
    "04E6:5116": ("SCM SCR331 CCID",                    "MEDIUM"),
    # Hak5 devices
    "F000:FF01": ("Hak5 USB WiFi Pineapple Mark VII",   "CRITICAL"),
    "1D50:60AA": ("Hak5 Bash Bunny",                    "CRITICAL"),
    "1D50:614A": ("Hak5 Shark Jack",                    "CRITICAL"),
    "1D50:6098": ("Hak5 Packet Squirrel",               "HIGH"),
    # Misc
    "0D28:0204": ("BBC Micro:bit (educational HID)",    "MEDIUM"),
    "1A40:0101": ("Terminus USB Hub (spoofed)",         "LOW"),
}
