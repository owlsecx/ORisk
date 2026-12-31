from __future__ import annotations

from typing import Dict, List, Tuple
import re

from .config import read_yaml
from .constants import FEED_FILE
# Known USB IDs

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

VIDPID = re.compile(r"[0-9A-F]{4}:[0-9A-F]{4}")

# What these IDs stand for. An ID is no proof, any device can carry any ID:
# ordinary hardware (sticks, network and serial adapters) is not listed and is
# judged by what it does.
BUILTIN_BLOCKLIST: Dict[str, Tuple[str, str]] = {
    # made to type like a keyboard
    "03EB:2401": ("USB Rubber Ducky, default ID",                 "CRITICAL"),
    "F000:FF01": ("Hak5 Bash Bunny, default ID",                  "CRITICAL"),
    # boards anybody can program, often used as a false keyboard
    "16C0:0483": ("Teensy board (Teensyduino serial)",            "HIGH"),
    "16C0:0486": ("Teensy board (Teensyduino RawHID)",            "HIGH"),
    "16C0:0487": ("Teensy board (serial + keyboard + mouse)",     "HIGH"),
    "16D0:0753": ("Digispark board",                              "HIGH"),
    "2341:0036": ("Arduino Leonardo, bootloader",                 "HIGH"),
    "2341:8036": ("Arduino Leonardo (serial + keyboard)",         "HIGH"),
    "2A03:0036": ("Arduino Leonardo (arduino.org), bootloader",   "HIGH"),
    "1B4F:9203": ("SparkFun Pro Micro 3.3V, bootloader",          "HIGH"),
    "1B4F:9204": ("SparkFun Pro Micro 3.3V",                      "HIGH"),
    "1B4F:9205": ("SparkFun Pro Micro 5V, bootloader",            "HIGH"),
    "1B4F:9206": ("SparkFun Pro Micro 5V",                        "HIGH"),
    "239A:000C": ("Adafruit board",                               "HIGH"),
    "239A:0018": ("Adafruit board",                               "HIGH"),
    "2B04:C00A": ("Particle board",                               "HIGH"),
    "03EB:2042": ("LUFA keyboard demo on an Atmel chip",          "HIGH"),
    "03EB:2044": ("LUFA serial demo on an Atmel chip",            "MEDIUM"),
    "04D8:003F": ("Microchip demo firmware",                      "MEDIUM"),
    "04D8:EB67": ("Microchip demo firmware",                      "MEDIUM"),
    "16C0:05DC": ("V-USB shared ID, home-made devices",           "MEDIUM"),
    "16C0:27DB": ("V-USB shared ID, home-made keyboards",         "MEDIUM"),
    "1781:0C9F": ("USBtiny programmer",                           "MEDIUM"),
    "2341:0043": ("Arduino Uno R3",                               "MEDIUM"),
    "0483:DF11": ("STM32 chip in firmware update mode",           "MEDIUM"),
    "0483:5740": ("STM32 serial port (Flipper Zero and others)",  "MEDIUM"),
    # radio and card tools
    "1D50:6089": ("HackRF One radio",                             "MEDIUM"),
    "1D50:6098": ("RFIDler card tool",                            "MEDIUM"),
    "072F:2200": ("ACS ACR122U NFC reader",                       "LOW"),
}

def local_feed(problems: List[str]) -> Dict[str, Tuple[str, str]]:
    """threat_feed.yaml:  "1234:5678": [description, HIGH]"""
    if not FEED_FILE.exists():
        return {}
    try:
        data = read_yaml(FEED_FILE)
    except (OSError, ValueError) as e:
        problems.append(f"{FEED_FILE}: {e}")
        return {}
    return checked(data, problems, str(FEED_FILE))

def checked(data: Dict[str, object], problems: List[str], source: str) -> Dict[str, Tuple[str, str]]:
    found = {}
    for key, value in data.items():
        parts = value if isinstance(value, (list, tuple)) else [value]
        name  = str(key).upper()
        level = str(parts[1]).upper() if len(parts) > 1 else "HIGH"
        if VIDPID.fullmatch(name) and level in SEVERITIES:
            found[name] = (str(parts[0]) or "listed", level)
        else:
            problems.append(f"{source}: entry {key!r} is not used (expected \"VVVV:PPPP\": [description, {'/'.join(SEVERITIES)}])")
    return found
