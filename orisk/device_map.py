from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# Device class map & keywords
# ═══════════════════════════════════════════════════════════════


USB_CLASS_MAP = {
    "00": "Defined at Interface",
    "01": "Audio",
    "02": "Communications",
    "03": "HID (Keyboard/Mouse)",
    "05": "Physical",
    "06": "Image",
    "07": "Printer",
    "08": "Mass Storage",
    "09": "Hub",
    "0a": "CDC-Data",
    "0b": "Smart Card",
    "0d": "Content Security",
    "0e": "Video",
    "0f": "Personal Healthcare",
    "10": "Audio/Video",
    "dc": "Diagnostic",
    "e0": "Wireless Controller",
    "ef": "Miscellaneous",
    "fe": "Application Specific",
    "ff": "Vendor Specific",
}

SUSPICIOUS_MANUFACTURERS = [
    "", "unknown", "generic", "usb", "compatible", "noname",
    "cheap", "clone", "fake", "test", "debug", "prototype",
]

HID_KEYWORDS     = ["keyboard", "hid", "input device", "human interface"]
STORAGE_KEYWORDS = ["storage", "flash", "disk", "drive", "media", "thumb drive"]
NETWORK_KEYWORDS = ["ethernet", "network", "rndis", "ndis", "cdc ether", "ecm"]
AUDIO_KEYWORDS   = ["audio", "sound", "speaker", "microphone", "headset", "webcam"]
HUB_KEYWORDS     = ["hub", "host controller", "root hub", "xhci", "ehci", "ohci", "uhci"]
HUB_VID_PREFIXES = ["1D6B:", "8087:", "05E3:", "0424:", "0BDA:", "2109:"]
