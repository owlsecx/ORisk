from __future__ import annotations

from dataclasses import asdict, dataclass, field

# ═══════════════════════════════════════════════════════════════
# Dataclasses
# ═══════════════════════════════════════════════════════════════


@dataclass
class USBDevice:
    vid:              str = "0000"
    pid:              str = "0000"
    description:      str = "USB Device"
    manufacturer:     str = "Unknown"
    serial:           str = "N/A"
    speed:            str = "Unknown"
    bDeviceClass:     str = ""
    bDeviceSubClass:  str = ""
    bNumInterfaces:   str = ""
    path:             str = ""
    detection_method: str = "lsusb"
    bus:              str = ""
    port:             str = ""
    interfaces:       list = field(default_factory=list)
    fingerprint:      str = ""

    def vidpid(self) -> str:
        return f"{self.vid}:{self.pid}"

    def uid(self) -> str:
        return f"{self.vid}:{self.pid}:{self.serial}:{self.port}"

    def to_dict(self) -> dict:
        return asdict(self)

@dataclass
class RiskResult:
    score:      int    = 0
    level:      str    = "LOW"
    reasons:    list   = field(default_factory=list)
    device_id:  str    = ""
    vidpid:     str    = ""
    mitigations: list  = field(default_factory=list)
    fingerprint: str   = ""

    def to_dict(self) -> dict:
        return asdict(self)
