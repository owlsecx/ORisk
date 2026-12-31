from __future__ import annotations

import hashlib

# ═══════════════════════════════════════════════════════════════
# SHA-256 device fingerprint
# ═══════════════════════════════════════════════════════════════


def device_fingerprint(device: dict) -> str:
    parts = [
        device.get("vid", ""),
        device.get("pid", ""),
        device.get("serial", ""),
        device.get("manufacturer", ""),
        device.get("description", ""),
    ]
    raw = "\0".join(parts).encode("utf-8", "surrogateescape")
    return hashlib.sha256(raw).hexdigest()[:16]
