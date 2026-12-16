from __future__ import annotations

# ─── OPTIONAL DEPS (graceful degradation) ────────────────────────────────────
try:
    import yaml
    HAS_YAML = True
except ImportError:
    yaml = None
    HAS_YAML = False

try:
    import dbus
    HAS_DBUS = True
except ImportError:
    dbus = None
    HAS_DBUS = False
