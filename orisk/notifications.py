from __future__ import annotations

from contextlib import suppress
import subprocess
import sys

from .colour_design_system import no_color

# ═══════════════════════════════════════════════════════════════
# Desktop notifications
# ═══════════════════════════════════════════════════════════════


def notify_desktop(summary: str, body: str = "", urgency: str = "critical") -> None:
    if no_color():
        return
    try:
        subprocess.Popen(
            ["notify-send", "--urgency", urgency, "--app-name", "ORisk", summary, body],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        pass

def notify_sound() -> None:
    try:
        subprocess.Popen(
            ["paplay", "/usr/share/sounds/freedesktop/stereo/bell.oga"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        with suppress(Exception):
            sys.stdout.write("\a")
            sys.stdout.flush()
