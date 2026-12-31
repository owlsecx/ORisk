from __future__ import annotations

import sys

from .colour_design_system import plain
from .runner import clean_env, launch
# Desktop notifications

def notify_desktop(summary: str, body: str = "", urgency: str = "critical") -> None:
    """Reaches the desktop ORisk was started from; without one nothing happens."""
    try:
        launch(["notify-send", "--urgency", urgency, "--app-name", "ORisk", "--", plain(summary), plain(body)], clean_env())
    except OSError:
        pass

def notify_sound() -> None:
    try:
        launch(["paplay", "/usr/share/sounds/freedesktop/stereo/bell.oga"], clean_env())
    except OSError:
        if sys.stdout.isatty():
            sys.stdout.write("\a")
            sys.stdout.flush()
