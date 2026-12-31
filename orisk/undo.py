from __future__ import annotations

from typing import Callable
import select
import sys

from .colour_design_system import C, color
from .risk_display import info, warn
# Auto-undo

def keep_or_undo(undo: Callable[[], object], seconds: int = 30) -> bool:
    """Takes a change back unless somebody confirms it in time: whoever switched
    off the own keyboard can no longer answer, and gets it back."""
    if not sys.stdin.isatty():
        info("Not confirmed here: the quarantine stays. Release it with --quarantine --remove")
        return True
    print(color(f"  [»] Does everything still work? Type y to keep it, else it is undone in {seconds} s: ", C.YELLOW), end="", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], seconds)
    if ready and sys.stdin.readline().strip().lower() in ("y", "yes"):
        return True
    print()
    warn("Not confirmed: undoing the quarantine")
    undo()
    return False
