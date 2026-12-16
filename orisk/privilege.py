from __future__ import annotations

import os
import sys

from .colour_design_system import C, cprint

# ═══════════════════════════════════════════════════════════════
# Privilege check
# ═══════════════════════════════════════════════════════════════


def is_root() -> bool:
    return os.geteuid() == 0

def require_root(action: str = "this action") -> None:
    if not is_root():
        cprint(f"\n  [✘] Root privileges required for {action}.", C.RED + C.BOLD)
        cprint(f"  [»] Re-run with: sudo orisk {' '.join(sys.argv[1:])}", C.YELLOW)
        sys.exit(3)
