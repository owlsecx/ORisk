from __future__ import annotations

from .colour_design_system import C, color, cprint, hline
from .constants import AUTHOR, CODENAME, VERSION, WEBSITE

# ═══════════════════════════════════════════════════════════════
# Banner
# ═══════════════════════════════════════════════════════════════


BANNER_ART = r"""
   ██████╗ ██████╗ ██╗███████╗██╗  ██╗
  ██╔═══██╗██╔══██╗██║██╔════╝██║ ██╔╝
  ██║   ██║██████╔╝██║███████╗█████╔╝
  ██║   ██║██╔══██╗██║╚════██║██╔═██╗
  ╚██████╔╝██║  ██║██║███████║██║  ██╗
   ╚═════╝ ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝
"""

def banner(compact: bool = False) -> None:
    if not compact:
        cprint(BANNER_ART, C.CYAN)
    tag = f"  USB Guardian v{VERSION} — {CODENAME}"
    sub = "  Scan | Monitor | Analyze | Quarantine | Forensics | Export"
    cprint(tag, C.MAGENTA + C.BOLD)
    cprint(sub, C.WHITE)
    print()
    info = (color("  Author  : ", C.DIM + C.WHITE) + color(AUTHOR, C.CYAN) +
            color("   |   Website : ", C.DIM + C.WHITE) + color(WEBSITE, C.CYAN))
    print(info)
    hline()
    print()
