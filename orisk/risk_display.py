from __future__ import annotations

import sys

from .colour_design_system import C, color, cprint, hline

# ═══════════════════════════════════════════════════════════════
# Risk display & status helpers
# ═══════════════════════════════════════════════════════════════


RISK_COLORS = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.ORANGE + C.BOLD,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.GREEN,
    "TRUSTED":  C.CYAN,
    "UNKNOWN":  C.GRAY,
}

def risk_badge(level: str) -> str:
    clr = RISK_COLORS.get(level.upper(), C.WHITE)
    return color(f"[{level.upper():^8}]", clr)

def risk_bar(score: int, width: int = 20) -> str:
    filled = max(0, min(width, int(score / 100 * width)))
    bar    = "█" * filled + "░" * (width - filled)
    if   score >= 70: clr = C.RED
    elif score >= 50: clr = C.ORANGE
    elif score >= 30: clr = C.YELLOW
    else:             clr = C.GREEN
    return color(bar, clr)

def print_header(title: str) -> None:
    print()
    hline()
    cprint(f"  {title}", C.BOLD + C.CYAN)
    hline()

def section(title: str) -> None:
    print()
    cprint(f"  ┌─ {title}", C.YELLOW + C.BOLD)

def alert(msg: str, level: str = "HIGH") -> None:
    clr_map = {"HIGH": C.RED, "MED": C.ORANGE, "LOW": C.YELLOW, "INFO": C.CYAN}
    clr = clr_map.get(level.upper(), C.WHITE)
    prefix = color(f"  [!] {level}:", clr + C.BOLD)
    print(f"{prefix} {color(msg, C.WHITE)}")

def info(msg: str) -> None:
    cprint(f"  [*] {msg}", C.DIM)

def ok(msg: str) -> None:
    cprint(f"  [✔] {msg}", C.GREEN)

def fail(msg: str) -> None:
    print(color(f"  [✘] {msg}", C.RED), file=sys.stderr)

def warn(msg: str) -> None:
    cprint(f"  [~] {msg}", C.YELLOW)

def pause() -> None:
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))

def clear_screen() -> None:
    if sys.stdout.isatty():
        print("\033[H\033[2J\033[3J", end="", flush=True)
