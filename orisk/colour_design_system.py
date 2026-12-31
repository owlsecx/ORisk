from __future__ import annotations

import os
import sys

# ─── COLORS ──────────────────────────────────────────────────────────────────
class C:
    RED      = "\033[91m"
    GREEN    = "\033[92m"
    YELLOW   = "\033[93m"
    CYAN     = "\033[96m"
    WHITE    = "\033[97m"
    BOLD     = "\033[1m"
    RESET    = "\033[0m"
    MAGENTA  = "\033[95m"
    BLUE     = "\033[94m"
    DIM      = "\033[2m"
    ORANGE   = "\033[38;5;214m"
    BLINK    = "\033[5m"
    UNDERLINE= "\033[4m"
    BG_RED   = "\033[41m"
    BG_DARK  = "\033[40m"
    GRAY     = "\033[90m"

_NO_COLOR = os.environ.get("NO_COLOR") or not sys.stdout.isatty()


def no_color():
    """Current colour-disabled state (kept live across modules)."""
    return _NO_COLOR


def set_no_color(value) -> None:
    """Toggle ANSI colour output at runtime."""
    global _NO_COLOR
    _NO_COLOR = value


def color(text: str, clr: str) -> str:
    if _NO_COLOR:
        return str(text)
    return f"{clr}{text}{C.RESET}"

def plain(text) -> str:
    """A device names itself; the name may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))

def cell(text, width: int, clr: str = "") -> str:
    """Padded first, then coloured: colour codes have a length too."""
    return color(plain(text)[:width].ljust(width), clr)

def cprint(text: str, clr: str = C.WHITE, end: str = "\n") -> None:
    print(color(text, clr), end=end)

# ─── TERMINAL WIDTH ──────────────────────────────────────────────────────────
def term_width() -> int:
    try:
        return os.get_terminal_size().columns
    except OSError:
        return 80

def hline(char: str = "─", clr: str = C.CYAN) -> None:
    w = min(term_width(), 80)
    cprint(char * w, clr)
