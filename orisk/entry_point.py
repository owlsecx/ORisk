from __future__ import annotations

import os
import sqlite3
import sys

from .cli import dispatch
from .colour_design_system import C, cprint
from .interrupt import single_interrupt
from .risk_display import fail, warn

def main() -> None:
    single_interrupt()
    try:
        dispatch()
    except EOFError:
        print()
    except KeyboardInterrupt:
        print()
        warn("Interrupted by user.")
        sys.exit(130)
    except BrokenPipeError:                     # "ORisk --history | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except PermissionError as e:
        fail(f"Permission denied: {e}")
        cprint("  [»] Try running with: sudo ORisk", C.YELLOW)
        sys.exit(1)
    except (OSError, sqlite3.Error) as e:
        fail(f"{type(e).__name__}: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
