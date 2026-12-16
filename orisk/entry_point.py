from __future__ import annotations

import sys
import traceback

from .colour_design_system import C, cprint
from .risk_display import fail, warn
from .cli import main as _main


def main() -> None:
    try:
        _main()
    except KeyboardInterrupt:
        print()
        warn("Interrupted by user. Exiting...")
        print()
        sys.exit(0)
    except PermissionError as e:
        fail(f"Permission denied: {e}")
        cprint("  [»] Try running with: sudo orisk", C.YELLOW)
        sys.exit(3)
    except Exception as e:
        fail(f"Fatal error: {e}")
        if "--verbose" in sys.argv or "-v" in sys.argv:
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
