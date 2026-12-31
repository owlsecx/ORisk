from __future__ import annotations

from contextlib import contextmanager, suppress
import fcntl
import sys

from .colour_design_system import C, cprint
from .constants import CONFIG_BASE, LOCK_FILE

# ═══════════════════════════════════════════════════════════════
# Process lock
# ═══════════════════════════════════════════════════════════════


@contextmanager
def single_instance():
    CONFIG_BASE.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_FILE, "a")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        cprint("  [✘] ORisk is already monitoring in another window.", C.RED)
        sys.exit(1)
    finally:
        with suppress(Exception):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            lock_fd.close()
