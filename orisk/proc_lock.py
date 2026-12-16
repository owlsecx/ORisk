from __future__ import annotations

from contextlib import contextmanager, suppress
import fcntl
import os
import sys

from .colour_design_system import C, cprint
from .constants import CONFIG_BASE, LOCK_FILE

# ═══════════════════════════════════════════════════════════════
# Process lock
# ═══════════════════════════════════════════════════════════════


@contextmanager
def single_instance():
    CONFIG_BASE.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock_fd.write(str(os.getpid()))
        lock_fd.flush()
        yield
    except BlockingIOError:
        cprint("  [✘] Another ORisk instance is already running.", C.RED)
        sys.exit(1)
    finally:
        with suppress(Exception):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            lock_fd.close()
            LOCK_FILE.unlink(missing_ok=True)
