from __future__ import annotations

from typing import Dict, List
import os
import subprocess
import sys

def clean_env() -> Dict[str, str]:
    """A packaged program changes the library path; other programs must not get it."""
    env = {**os.environ, "PATH": os.environ.get("PATH", "") + ":/usr/sbin:/sbin"}
    if hasattr(sys, "_MEIPASS"):
        before = env.pop("LD_LIBRARY_PATH_ORIG", None)
        env.pop("LD_LIBRARY_PATH", None)
        if before:
            env["LD_LIBRARY_PATH"] = before
    return env

def run(cmd: List[str], timeout: int = 15) -> str:
    """Output of a program; RuntimeError with the reason if it fails."""
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=timeout, env={**clean_env(), "LC_ALL": "C"})
    except FileNotFoundError as e:
        raise RuntimeError(f"{cmd[0]} is not installed") from e
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"{cmd[0]}: {e}") from e
    if done.returncode:
        raise RuntimeError(f"{cmd[0]}: {done.stderr.strip() or f'exit code {done.returncode}'}")
    return done.stdout

def launch(cmd: List[str], env: Dict[str, str]) -> int:
    """Start a program and do not wait for it; its number. OSError if it cannot start."""
    return subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True).pid
