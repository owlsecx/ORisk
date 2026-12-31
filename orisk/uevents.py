from __future__ import annotations

from typing import Optional
import select
import socket
import time
# Plug events of the kernel

class PlugEvents:
    """Waits until the kernel reports a USB device, or until the time is over."""

    def __init__(self) -> None:
        self.sock: Optional[socket.socket] = None
        try:
            self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 15)     # NETLINK_KOBJECT_UEVENT
            self.sock.bind((0, 1))
            self.sock.setblocking(False)
        except OSError:                         # in a container, for example: then only polling is left
            self.sock = None

    def wait(self, seconds: float) -> bool:
        """True if something was plugged in or out."""
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return False
            if self.sock is None:
                time.sleep(left)
                return False
            if select.select([self.sock], [], [], left)[0]:
                try:
                    message = self.sock.recv(65536)
                except OSError:
                    continue
                if b"SUBSYSTEM=usb\0" in message:
                    time.sleep(0.5)             # its interfaces appear one after the other
                    return True
