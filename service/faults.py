"""Test-only fault injection for crash-consistency tests.

HEALING_FAULT_POINT=<name>        SIGKILL this process when execution reaches fault_point(<name>).
HEALING_FAULT_POINT=<name>:raise  raise FaultInjected instead (for in-process tests).

Unset (production): fault_point() is a single environment lookup and does nothing.
"""
import os
import signal

FAULT_ENV = "HEALING_FAULT_POINT"


class FaultInjected(RuntimeError):
    """Raised at an armed fault point in ':raise' mode."""


def fault_point(name: str) -> None:
    armed = os.environ.get(FAULT_ENV)
    if not armed:
        return
    target, _, mode = armed.partition(":")
    if target != name:
        return
    if mode == "raise":
        raise FaultInjected(name)
    os.kill(os.getpid(), signal.SIGKILL)
