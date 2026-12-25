"""macOS sleep and wake notifications, straight from IOKit (no extra dependency).

macOS announces a full sleep and a full wake. The short "dark wakes" in between, which
happen every few minutes overnight, are not a wake to the user, so the Mac counts as asleep
until it has fully powered on.
"""

from __future__ import annotations

import ctypes
import logging
import sys
import threading
from collections.abc import Callable

log = logging.getLogger(__name__)

# IOKit/IOMessage.h
CAN_SLEEP = 0xE0000270
WILL_SLEEP = 0xE0000280
HAS_POWERED_ON = 0xE0000300


def handle(message: int, allow: Callable[[], None], on_sleep: Callable[[], None],
           on_wake: Callable[[], None]) -> None:
    """React to one power message. Sleep must always be allowed, or macOS waits 30 s for us."""
    try:
        if message == WILL_SLEEP:
            on_sleep()
        elif message == HAS_POWERED_ON:
            on_wake()
    except Exception:
        log.exception("handling a power message failed")
    finally:
        if message in (CAN_SLEEP, WILL_SLEEP):
            allow()


def _listen(on_sleep: Callable[[], None], on_wake: Callable[[], None],
            ready: Callable[[bool], None]) -> None:
    ptr, u32 = ctypes.c_void_p, ctypes.c_uint32
    iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    callback_type = ctypes.CFUNCTYPE(None, ptr, u32, u32, ptr)
    iokit.IORegisterForSystemPower.argtypes = [ptr, ctypes.POINTER(ptr), callback_type,
                                               ctypes.POINTER(u32)]
    iokit.IORegisterForSystemPower.restype = u32
    iokit.IOAllowPowerChange.argtypes = [u32, ctypes.c_ssize_t]
    iokit.IONotificationPortGetRunLoopSource.argtypes = [ptr]
    iokit.IONotificationPortGetRunLoopSource.restype = ptr
    cf.CFRunLoopGetCurrent.restype = ptr
    cf.CFRunLoopAddSource.argtypes = [ptr, ptr, ptr]

    root = 0

    @callback_type
    def callback(_ref, _service, message, argument):
        handle(message, lambda: iokit.IOAllowPowerChange(root, argument or 0),
               on_sleep, on_wake)

    port, notifier = ptr(), u32()
    root = iokit.IORegisterForSystemPower(None, ctypes.byref(port), callback,
                                          ctypes.byref(notifier))
    if not root:
        ready(False)
        return
    cf.CFRunLoopAddSource(cf.CFRunLoopGetCurrent(),
                          iokit.IONotificationPortGetRunLoopSource(port),
                          ptr.in_dll(cf, "kCFRunLoopCommonModes"))
    ready(True)
    cf.CFRunLoopRun()


def watch(on_sleep: Callable[[], None], on_wake: Callable[[], None]) -> bool:
    """Call back on sleep and wake, from a background thread. False if macOS refused."""
    if sys.platform != "darwin":
        return False
    done, result = threading.Event(), []

    def ready(ok: bool) -> None:
        result.append(ok)
        done.set()

    def run() -> None:
        try:
            _listen(on_sleep, on_wake, ready)
        except Exception:
            log.exception("listening for sleep and wake failed")
            ready(False)

    threading.Thread(target=run, name="power", daemon=True).start()
    done.wait(5)
    return bool(result and result[0])
