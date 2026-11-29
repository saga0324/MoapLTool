import argparse
import time

from crypto.misty1 import FormatError
from protocol.omf.link import OMFLink


def is_vintage(args):
    return bool(getattr(args, "vintage", False))


def add_nec_vintage_argument(parser, *, default=argparse.SUPPRESS):
    parser.add_argument(
        "--vintage",
        action="store_true",
        default=default,
        help="use older NEC OMF protocol (e.g. N901iC generation)",
    )


class DiagnosticMode:
    mode_prefix = "commit"

    def reconnect(self):
        self.state["reconnect_attempted"] = True
        args = self.link.args
        self.link.__exit__(OSError, None, None)
        deadline = time.monotonic() + 90
        error = None
        while time.monotonic() < deadline:
            OMFLink.__init__(self.link, args, self.log)
            try:
                self.link.__enter__()
                self.state["reconnected"] = True
                self.synchronized = True
                return
            except (OSError, RuntimeError, ValueError) as exc:
                error = str(exc)
                if "matching devices" in error and "Found 0 matching devices" not in error:
                    raise
                time.sleep(1)
        raise TimeoutError(f"NEC mode reconnect timed out: {error}")

    def mode(self, expected=None):
        deadline = time.monotonic() + 30
        while True:
            value = self.request(0x5F, 0, size=1, name=f"{self.mode_prefix}-diagnostic-mode")
            if value not in (b"\x00", b"\x01"):
                raise FormatError(f"unknown NEC diagnostic mode: {value.hex()}")
            if expected is None or value == expected:
                return value
            if time.monotonic() >= deadline:
                raise TimeoutError("NEC diagnostic mode did not settle")

    def enter(self):
        self.owns_mode = False
        for key in ('mode_entry_verified', 'mode_exit_verified', 'existing_diagnostic_mode_preserved'):
            self.state.pop(key, None)
        before = self.mode()
        self.state["mode_before"] = before.hex()
        if before == b"\x01":
            self.state["existing_diagnostic_mode_preserved"] = True
            return
        self.owns_mode = True
        self.checkpoint("enter-diagnostic-mode")
        try:
            self.request(0x40, 1, name=f"{self.mode_prefix}-enter-mode")
        except OSError:
            self.reconnect()
        self.mode(b"\x01")
        self.state["mode_entry_verified"] = True

    def leave(self):
        if not self.owns_mode or self.state.get("mode_exit_verified"):
            return
        self.checkpoint("exit-diagnostic-mode")
        try:
            self.request(0x40, 2, name=f"{self.mode_prefix}-exit-mode")
        except OSError:
            self.reconnect()
            self.mode(b"\x00")
            self.state["mode_exit_verified"] = True
            self.checkpoint("mode-restored")
        else:
            self.link.shutdown_acknowledged = True
            self.state["exit_acknowledged"] = True
            self.state["shutdown_expected"] = True
            self.state["mode_exit_verified"] = True
            self.state["exit_confirmation"] = "40/02 success reply"
            self.checkpoint("exit-acknowledged")
