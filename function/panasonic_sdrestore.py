#!/usr/bin/env python3
from __future__ import annotations

import argparse
from common.io import print_status
from common.cli import print_cli_error, run_cli
import sys

from protocol.omf.diagnostic import (
    DiagnosticSession,
    common_parser,
    new_capture,
    save_report,
    validate_options,
    wait_for_sd,
    wire_frame,
)
from protocol.omf.panasonic_sd import add_vintage_argument, is_vintage, mode_flag_offset, test_mode_operation


def make_plan(args):
    vintage = is_vintage(args)
    group, command, payload = 0x52, 8, b""
    plan = {
        "command": "sdrestore",
        "reads_handset_sd": True,
        "writes_internal_storage": True,
        "native_test_mode_required": True,
        "omf": f"{group:02X}/{command:02X}",
        "payload_hex": payload.hex(),
        "vintage": vintage,
    }
    plan["operation_wire_template_hex"] = wire_frame(
        bytes((1, 16, group, command)) + payload, da=0xE0, sa=0xE1, pd=0x40
    ).hex()
    flag_read = bytes((1, 16, 0, 2, 0)) + mode_flag_offset(args).to_bytes(2, "little") + (1).to_bytes(2, "little")
    plan["first_wire_hex"] = wire_frame(flag_read, da=0xE0, sa=0xE1, pd=0x40).hex()
    return plan, group, command, payload


def run(args):
    validate_options(args)
    plan, group, command, payload = make_plan(args)
    folder, log = new_capture(args, "pana-sdrestore")
    result = {
        "tool": "function.panasonic_sdrestore",
        "plan": plan,
        "complete": False,
        "device_completion_confirmed": False,
        "capture": str(folder.resolve()),
    }
    save_report(folder / "result.log", result)
    try:
        with DiagnosticSession(args, log) as session:
            result["device"] = {
                "vid": hex(session.dev.idVendor),
                "pid": hex(session.dev.idProduct),
                "endpoints": session.candidate,
            }
            with test_mode_operation(session, result, folder, shutdown_on_exit=True):
                wait_for_sd(session, group, command, payload, args, result, folder)
        result["complete"] = True
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        result["usb_cleanup"] = log.cleanup
        save_report(folder / "result.log", result)
    return result


def parser():
    common, defaults = common_parser(0)
    p = argparse.ArgumentParser(description='Restore Panasonic handset data from the handset SD card.', parents=[common])
    p._defaults.update(defaults)
    add_vintage_argument(p, default=False)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        run(args)
        print_status("SD restore confirmed")
        return 0
    except KeyboardInterrupt:
        print_status("Interrupted", file=sys.stderr, ok=False)
        return 130
    except Exception as error:
        print_cli_error(error, verbose=args.verbose)
        return 1


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
