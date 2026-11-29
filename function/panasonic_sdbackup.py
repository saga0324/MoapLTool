#!/usr/bin/env python3
from __future__ import annotations

import argparse
from common.io import print_status
from common.cli import print_cli_error, run_cli
import sys

from protocol.omf.diagnostic import (
    DiagnosticError,
    DiagnosticSession,
    common_parser,
    new_capture,
    save_report,
    validate_options,
    wait_for_sd,
    wire_frame,
)
from protocol.omf.panasonic_sd import add_vintage_argument, is_vintage, mode_flag_offset, test_mode_operation

DIRECTORIES = (
    "userdata", "history", "contents0", "contents1",
    "contents2", "phonebook", "contents3", "preinstall",
)
BACKUP_SCOPES = ("all", "directories", "noclear", "mdb", *DIRECTORIES)


def backup_payload(scope, *, vintage=False):
    scopes = (scope,) if isinstance(scope, str) else tuple(scope)
    if vintage and any(name in ("mdb", "contents3") for name in scopes):
        raise DiagnosticError("vintage Panasonic 52/09 has no mdb selector and no contents3 directory bit")
    special = {
        "all": b"\x00\x00",
        "directories": b"\x01\xff",
        "noclear": b"\x02\x00",
        "mdb": b"\x03\xff",
    }
    if len(scopes) == 1 and scopes[0] in special:
        return special[scopes[0]]
    if not scopes or any(name not in DIRECTORIES for name in scopes):
        raise DiagnosticError(
            "combine directory names only; all/directories/noclear/mdb must be used alone"
        )
    mask = 0
    for name in scopes:
        mask |= 1 << DIRECTORIES.index(name)
    return bytes((1, mask))


def make_plan(args):
    vintage = is_vintage(args)
    directories = tuple(name for name in DIRECTORIES if not vintage or name != "contents3")
    payload = backup_payload(args.scope, vintage=vintage)
    group, command = 0x52, 9
    plan = {
        "command": "sdbackup",
        "scope": args.scope,
        "mask": payload[1],
        "omf": f"{group:02X}/{command:02X}",
        "payload_hex": payload.hex(),
        "native_test_mode_required": True,
        "selected_directories": list(directories) + ([] if vintage else ["mdb"]) if payload[0] == 0 else
            ([name for bit, name in enumerate(DIRECTORIES) if payload[1] & (1 << bit) and name in directories]
             if payload[0] == 1 else (["mdb"] if payload[0] == 3 else [])),
        "includes_noclear": payload[0] in (0, 2),
        "writes_handset_sd": True,
        "vintage": vintage,
    }
    plan["operation_wire_template_hex"] = wire_frame(
        bytes((1, 16, group, command)) + payload, da=0xE0, sa=0xE1, pd=0x40
    ).hex()
    plan["backup_wire_template_hex"] = plan["operation_wire_template_hex"]
    flag_read = bytes((1, 16, 0, 2, 0)) + mode_flag_offset(args).to_bytes(2, "little") + (1).to_bytes(2, "little")
    plan["first_wire_hex"] = wire_frame(flag_read, da=0xE0, sa=0xE1, pd=0x40).hex()
    return plan, group, command, payload


def run(args):
    validate_options(args)
    plan, group, command, payload = make_plan(args)
    folder, log = new_capture(args, "pana-sdbackup")
    result = {
        "tool": "function.panasonic_sdbackup",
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
    p = argparse.ArgumentParser(description='Back up Panasonic handset data to the handset SD card.', parents=[common])
    p._defaults.update(defaults)
    add_vintage_argument(p, default=False)
    p.add_argument("--scope", choices=BACKUP_SCOPES, metavar="SCOPE", nargs="+", default=["all"],
                   help="all (default), directories, noclear, mdb, or directory names")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        run(args)
        print_status("SD backup confirmed")
        return 0
    except KeyboardInterrupt:
        print_status("Interrupted", file=sys.stderr, ok=False)
        return 130
    except Exception as error:
        print_cli_error(error, verbose=args.verbose)
        return 1


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
