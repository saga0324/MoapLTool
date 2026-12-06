import argparse
from common.cli import error_text, run_cli
import hashlib
import math
from pathlib import Path
import sys
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
from protocol.omf.link import OMFLink, wire_frame
import protocol.omf.usb_core as usb
from protocol.omf.nv_support import VersionLog
from protocol.omf.nec_mode import add_nec_vintage_argument
from protocol.omf.nec_nv_commit import Commit
from protocol.omf.nec_acpu_nv import validate_acpu_range
from common.io import logging_enabled, print_hex, print_status
from common.progress import configure

VINTAGE_PAGE_LIMIT = 0x0400


def integer(value):
    return int(value, 0)


def address_payload(bank, offset, length, *, vintage=False, m1=False, m2=False):
    if sum((vintage, m1, m2)) > 1:
        raise ValueError("--m1, --m2 and --vintage are mutually exclusive")
    if vintage:
        if bank == "noclear":
            raise ValueError("vintage NEC firmware has no NoClear NV commands (00/03, 00/04)")
        limit = {"acpu": 0x4000, "ccpu": 0x10000}.get(bank)
    elif m1:
        limit = {"acpu": 0x6000, "ccpu": 0x4000, "noclear": 0x8EB0}.get(bank)
    elif m2:
        limit = {"acpu": 0x6000, "ccpu": 0x8000, "noclear": 0xAE10}.get(bank)
    else:
        limit = {"acpu": 0x9000, "ccpu": 0x8000, "noclear": 0x10000}.get(bank)
    if limit is None:
        raise ValueError("bank must be acpu, ccpu or noclear")
    if not (0 <= offset < offset + length <= limit and 1 <= length <= 256):
        raise ValueError("NV range exceeds bank bounds or 256-byte request limit")
    return b"\0" + offset.to_bytes(2, "little") + length.to_bytes(2, "little")


def nv_body(bank, action, offset, length, data=b"", correlation=1, *, vintage=False, m1=False, m2=False):
    payload = address_payload(bank, offset, length, vintage=vintage, m1=m1, m2=m2)
    if action not in ("read", "write") or not 1 <= correlation <= 255:
        raise ValueError("invalid operation/correlation")
    if action == "write" and len(data) != length:
        raise ValueError("write data length mismatch")
    if bank == "acpu":
        validate_acpu_range(offset, length, write=action == "write",
                            vintage=vintage, m1=m1, m2=m2)
    command = (4 if action == "read" else 3) if bank == "noclear" else (2 if action == "read" else 1)
    return bytes((correlation, 0x10, 0, command)) + payload + data


def parse_reply(frame, body, expected_size, destination):
    if (frame["da"], frame["sa"], frame["pd"]) != (0xE1, destination, 0x40):
        return None
    answer = bytes.fromhex(frame["body_hex"])
    if len(answer) < 4 or answer[0] != body[0]:
        return None
    if answer[2] in (0xFE, 0xFF):
        raise ValueError("device rejected NV command: " + answer.hex())
    if answer[:4] != bytes((body[0], 0x10, body[2] | 0x80, body[3])):
        return None
    if len(answer) < 6:
        raise ValueError("NV status/length mismatch: " + answer.hex())
    status = int.from_bytes(answer[4:6], "little")
    if status != 0:
        raise ValueError(f"NV status error: {status:04X}")
    if len(answer) != expected_size + 6:
        raise ValueError("NV status/length mismatch: " + answer.hex())
    return answer[6:]


def transact(link, log, body, destination, size, name, *, timeout=10):
    if (any(getattr(link.args, profile, False) for profile in ("vintage", "m1", "m2"))
            and destination == 0xE4 and body[2:4] in (b"\x00\x01", b"\x00\x02")):
        mode = transact(link, log, bytes((body[0], 0x10, 0x5F, 0)),
                        0xE0, 1, name + "-sync-ap-mid", timeout=timeout)
        if mode not in (b"\x00", b"\x01"):
            raise ValueError("unknown NEC diagnostic mode: " + mode.hex())
    wire = wire_frame(body, da=destination, sa=0xE1, pd=0x40)
    log.save(name + "-request.bin", wire)
    usb.write_bulk(link.dev, link.candidate, wire, link.args.timeout, log, name)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        frame = link.next_frame(max(.001, end - time.monotonic()))
        log.add("nv_response", **frame)
        try:
            data = parse_reply(frame, body, size, destination)
        except ValueError as exc:
            raise ValueError(f"{name}: {exc}") from exc
        if data is not None:
            log.save(name + "-response.tlpc.bin", bytes.fromhex(frame["tlpc_hex"]))
            log.save(name + ".bin", data)
            return data
    raise TimeoutError("matching NV response timeout")


def add_nv_protocol_arguments(parser, *, default=argparse.SUPPRESS):
    add_nec_vintage_argument(parser, default=default)
    parser.add_argument("--m1", action="store_true", default=default,
                        help="use NEC M1 NOR NV protocol (e.g. N703iD-M1)")
    parser.add_argument("--m2", action="store_true", default=default,
                        help="use NEC M2 NOR NV protocol (e.g. N-06A-M2)")


def main(argv=None):
    p = argparse.ArgumentParser(description='Read or write NEC NV.')
    p.add_argument("--vid", type=integer, required=True)
    p.add_argument("--pid", type=integer, required=True)
    p.add_argument("--interface", type=int, default=0)
    p.add_argument("--delay", type=float, default=1.5)
    p.add_argument("--output", type=Path, help="capture directory (omit to print HEX/ASCII)")
    p.add_argument("-savelog", "--savelog", action="store_true")
    banks = ("acpu", "ccpu", "noclear")
    p.add_argument("--bank", choices=banks, help="NV bank")
    p.add_argument("--no-progress", action="store_true", help="disable progress bar")
    add_nv_protocol_arguments(p, default=False)
    sub = p.add_subparsers(dest="action", required=True)
    page = sub.add_parser("page", help="Read a physical AP EEPROM page")
    add_nv_protocol_arguments(page)
    page.add_argument("page", type=integer)
    for name in ("read", "write"):
        q = sub.add_parser(name, help=('Read NV bytes' if name == 'read' else 'Write and verify NV bytes'))
        q.add_argument("--bank", choices=banks, default=argparse.SUPPRESS,
                       help="NV bank")
        add_nv_protocol_arguments(q)
        q.add_argument("offset", type=integer)
        if name == "read":
            q.add_argument("length", type=integer)
        else:
            q.add_argument("hex_data")
            q.add_argument("--yes", action="store_true", required=True,
                           help="confirm NV write")
    a = p.parse_args(argv)
    if sum((a.m1, a.m2, a.vintage)) > 1:
        p.error("--m1, --m2 and --vintage are mutually exclusive")
    if a.action in ("read", "write") and a.bank is None:
        p.error("read/write require explicit --bank acpu|ccpu|noclear")
    if a.action == "page" and a.bank is not None:
        p.error("page reads physical EEPROM pages and does not accept --bank")
    if not (0 <= a.vid <= 0xFFFF and 0 <= a.pid <= 0xFFFF and 0 <= a.interface <= 255 and
            math.isfinite(a.delay) and 1 <= a.delay <= 30):
        p.error("invalid USB ID, interface or delay; delay must be 1..30 seconds")
    data = b""
    try:
        if a.action == "page":
            if a.m1:
                if not (0 <= a.page < 0x600 or 0x1000 <= a.page < 0x1400):
                    raise ValueError("M1 page must be 0x0000..0x05FF or 0x1000..0x13FF")
            elif a.m2:
                if not (0 <= a.page < 0x600 or 0x1000 <= a.page < 0x1800):
                    raise ValueError("M2 page must be 0x0000..0x05FF or 0x1000..0x17FF")
            else:
                page_limit = VINTAGE_PAGE_LIMIT if a.vintage else 0x10000
                if not 0 <= a.page < page_limit:
                    raise ValueError(f"page outside 0..{page_limit - 1:#x}")
            body, size, destination = b"\x01\x10\x41\x02" + a.page.to_bytes(2, "little"), 16, 0xE0
        else:
            if a.action == "write":
                if not a.yes:
                    raise ValueError("write requires --yes")
                data = bytes.fromhex(a.hex_data)
                a.length = len(data)
                nv_body(a.bank, "write", a.offset, a.length, data,
                        vintage=a.vintage, m1=a.m1, m2=a.m2)
            body = nv_body(a.bank, "read", a.offset, a.length,
                           vintage=a.vintage, m1=a.m1, m2=a.m2)
            size, destination = a.length, (0xE4 if a.bank == "ccpu" else 0xE0)
    except ValueError as exc:
        p.error(str(exc))
    configure(a.no_progress)
    console_hex = a.output is None
    save_log = a.savelog or logging_enabled()
    if a.output is not None:
        capture = a.output
    elif a.action == "write" or save_log:
        capture = Path(__file__).resolve().parents[1] / 'captures' / ('nec-nv-' + str(time.time_ns()))
    else:
        capture = None
    if capture is not None:
        capture.mkdir(parents=True, exist_ok=False)
    log = VersionLog(capture, save_log=save_log)
    if log.save_log and log.root is not None:
        print_status(f'Log directory: {log.root.resolve()}')
    args = SimpleNamespace(vid=a.vid, pid=a.pid, interface=a.interface,
                           timeout=2500, link_model=0, vintage=a.vintage,
                           m1=a.m1, m2=a.m2)
    result = {"action": a.action, "bank": a.bank if a.action != "page" else "ap-eeprom-page",
              "vintage": bool(a.vintage),
              "m1": bool(a.m1),
              "m2": bool(a.m2),
              "complete": False, "device_write_attempted": False,
              "device_write_acknowledged": False}
    code = 1
    failure = None
    try:
        with OMFLink(args, log) as link:
            time.sleep(a.delay)
            before = transact(link, log, body, destination, size, "before")
            result["before_hex"] = before.hex()
            result["before_sha256"] = hashlib.sha256(before).hexdigest()
            address = a.page * 16 if a.action == 'page' else a.offset
            target_label = a.bank if a.action != 'page' else 'eeprom'
            if console_hex:
                print_hex(before, address, label=f'BEFORE {target_label}' if a.action == 'write' else f'DATA {target_label}')
            if a.action == "write":
                log.save("target.bin", data)
                try:
                    Commit(link, log, result, transact, nv_body, a.delay,
                           vintage=a.vintage, m1=a.m1, m2=a.m2).write(
                        a.bank, a.offset, data, before)
                finally:
                    if console_hex and 'readback_hex' in result:
                        readback = bytes.fromhex(result['readback_hex'])
                        print_hex(readback, address, label=f'READBACK {target_label}', ok=readback == data)
            result["complete"] = True
            code = 0
    except (Exception, KeyboardInterrupt) as exc:
        failure = exc
        result["error"] = f"{type(exc).__name__}: {exc}"
        if isinstance(exc, KeyboardInterrupt):
            code = 130
    finally:
        result["usb_cleanup"] = log.cleanup
        if not log.cleanup or (log.cleanup["errors"] and not log.cleanup.get("shutdown_acknowledged")):
            result["complete"], code = False, 1
        log.result("result.log", result)
        if result["complete"]:
            if a.action == "write":
                operation = "commit" if result.get("commit_verified") else "write"
                message = f"{a.bank} NV {operation} verified ({size:,} bytes)"
            else:
                target = "EEPROM page" if a.action == "page" else f"{a.bank} NV"
                message = f"{target} read: {size:,} bytes"
            if a.output is not None:
                message += f" -> {capture}"
            print_status(message)
        else:
            errors = log.cleanup["errors"] if log.cleanup else []
            if isinstance(failure, KeyboardInterrupt):
                reason = "interrupted"
            elif failure is not None:
                reason = error_text(failure)
            else:
                reason = ", ".join(errors) or "USB cleanup not confirmed"
            print_status(f"NV {a.action} failed: {reason}", file=sys.stderr, ok=False)
    return code


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
