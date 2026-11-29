#!/usr/bin/env python3
from __future__ import annotations
from common.textlog import write_report
from common.io import logging_enabled, configure_logging, print_hex, print_status

import argparse
from common.cli import print_cli_error, run_cli
import hashlib
import os
from pathlib import Path
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
from protocol.omf.link import OMFLink, ToolLog, wire_frame
from protocol.omf.diagnostic import DiagnosticSession, DiagnosticError
from protocol.omf.panasonic_sd import add_vintage_argument, is_vintage, test_mode_operation
import protocol.omf.usb_core as usb

LIMITS = {"acpu": 0xE200, "noclear": 0xFC90, "ccpu": 0x10000}
WRITE_LIMITS = {**LIMITS, "ccpu": 0x8000}
VINTAGE_LIMITS = {"acpu": 0xA100, "noclear": 0xA2E0, "ccpu": 0x10000}
VINTAGE_WRITE_LIMITS = {**VINTAGE_LIMITS, "ccpu": 0x8000}
GROUPS = {"acpu": 0, "noclear": 3, "ccpu": 0}
DESTINATIONS = {"acpu": 0xE0, "noclear": 0xE0, "ccpu": 0xE4}


class NVError(RuntimeError):
    pass


def integer(text):
    return int(text, 0)


def bank_limit(bank, *, writing=False, vintage=False):
    if vintage:
        limits = VINTAGE_WRITE_LIMITS if writing else VINTAGE_LIMITS
    else:
        limits = WRITE_LIMITS if writing else LIMITS
    if bank not in limits:
        raise NVError(f"unknown NV bank: {bank}")
    return limits[bank]


def validate_range(bank, offset, length, writing=False, *, vintage=False):
    limit = bank_limit(bank, writing=writing, vintage=vintage)
    if offset < 0 or length < 1 or offset + length > limit:
        raise NVError(f"{bank}: {'write' if writing else 'read'} range must fit "
                      f"0..{limit-1:#x}, with positive length")


def request(bank, offset, length, correlation, data=None, *, vintage=False):
    validate_range(bank, offset, length, writing=data is not None, vintage=vintage)
    if length > 256 or not 1 <= correlation <= 255:
        raise NVError("single request length must be 1..256; correlation must be 1..255")
    if data is not None and len(data) != length:
        raise NVError("write length mismatch")
    body = bytes((correlation, 0x10, GROUPS[bank], 1 if data is not None else 2, 0))
    body += struct.pack("<HH", offset, length)
    if data is not None:
        body += data
    return wire_frame(body, da=DESTINATIONS[bank], sa=0xE1, pd=0x40)


class NVSession(OMFLink):
    def __init__(self, args, log):
        super().__init__(args, log)
        self.decoder = usb.WireDecoder(max_body=0x800)
        self.counter = 0
        self.last_completed = None
        self.request_pending = False
        self.mid = 0

    def reset_after_mode_change(self, args, log):
        self.__init__(args, log)

    def mode_exchange(self, *args, **kwargs):
        self.mid = self.counter
        try:
            return DiagnosticSession.exchange(self, *args, **kwargs)
        finally:
            self.counter = self.mid

    def exchange(self, bank, offset, length, data=None):
        vintage = is_vintage(getattr(self, "args", None))
        validate_range(bank, offset, length, writing=data is not None, vintage=vintage)
        if bank == "ccpu":
            request(bank, offset, length, 1, data, vintage=vintage)
            self.exchange("acpu", 0, 1)
            cor = self.counter
            self.log.add("ccpu_correlation_sync", correlation=cor,
                         source="ACPU offset 0 read, length 1")
        else:
            self.counter = self.counter % 255 + 1
            cor = self.counter
        if self.last_completed is not None:
            left = self.args.interval - (time.monotonic() - self.last_completed)
            if left > 0:
                time.sleep(left)
        raw = request(bank, offset, length, cor, data, vintage=vintage)
        cmd, group = (1 if data is not None else 2), GROUPS[bank]
        self.request_pending = True
        usb.write_bulk(self.dev, self.candidate, raw, self.args.timeout, self.log,
                       f"NV {bank} {group:02x}/{cmd:02x} offset={offset:#x} length={length}")
        deadline = time.monotonic() + self.args.response_timeout
        while time.monotonic() < deadline:
            frame = self.next_frame(max(.001, deadline - time.monotonic()))
            body = bytes.fromhex(frame["body_hex"])
            if (frame["da"], frame["sa"], frame["pd"]) != (0xE1, DESTINATIONS[bank], 0x40) or body[:2] != bytes((cor, 0x10)):
                self.log.add("unmatched_nv_frame", **frame)
                continue
            if len(body) >= 6 and body[2] in (0xFE, 0xFF) and body[4:6] != bytes(2):
                if frame['body_length'] == len(body):
                    self.request_pending = False
                    self.last_completed = time.monotonic()
                raise NVError(f"device rejected command: {body.hex()}")
            if body[2:4] != bytes((group | 0x80, cmd)):
                self.log.add("unmatched_nv_frame", **frame)
                continue
            if len(body) < 6 or frame['body_length'] != len(body):
                raise NVError("short correlated NV response")
            status = int.from_bytes(body[4:6], "little")
            if status:
                self.last_completed = time.monotonic()
                self.request_pending = False
                raise NVError(f"NV {group:02x}/{cmd:02x} rejected: status={status:04x}")
            expected = 0 if data is not None else length
            if len(body) != 6 + expected or frame["body_length"] != len(body):
                raise NVError(f"NV reply length mismatch: expected {expected} data bytes, got {len(body)-6}")
            self.last_completed = time.monotonic()
            self.request_pending = False
            self.log.add("nv_reply", bank=bank, offset=offset, length=length, command=cmd,
                         correlation=cor, status="0000", data_length=expected)
            return body[6:]
        raise TimeoutError("NV response timeout")

    def read_range(self, bank, offset, length, progress=None, destination=None):
        validate_range(bank, offset, length, vintage=is_vintage(getattr(self, "args", None)))
        data = bytearray()
        for pos in range(0, length, self.args.chunk):
            chunk = self.exchange(bank, offset + pos, min(self.args.chunk, length - pos))
            if destination is not None:
                destination.write(chunk)
                destination.flush()
            data.extend(chunk)
            if progress is not None:
                progress.update(len(chunk))
        return bytes(data)


def plan(args):
    vintage = is_vintage(args)
    data = None
    if args.command == "write":
        options = [getattr(args, "data", None), getattr(args, "hex_data", None), getattr(args, "input", None)]
        if sum(x is not None for x in options) != 1:
            raise NVError("write requires exactly one of --data, positional hex data, or --input")
        data = Path(args.input).read_bytes() if args.input else bytes.fromhex(args.data if args.data is not None else args.hex_data)
        if not data:
            raise NVError("empty write")
    bank = args.bank or "acpu"
    offset = args.offset
    length = len(data) if data is not None else getattr(args, "length", None)
    if length is None and args.command == "dump":
        length = bank_limit(bank, vintage=vintage) - offset
    if length is None:
        raise NVError("read requires a length")
    validate_range(bank, offset, length, writing=data is not None, vintage=vintage)
    return {"model": "Panasonic", "vintage": vintage, "bank": bank, "offset": offset, "length": length,
            "chunk": args.chunk,
            "data_sha256": hashlib.sha256(data).hexdigest() if data is not None else None}, data


def new_bytes(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())


def write_verified(session, target, data, capture, result, *, expected_before=None):
    bank, offset, length = target["bank"], target["offset"], target["length"]
    before = session.read_range(bank, offset, length)
    new_bytes(capture / "before.bin", before)
    new_bytes(capture / "target.bin", data)
    if getattr(session.args, 'output', None) is None:
        print_hex(before, offset, label=f'BEFORE {bank}')
    result.update(before_file="before.bin", before_sha256=hashlib.sha256(before).hexdigest(),
                  write_bytes_attempted=0, write_bytes_acknowledged=0, readback_verified=False)
    write_report(capture / 'result.log', result)
    if expected_before is not None and before != expected_before:
        raise NVError('NV changed during test-mode entry')
    for pos in range(0, length, session.args.chunk):
        part = data[pos:pos + session.args.chunk]
        result["write_bytes_attempted"] += len(part)
        write_report(capture / 'result.log', result)
        session.exchange(bank, offset + pos, len(part), part)
        result["write_bytes_acknowledged"] += len(part)
        write_report(capture / 'result.log', result)
    after = session.read_range(bank, offset, length)
    new_bytes(capture / "after.bin", after)
    if getattr(session.args, 'output', None) is None:
        print_hex(after, offset, label=f'READBACK {bank}', ok=after == data)
    result["after_sha256"] = hashlib.sha256(after).hexdigest()
    result["readback_verified"] = after == data
    if after != data:
        raise NVError("NV readback differs")


def write_test_mode_verified(session, target, data, capture, result):
    bank = target['bank']
    before = session.read_range(bank, target['offset'], target['length'])
    new_bytes(capture / 'before_mode.bin', before)
    result.update(before_mode_file='before_mode.bin',
                  before_mode_sha256=hashlib.sha256(before).hexdigest(),
                  normal_mode_readback_verified=False)
    write_report(capture / 'result.log', result)
    with test_mode_operation(session, result, capture, normal_after=True):
        write_verified(session, target, data, capture, result, expected_before=before)
    if not result['test_mode']['exit_confirmed']:
        raise NVError('Normal mode not confirmed')
    after = session.read_range(bank, target['offset'], target['length'])
    new_bytes(capture / 'after_normal.bin', after)
    if getattr(session.args, 'output', None) is None:
        print_hex(after, target['offset'], label=f'READBACK {bank} NORMAL MODE', ok=after == data)
    result.update(after_normal_file='after_normal.bin',
                  after_normal_sha256=hashlib.sha256(after).hexdigest(),
                  normal_mode_readback_verified=after == data)
    write_report(capture / 'result.log', result)
    if after != data:
        raise NVError('Normal-mode readback differs')


def run(args):
    from common.cli import require_usb_ids
    require_usb_ids(args)
    if not 1 <= args.chunk <= 256 or not 0 <= args.interval <= 60:
        raise NVError("--chunk must be 1..256; --interval must be 0..60 seconds")
    if not 1 <= args.timeout <= 60000 or not .01 <= args.response_timeout <= 120:
        raise NVError("invalid timeout")
    target, data = plan(args)
    if args.command == "write" and not args.yes:
        raise NVError("write requires --yes")
    output = Path(args.output) if getattr(args, "output", None) else None
    partial = output.with_name(output.name + ".partial") if output else None
    if output and (output.exists() or partial.exists()):
        raise NVError("output or .partial file already exists")
    save_log = getattr(args, "savelog", False) or logging_enabled()
    if args.session_dir is not None:
        capture = Path(args.session_dir)
    elif data is not None or save_log:
        capture = ROOT / "captures" / ("pana-nv-" + str(time.time_ns()))
    else:
        capture = None
    if capture is not None:
        capture.mkdir(parents=True, exist_ok=False)
    log = ToolLog(capture, save_log=save_log, verbose=args.verbose)
    if log.save_log and capture is not None:
        print_status(f'Log directory: {capture.resolve()}')
    result = {"completed": False, "plan": target, "capture": str(capture.resolve()) if capture is not None else None}
    try:
        with NVSession(args, log) as session:
            result["usb_device"] = {"vid": session.dev.idVendor, "pid": session.dev.idProduct,
                                    "control_interface": session.candidate["control_interface"]}
            if data is not None:
                if target['bank'] in ('acpu', 'noclear'):
                    write_test_mode_verified(session, target, data, capture, result)
                else:
                    write_verified(session, target, data, capture, result)
                if output:
                    verified_file = capture / ('after_normal.bin' if target['bank'] in ('acpu', 'noclear') else 'after.bin')
                    new_bytes(output, verified_file.read_bytes())
            else:
                from common.progress import bar as progress_bar
                if output:
                    output.parent.mkdir(parents=True, exist_ok=True)
                with progress_bar(total=target["length"], unit="B", unit_scale=True, unit_divisor=1024,
                                  desc=f'{target["bank"]} NV', no_progress=getattr(args, 'no_progress', False)) as bar:
                    if partial:
                        with partial.open("xb") as f:
                            returned = session.read_range(target["bank"], target["offset"], target["length"], bar, f)
                            os.fsync(f.fileno())
                    else:
                        returned = session.read_range(target["bank"], target["offset"], target["length"], bar)
                if capture is not None:
                    new_bytes(capture / "data.bin", returned)
                if output:
                    new_bytes(output, returned)
                    partial.unlink()
                else:
                    print_hex(returned, target['offset'], label=f"DATA {target['bank']}")
                result.update(data_length=len(returned), data_sha256=hashlib.sha256(returned).hexdigest(),
                              data_file="data.bin" if capture is not None else None,
                              output=str(output.resolve()) if output else None)
                if len(returned) <= 256:
                    result["data_hex"] = returned.hex(" ")
        result["completed"] = True
    except BaseException as e:
        result.update(error=repr(e), completed=False)
        raise
    finally:
        if capture is not None:
            write_report(capture / 'result.log', result)
    return result


def parser():
    common = argparse.ArgumentParser(add_help=False)
    add_vintage_argument(common)
    s = argparse.SUPPRESS
    for flag, kwargs in [
        ("--vid", {"type": integer}), ("--pid", {"type": integer}), ("--interface", {"type": int}),
        ("--timeout", {"type": int}), ("--response-timeout", {"type": float}),
        ("--interval", {"type": float}), ("--chunk", {"type": integer}),
        ("--bank", {"choices": tuple(LIMITS)}),
        ("--session-dir", {"type": Path}), ("--link-model", {"type": int, "choices": (0, 1)}),
        ("--no-progress", {"action": "store_true"}), ("--verbose", {"action": "store_true"}),
        ("-savelog", {"action": "store_true"}),
    ]:
        common.add_argument(flag, default=s, **kwargs)
    p = argparse.ArgumentParser(description='Read or write Panasonic NV.', parents=[common])
    p._defaults.update(vid=None, pid=None, interface=0,  timeout=5000, response_timeout=15., savelog=False,
                   interval=1., chunk=256, bank=None, session_dir=None, link_model=0,
                   no_progress=False, verbose=False, vintage=False)
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("read", "write", "dump"):
        q = sub.add_parser(name, parents=[common])
        q.add_argument("offset", type=integer)
        if name == "read":
            q.add_argument("length", type=integer)
            q.add_argument("--output", type=Path)
        if name == "dump":
            q.add_argument("--length", type=integer)
            q.add_argument("--output", type=Path, help="output file (omit to print HEX/ASCII)")
        if name == "write":
            q.add_argument("--output", type=Path, help="save readback bytes (omit to print HEX/ASCII)")
            q.add_argument("hex_data", nargs="?")
            q.add_argument("--data")
            q.add_argument("--input", type=Path)
            q.add_argument("--yes", action="store_true",
                           help="confirm NV write")
    return p


def main():
    command_parser = parser()
    args = command_parser.parse_args()
    from common.cli import require_usb_ids
    require_usb_ids(args, command_parser)
    args.savelog = args.savelog or logging_enabled()
    configure_logging(args.savelog)
    try:
        result = run(args)
        bank = result['plan']['bank']
        size = result['plan']['length']
        if args.command == 'write':
            message = f"{bank} NV write verified ({size:,} bytes)"
        else:
            message = f"{bank} NV read: {size:,} bytes"
        if args.output:
            message += f" -> {args.output}"
        print_status(message)
        return 0
    except (NVError, DiagnosticError, ValueError, OSError, TimeoutError, usb.OMFTransportError) as e:
        print_cli_error(e, verbose=args.verbose)
        return 1
    except KeyboardInterrupt:
        print_status("Interrupted", file=sys.stderr, ok=False)
        return 130




if __name__ == "__main__":
    raise SystemExit(run_cli(main))
