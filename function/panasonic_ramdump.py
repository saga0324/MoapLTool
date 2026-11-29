#!/usr/bin/env python3
from __future__ import annotations

import argparse
from contextlib import nullcontext
import errno
import hashlib
import os
from pathlib import Path
import re
import struct
import sys
import time

from common.cli import print_cli_error, run_cli
from common.io import print_status, write_record
from protocol.omf.diagnostic import (
    DiagnosticError,
    DiagnosticSession,
    checked_data,
    common_parser,
    integer,
    new_capture,
    save_report,
    validate_options,
    wire_frame,
)
from protocol.omf.panasonic_sd import add_vintage_argument, is_vintage


def hex_number(value):
    if not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+', value):
        raise argparse.ArgumentTypeError('use hexadecimal digits, optionally prefixed with 0x')
    return int(value, 16)


def ram_payload(address, length):
    if not (0 <= address < 2**32 and 1 <= length <= 256 and address + length <= 2**32):
        raise DiagnosticError('RAM request must fit 32-bit space and contain 1..256 bytes')
    return bytes(2) + struct.pack('<IBH', address, 0, length)


def make_plan(args):
    vintage = is_vintage(args)
    if not (0 <= args.address < 2**32 and args.length > 0 and args.address + args.length <= 2**32):
        raise DiagnosticError('invalid RAM address/length')
    if not 1 <= args.chunk <= 256:
        raise DiagnosticError('--chunk must be 1..256')
    group, command = 1, 1
    payload = ram_payload(args.address, min(args.chunk, args.length))
    info = {
        'address': args.address,
        'length': args.length,
        'chunk': args.chunk,
        'physical_address': True,
        'command': 'ramdump',
        'omf': f'{group:02X}/{command:02X}',
        'payload_hex': payload.hex(),
        'vintage': vintage,
        'first_wire_hex': wire_frame(bytes((1, 16, group, command)) + payload, da=0xE0, sa=0xE1, pd=0x40).hex(),
    }
    return info, group, command, payload


def dump_range(session, args, plan, folder, result):
    from common.progress import bar as progress_bar

    output = args.output.resolve()
    partial = output.with_name(output.name + '.partial')
    if output.exists() or partial.exists():
        raise DiagnosticError('output or .partial file already exists')
    output.parent.mkdir(parents=True, exist_ok=True)
    result.update(output=str(output), partial_file=str(partial), bytes_read=0, data_complete=False)
    if folder is not None:
        save_report(folder / 'result.log', result)
    started = time.monotonic()
    digest = hashlib.sha256()
    step = args.chunk
    index_cm = (folder / 'chunks.index').open('xb') if folder is not None else nullcontext()
    with partial.open('xb') as f, index_cm as index:
        with progress_bar(
            total=plan['length'],
            unit='B',
            unit_scale=True,
            unit_divisor=1024,
            desc='ramdump',
            no_progress=getattr(args, 'no_progress', False),
        ) as bar:
            for pos in range(0, plan['length'], step):
                size = min(step, plan['length'] - pos)
                source = args.address + pos
                row = session.exchange(1, 1, ram_payload(source, size))
                data = checked_data(row, size)
                if f.write(data) != size:
                    raise OSError('short local file write')
                digest.update(data)
                result['bytes_read'] += size
                if index is not None:
                    write_record(
                        index,
                        {
                            'offset': pos,
                            'source': source,
                            'size': size,
                            'sha256': hashlib.sha256(data).hexdigest(),
                            'elapsed_seconds': row['elapsed_seconds'],
                        },
                    )
                bar.update(size)
                if (pos // step + 1) % 64 == 0:
                    f.flush()
                    if index is not None:
                        index.flush()
                    if folder is not None:
                        save_report(folder / 'result.log', result)
        f.flush()
        os.fsync(f.fileno())
    if partial.stat().st_size != plan['length']:
        raise DiagnosticError('local dump size mismatch')
    if output.exists():
        raise DiagnosticError('output appeared during transfer')
    try:
        os.link(partial, output)
    except OSError as error:
        if error.errno not in (errno.EPERM, errno.EACCES, errno.ENOSYS, errno.EOPNOTSUPP) and getattr(error, 'winerror', None) not in (1, 50):
            raise
        with partial.open('rb') as source_stream, output.open('xb') as target:
            while chunk := source_stream.read(1024 * 1024):
                if target.write(chunk) != len(chunk):
                    raise OSError('short local publication write')
            target.flush()
            os.fsync(target.fileno())
    partial.unlink()
    elapsed = time.monotonic() - started
    result.update(
        data_complete=True,
        sha256=digest.hexdigest(),
        transfer_seconds=elapsed,
        bytes_per_second=result['bytes_read'] / max(elapsed, 1e-9),
    )


def run(args):
    validate_options(args)
    plan, _, _, _ = make_plan(args)
    if args.output.exists() or args.output.with_name(args.output.name + '.partial').exists():
        raise DiagnosticError('output or .partial file already exists')
    folder, log = new_capture(args, 'pana-ramdump', required=False)
    result = {
        'tool': 'function.panasonic_ramdump',
        'plan': plan,
        'complete': False,
        'device_completion_confirmed': False,
        'capture': str(folder.resolve()) if folder is not None else None,
    }
    if folder is not None:
        save_report(folder / 'result.log', result)
    try:
        with DiagnosticSession(args, log) as session:
            result['device'] = {
                'vid': hex(session.dev.idVendor),
                'pid': hex(session.dev.idProduct),
                'endpoints': session.candidate,
            }
            dump_range(session, args, plan, folder, result)
            result['device_completion_confirmed'] = True
            result['received_bytes_verified'] = True
        result['complete'] = True
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        result['usb_cleanup'] = log.cleanup
        if folder is not None:
            save_report(folder / 'result.log', result)
    return result


def parser():
    common, defaults = common_parser(0)
    p = argparse.ArgumentParser(description='Dump Panasonic physical RAM (HEX address/length) to a binary file.', parents=[common])
    p._defaults.update(defaults)
    add_vintage_argument(p, default=False)
    p.add_argument('--address', type=hex_number, required=True, help='physical start address in HEX')
    p.add_argument('--length', type=hex_number, required=True, help='byte count in HEX')
    p.add_argument('--chunk', type=integer, default=256, help='1..256 bytes per read (default 256)')
    p.add_argument('--output', type=Path, required=True, help='output binary file')
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = run(args)
        print_status(f"Saved {result['bytes_read']:,} bytes: {result['output']}")
        return 0
    except KeyboardInterrupt:
        print_status('Interrupted', file=sys.stderr, ok=False)
        return 130
    except Exception as error:
        print_cli_error(error, verbose=args.verbose)
        return 1


if __name__ == '__main__':
    raise SystemExit(run_cli(main))
