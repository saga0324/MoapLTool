#!/usr/bin/env python3
from __future__ import annotations

import argparse
from contextlib import nullcontext
import errno
import hashlib
import os
from pathlib import Path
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
from protocol.omf.panasonic_sd import add_vintage_argument, is_vintage, mode_flag_offset, test_mode_operation


def sector_payload(lba):
    if not 0 <= lba < 2**32:
        raise DiagnosticError('LBA must fit uint32')
    return struct.pack('<I', lba)


def make_plan(args):
    vintage = is_vintage(args)
    if args.command != 'emmc-dump':
        raise DiagnosticError('unsupported command')
    if vintage:
        raise DiagnosticError('vintage Panasonic OMF has no 4F/1E eMMC command')
    if args.size is not None:
        if args.size <= 0 or args.size % 512:
            raise DiagnosticError('--size must be positive and divisible by 512')
        count = args.size // 512
    else:
        count = args.sectors
    if count is None or count <= 0 or args.start_lba < 0 or args.start_lba + count > 2**32:
        raise DiagnosticError('invalid start LBA/sector count')
    group, command, payload = 0x4F, 0x1E, sector_payload(args.start_lba)
    operation_wire_hex = wire_frame(bytes((1, 16, group, command)) + payload, da=0xE0, sa=0xE1, pd=0x40).hex()
    flag_read = bytes((1, 16, 0, 2, 0)) + struct.pack('<HH', mode_flag_offset(args), 1)
    info = {
        'start_lba': args.start_lba,
        'sectors': count,
        'length': count * 512,
        'sector_size': 512,
        'native_test_mode_required': True,
        'command': args.command,
        'omf': f'{group:02X}/{command:02X}',
        'payload_hex': payload.hex(),
        'vintage': vintage,
        'operation_wire_template_hex': operation_wire_hex,
        'first_wire_hex': wire_frame(flag_read, da=0xE0, sa=0xE1, pd=0x40).hex(),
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
    step = 512
    index_cm = (folder / 'chunks.index').open('xb') if folder is not None else nullcontext()
    with partial.open('xb') as f, index_cm as index:
        with progress_bar(
            total=plan['length'],
            unit='B',
            unit_scale=True,
            unit_divisor=1024,
            desc=args.command,
            no_progress=getattr(args, 'no_progress', False),
        ) as bar:
            for pos in range(0, plan['length'], step):
                size = min(step, plan['length'] - pos)
                source = plan['start_lba'] + pos // 512
                row = session.exchange(0x4F, 0x1E, sector_payload(source))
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
    folder, log = new_capture(args, 'pana-dump', required=False)
    result = {
        'tool': 'function.panasonic_dump',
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
            with test_mode_operation(session, result, folder):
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
    add_vintage_argument(common)
    defaults['vintage'] = False
    p = argparse.ArgumentParser(description='Dump Panasonic eMMC sectors to a binary file.', parents=[common])
    p._defaults.update(defaults)
    sub = p.add_subparsers(dest='command', required=True)
    emmc = sub.add_parser('emmc-dump', parents=[common], help='read raw eMMC sectors (4F/1E)')
    emmc.add_argument('--start-lba', type=integer, default=0)
    count = emmc.add_mutually_exclusive_group(required=True)
    count.add_argument('--sectors', type=integer)
    count.add_argument('--size', type=integer, help='byte count, multiple of 512')
    emmc.add_argument('--output', type=Path, required=True)
    return p


def main():
    args = parser().parse_args()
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
