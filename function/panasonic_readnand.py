import argparse
from common.cli import print_cli_error, run_cli
from contextlib import nullcontext
import errno
import hashlib
import os
from pathlib import Path
import re
import struct
import sys

from common.io import write_record, print_hex, print_status
from protocol.omf.diagnostic import (DiagnosticError, DiagnosticSession, checked_data,
    common_parser, new_capture, save_report, validate_options)
from protocol.omf.panasonic_sd import add_vintage_argument, is_vintage

SECTOR_SIZE = 512
PAGE_SIZE = 4096
BLOCK_SIZE = PAGE_SIZE * 64
ADDRESS_LIMIT = BLOCK_SIZE * 4096
VINTAGE_PAGE_SIZE = 2048
VINTAGE_BLOCK_SIZE = VINTAGE_PAGE_SIZE * 64
VINTAGE_ADDRESS_LIMIT = VINTAGE_BLOCK_SIZE * 1024


def hex_number(value):
    if not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+', value):
        raise argparse.ArgumentTypeError('use HEX digits, optionally prefixed with 0x')
    return int(value, 16)


def geometry(vintage=False):
    if vintage:
        return VINTAGE_PAGE_SIZE, VINTAGE_BLOCK_SIZE, VINTAGE_ADDRESS_LIMIT
    return PAGE_SIZE, BLOCK_SIZE, ADDRESS_LIMIT


def validate_range(address, length, *, vintage=False):
    _, _, limit = geometry(vintage)
    if address < 0 or length <= 0 or address + length > limit:
        raise DiagnosticError(f'NAND range must have positive length and fit 0..{limit-1:#x}')


def nand_payload(sector_address, *, vintage=False):
    validate_range(sector_address, SECTOR_SIZE, vintage=vintage)
    if sector_address % SECTOR_SIZE:
        raise DiagnosticError('internal NAND request address must be sector aligned')
    page_size, block_size, _ = geometry(vintage)
    block, within_block = divmod(sector_address, block_size)
    page, within_page = divmod(within_block, page_size)
    if vintage:
        return struct.pack('<HBBB', block, page, within_page // SECTOR_SIZE, 1)
    return struct.pack('<BHBBB', 0, block, page, within_page // SECTOR_SIZE, 1)


def read_range(session, address, length, *, vintage=None):
    use_vintage = is_vintage(getattr(session, 'args', None)) if vintage is None else bool(vintage)
    validate_range(address, length, vintage=use_vintage)
    end = address + length
    first_sector = address // SECTOR_SIZE * SECTOR_SIZE
    for source in range(first_sector, end, SECTOR_SIZE):
        row = session.exchange(0x4F, 0x13, nand_payload(source, vintage=use_vintage))
        data = checked_data(row, 528)
        start, stop = max(address, source), min(end, source + SECTOR_SIZE)
        yield start, source, data[start-source:stop-source]


def publish(partial, output):
    try:
        os.link(partial, output)
    except OSError as error:
        if error.errno not in (errno.EPERM, errno.EACCES, errno.ENOSYS, errno.EOPNOTSUPP) and getattr(error, 'winerror', None) not in (1, 50):
            raise
        with partial.open('rb') as source, output.open('xb') as target:
            while data := source.read(1024*1024):
                if target.write(data) != len(data):
                    raise OSError('short output publication write')
            target.flush()
            os.fsync(target.fileno())
    partial.unlink()


def parser():
    common, defaults = common_parser(0)
    command = argparse.ArgumentParser(description='Read Panasonic NAND main area (HEX address/length).', parents=[common])
    command._defaults.update(defaults)
    add_vintage_argument(command, default=False)
    command.add_argument('--address', type=hex_number, required=True,
                         help='physical NAND byte offset in HEX')
    command.add_argument('--length', type=hex_number, required=True,
                         help='byte count in HEX')
    command.add_argument('--output', type=Path,
                         help='output binary file (omit to print HEX/ASCII)')
    return command


def run(args):
    validate_options(args)
    vintage = is_vintage(args)
    validate_range(args.address, args.length, vintage=vintage)
    output = args.output.resolve() if args.output is not None else None
    partial = output.with_name(output.name + '.partial') if output else None
    if output and (output.exists() or partial.exists()):
        raise DiagnosticError('output or .partial file already exists')
    folder, log = new_capture(args, 'pana-read-nand', required=False)
    if folder is not None:
        output = output or (folder/'data.bin').resolve()
        partial = partial or output.with_name(output.name + '.partial')
        if output.parent == folder.resolve() and output.name in ('result.log', 'chunks.index', 'events.log'):
            raise DiagnosticError('output conflicts with session metadata')
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
    result = {'completed': False, 'command': '4F/13', 'address': args.address,
        'length': args.length, 'physical_main_area': True, 'read_path': 1,
        'sector_size': SECTOR_SIZE, 'page_size': geometry(vintage)[0], 'pages_per_block': 64,
        'vintage': vintage, 'includes_oob': False,
        'device_write_commands': 0, 'mode_changes': 0, 'bytes_read': 0, 'sectors_read': 0,
        'output': str(output) if output is not None else None,
        'partial_file': str(partial) if partial is not None else None,
        'capture': str(folder.resolve()) if folder is not None else None,
        'console_hex': args.output is None}
    if folder is not None:
        save_report(folder/'result.log', result)
    digest = hashlib.sha256()
    try:
        from common.progress import bar as progress_bar
        stream_cm = partial.open('xb') if partial is not None else nullcontext()
        journal_cm = (folder/'chunks.index').open('xb') if folder is not None else nullcontext()
        with stream_cm as stream, journal_cm as journal:
            with DiagnosticSession(args, log) as session:
                result['usb_device'] = {'vid': session.dev.idVendor, 'pid': session.dev.idProduct,
                    'control_interface': session.candidate['control_interface']}
                with progress_bar(total=args.length, unit='B', unit_scale=True, unit_divisor=1024,
                                  desc='NAND', no_progress=getattr(args, 'no_progress', False)) as bar:
                    for start, source, data in read_range(session, args.address, args.length):
                        if stream is not None and stream.write(data) != len(data):
                            raise OSError('short local NAND write')
                        digest.update(data)
                        result['bytes_read'] += len(data)
                        result['sectors_read'] += 1
                        if journal is not None:
                            write_record(journal, {'source': source, 'address': start, 'length': len(data),
                                'sha256': hashlib.sha256(data).hexdigest()})
                        if args.output is None:
                            print_hex(data, start, label='DATA' if result['sectors_read'] == 1 else None)
                        bar.update(len(data))
                        if result['sectors_read'] % 64 == 0:
                            if stream is not None:
                                stream.flush()
                            if folder is not None:
                                save_report(folder/'result.log', result)
            if stream is not None:
                stream.flush()
                os.fsync(stream.fileno())
            if journal is not None:
                journal.flush()
                os.fsync(journal.fileno())
        if not log.cleanup or log.cleanup['errors']:
            raise DiagnosticError('USB cleanup not confirmed')
        if result['bytes_read'] != args.length or (partial is not None and partial.stat().st_size != args.length):
            raise DiagnosticError('NAND output length mismatch')
        if partial is not None:
            publish(partial, output)
        result.update(completed=True, sha256=digest.hexdigest())
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        result['usb_cleanup'] = log.cleanup
        if folder is not None:
            save_report(folder/'result.log', result)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = run(args)
        size = result["bytes_read"]
        if args.output is None:
            print_status(f"NAND read: {size:,} bytes")
        else:
            print_status(f"Saved {size:,} bytes: {result['output']}")
        return 0
    except KeyboardInterrupt:
        print_status('Interrupted', file=sys.stderr, ok=False)
        return 130
    except Exception as error:
        print_cli_error(error, verbose=args.verbose)
        return 1


if __name__ == '__main__':
    raise SystemExit(run_cli(main))
