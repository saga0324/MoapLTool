import argparse
from common.cli import print_cli_error, run_cli
from contextlib import ExitStack
from dataclasses import dataclass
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


@dataclass(frozen=True)
class Layout:
    page_size: int
    blocks: int
    volume: int = 0
    vintage: bool = False

    @property
    def capacity(self):
        return self.page_size * 64 * self.blocks


def layout_for(args):
    vintage = is_vintage(args)
    if vintage:
        if args.volume or args.page_size not in (None, 2048):
            raise DiagnosticError('--vintage only supports volume 0 and 2048-byte pages')
        page, blocks = VINTAGE_PAGE_SIZE, 1024
    elif (args.vid, args.pid) == (0x04DA, 0x21CD):
        page, blocks = 2048, (4096, 2048)[args.volume]
    else:
        if args.full and args.blocks is None:
            raise DiagnosticError('specify --blocks for a full dump on this device')
        page, blocks = PAGE_SIZE, 4096
    if args.blocks is not None and not 1 <= args.blocks <= (1024 if vintage else 65536):
        raise DiagnosticError('invalid block count for NAND protocol')
    return Layout(args.page_size or page, args.blocks or blocks, args.volume, vintage)


def geometry(vintage=False):
    if vintage:
        return VINTAGE_PAGE_SIZE, VINTAGE_BLOCK_SIZE, VINTAGE_ADDRESS_LIMIT
    return PAGE_SIZE, BLOCK_SIZE, ADDRESS_LIMIT


def validate_range(address, length, *, vintage=False, layout=None):
    limit = layout.capacity if layout else geometry(vintage)[2]
    if address < 0 or length <= 0 or address + length > limit:
        raise DiagnosticError(f'NAND range must have positive length and fit 0..{limit-1:#x}')


def nand_payload(sector_address, *, vintage=False, layout=None):
    validate_range(sector_address, SECTOR_SIZE, vintage=vintage, layout=layout)
    if sector_address % SECTOR_SIZE:
        raise DiagnosticError('internal NAND request address must be sector aligned')
    page_size = layout.page_size if layout else geometry(vintage)[0]
    block, within_block = divmod(sector_address, page_size * 64)
    page, within_page = divmod(within_block, page_size)
    use_vintage = layout.vintage if layout else vintage
    if use_vintage:
        return struct.pack('<HBBB', block, page, within_page // SECTOR_SIZE, 1)
    return struct.pack('<BHBBB', layout.volume if layout else 0, block, page, within_page // SECTOR_SIZE, 1)


def read_range(session, address, length, *, vintage=None, layout=None, include_oob=False):
    use_vintage = is_vintage(getattr(session, 'args', None)) if vintage is None else bool(vintage)
    validate_range(address, length, vintage=use_vintage, layout=layout)
    end = address + length
    first_sector = address // SECTOR_SIZE * SECTOR_SIZE
    for source in range(first_sector, end, SECTOR_SIZE):
        payload = nand_payload(source, vintage=use_vintage, layout=layout)
        data = checked_data(session.exchange(0x4F, 0x13, payload), 528)
        start, stop = max(address, source), min(end, source + SECTOR_SIZE)
        chunk = (start, source, data[start-source:stop-source])
        yield (*chunk, data[SECTOR_SIZE:]) if include_oob else chunk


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
    command = argparse.ArgumentParser(description='Read Panasonic NAND main data and optional OOB.', parents=[common])
    command._defaults.update(defaults)
    add_vintage_argument(command, default=False)
    command.set_defaults(interval=None)
    command.add_argument('--volume', type=int, choices=(0, 1), default=0)
    command.add_argument('--page-size', type=int, choices=(2048, 4096), help='main bytes per page')
    command.add_argument('--blocks', type=int, help='volume capacity in 64-page blocks (decimal, required for unknown devices with --full)')
    command.add_argument('--full', action='store_true', help='dump entire volume and companion OOB file')
    command.add_argument('--oob', '--oob-output', type=Path, help='spare file, 16 bytes per sector')
    command.add_argument('--address', type=hex_number,
                         help='physical NAND byte offset in HEX')
    command.add_argument('--length', type=hex_number,
                         help='byte count in HEX')
    command.add_argument('--output', type=Path,
                         help='output binary file (omit to print HEX/ASCII)')
    return command


def run(args):
    if args.interval is None:
        args.interval = 0 if args.full else 0.25
    validate_options(args)
    layout = layout_for(args)
    vintage = layout.vintage
    if args.full:
        if args.address is not None or args.length is not None:
            raise DiagnosticError('--full cannot be combined with --address or --length')
        address, length = 0, layout.capacity
    else:
        if args.address is None or args.length is None:
            raise DiagnosticError('provide --address and --length or use --full')
        address, length = args.address, args.length
    validate_range(address, length, layout=layout)
    if (args.full or args.oob) and not args.output:
        raise DiagnosticError('--full and --oob require --output')
    output = args.output.resolve() if args.output else None
    oob = args.oob.resolve() if args.oob else (output.with_suffix('.oob') if args.full else None)
    if oob and (address % SECTOR_SIZE or length % SECTOR_SIZE):
        raise DiagnosticError('OOB requires a sector-aligned address and length')
    folder, log = new_capture(args, 'pana-read-nand', required=False)
    if folder is not None:
        output = output or (folder/'data.bin').resolve()
    partial = output.with_name(output.name + '.partial') if output else None
    spare_partial = oob.with_name(oob.name + '.partial') if oob else None
    paths = [path for path in (output, partial, oob, spare_partial) if path]
    if len(set(paths)) != len(paths):
        raise DiagnosticError('main and OOB output paths must be distinct')
    for path in paths:
        if folder and path.parent == folder.resolve() and path.name in ('result.log', 'chunks.index', 'events.log'):
            raise DiagnosticError('output conflicts with session metadata')
        if path.exists() or path.is_symlink():
            raise DiagnosticError(f'output or .partial file already exists: {path}')
        path.parent.mkdir(parents=True, exist_ok=True)
    result = {'completed': False, 'command': '4F/13', 'address': address,
        'length': length, 'physical_main_area': True, 'read_path': 1,
        'sector_size': SECTOR_SIZE, 'page_size': layout.page_size, 'pages_per_block': 64,
        'vintage': vintage, 'includes_oob': bool(oob), 'volume': layout.volume,
        'blocks': layout.blocks, 'full': args.full, 'oob_bytes': 0,
        'oob_output': str(oob) if oob else None,
        'device_write_commands': 0, 'mode_changes': 0, 'bytes_read': 0, 'sectors_read': 0,
        'output': str(output) if output is not None else None,
        'partial_file': str(partial) if partial is not None else None,
        'capture': str(folder.resolve()) if folder is not None else None,
        'console_hex': args.output is None}
    if folder is not None:
        save_report(folder/'result.log', result)
    digest = hashlib.sha256()
    spare_digest = hashlib.sha256()
    try:
        from common.progress import bar as progress_bar
        with ExitStack() as stack:
            stream = stack.enter_context(partial.open('xb')) if partial else None
            spare = stack.enter_context(spare_partial.open('xb')) if oob else None
            journal = stack.enter_context((folder/'chunks.index').open('xb')) if folder else None
            with DiagnosticSession(args, log) as session:
                result['usb_device'] = {'vid': session.dev.idVendor, 'pid': session.dev.idProduct,
                    'control_interface': session.candidate['control_interface']}
                with progress_bar(total=length, unit='B', unit_scale=True, unit_divisor=1024,
                                  desc='NAND', no_progress=getattr(args, 'no_progress', False)) as bar:
                    for start, source, data, extra in read_range(
                            session, address, length, layout=layout, include_oob=True
                    ):
                        if spare is not None:
                            if spare.write(extra) != len(extra):
                                raise OSError('short local OOB write')
                            spare_digest.update(extra)
                            result['oob_bytes'] += len(extra)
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
                            if spare is not None:
                                spare.flush()
                            if folder is not None:
                                save_report(folder/'result.log', result)
            if stream is not None:
                stream.flush()
                os.fsync(stream.fileno())
            if spare is not None:
                spare.flush()
                os.fsync(spare.fileno())
            if journal is not None:
                journal.flush()
                os.fsync(journal.fileno())
        if not log.cleanup or log.cleanup['errors']:
            raise DiagnosticError('USB cleanup not confirmed')
        if result['bytes_read'] != length or (partial is not None and partial.stat().st_size != length):
            raise DiagnosticError('NAND output length mismatch')
        if oob:
            if spare_partial.stat().st_size != length // SECTOR_SIZE * 16:
                raise DiagnosticError('OOB output length mismatch')
            result['oob_sha256'] = spare_digest.hexdigest()
            publish(spare_partial, oob)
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
        if result['includes_oob']:
            print_status(f"Saved {result['oob_bytes']:,} OOB bytes: {result['oob_output']}")
            print_status(f"SHA256 main={result['sha256']} oob={result['oob_sha256']}")
        return 0
    except KeyboardInterrupt:
        print_status('Interrupted', file=sys.stderr, ok=False)
        return 130
    except Exception as error:
        print_cli_error(error, verbose=args.verbose)
        return 1


if __name__ == '__main__':
    raise SystemExit(run_cli(main))
