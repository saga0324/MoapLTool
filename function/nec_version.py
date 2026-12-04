import sys

import argparse
from common.io import print_status
from common.cli import error_text, run_cli
from pathlib import Path
import time
from types import SimpleNamespace

from protocol.omf.link import OMFLink
from protocol.omf.nec_mode import add_nec_vintage_argument

INFO_READS = (
    ('device-model', 0x4D, 0x00, bytes.fromhex('10'), 10),
    ('rewrite-version', 0x4D, 0x00, bytes.fromhex('13'), 8),
)
from protocol.omf.nv_support import NEC_VINTAGE_INFO_READS, VersionLog, read_once
from common.cli import require_usb_ids

def vintage_version_fields(name, data):
    if name == 'rom-versions':
        return {
            'rom-version-a': f'{int.from_bytes(data[:2], "little"):04X}',
            'rom-version-c': f'{int.from_bytes(data[2:4], "little"):04X}',
        }
    if name == 'internal-versions':
        return {
            'manufacturing-version': '.'.join(f'{value:02X}' for value in data[:2]),
            'internal-version-a': '.'.join(f'{value:02X}' for value in data[2:6]),
            'internal-version-c': '.'.join(f'{value:02X}' for value in data[6:10]),
        }
    return {}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read NEC model identity and software rewrite version.')
    parser.add_argument('--vid', type=lambda s: int(s, 0), required=True)
    parser.add_argument('--pid', type=lambda s: int(s, 0), required=True)
    parser.add_argument('--interface', type=int, default=0)
    parser.add_argument('--output', type=Path, help='session directory (default: console only)')
    parser.add_argument('-savelog', '--savelog', action='store_true')
    parser.add_argument('--delay', type=float, default=1.5)
    add_nec_vintage_argument(parser, default=False)
    args = parser.parse_args(argv)
    require_usb_ids(args, parser)
    if not 0 <= args.interface <= 255:
        parser.error('--interface must be in 0..255')
    if args.delay < 1 or args.delay > 30:
        parser.error('--delay must be between 1 and 30 seconds')
    if args.output is not None:
        args.output.mkdir(parents=True, exist_ok=False)
    log = VersionLog(args.output, save_log=args.savelog)
    if log.save_log and log.root is not None:
        print_status(f'Log directory: {log.root.resolve()}', flush=True)
    options = SimpleNamespace(vid=args.vid, pid=args.pid, interface=args.interface,
                              timeout=2500, link_model=0)
    result = {'vid': args.vid, 'pid': args.pid,
              'interface': args.interface, 'delay_seconds': args.delay,
              'vintage': bool(args.vintage),
              'profile': 'nec-vintage-model-software' if args.vintage else 'model-software',
              'requests': [], 'started_at': time.time(), 'completed': False}
    exit_code = 1
    interrupted = False
    try:
        with OMFLink(options, log) as link:
            result['endpoints'] = link.candidate
            specs = NEC_VINTAGE_INFO_READS if args.vintage else INFO_READS
            for correlation, spec in enumerate(specs, 1):
                time.sleep(args.delay)
                try:
                    row = read_once(link, log, spec, correlation, 5, allowlist=specs)
                except Exception as error:
                    row = {'name': spec[0], 'ok': False, 'error': error_text(error)}
                result['requests'].append(row)
                row['ascii_text'] = 'NONE'
                if row.get('available'):
                    data = bytes.fromhex(row['data_hex'])
                    if spec[0] in ('drewrite-a-version', 'rom-versions', 'internal-versions'):
                        text = data.hex().upper()
                        row['available'] = bool(data)
                    else:
                        text = data.decode('ascii', errors='backslashreplace').strip(' \0\r\n\t')
                        row['available'] = bool(text)
                    row['ascii_text'] = text or 'NONE'
                    fields = vintage_version_fields(spec[0], data)
                    if fields:
                        row['fields'] = fields
                log.result('result.log', result)
                if not row['ok']:
                    break
            else:
                result['completed'] = True
                exit_code = 0
    except KeyboardInterrupt:
        interrupted = True
        result['error'] = 'Interrupted'
        exit_code = 130
    except Exception as error:
        result['error'] = error_text(error)
        exit_code = 1
    finally:
        result['usb_cleanup'] = log.cleanup
        result['finished_at'] = time.time()
        if not log.cleanup or log.cleanup['errors']:
            result['completed'] = False
            exit_code = 130 if interrupted else 1
        log.result('result.log', result)
        for row in result['requests']:
            if row['ok']:
                if row.get('fields'):
                    for name, value in row['fields'].items():
                        print_status(f'{name}: {value}', flush=True)
                else:
                    print_status(f"{row['name']}: {row['ascii_text']}", flush=True)
        if interrupted:
            print_status('Interrupted', file=sys.stderr, flush=True, ok=False)
        elif not result['completed']:
            failed = next((row for row in result['requests'] if not row['ok']), None)
            error = result.get('error') or ', '.join(log.cleanup['errors'] if log.cleanup else ())
            if failed:
                message = f"{failed['name']}: {failed['error']}"
            else:
                message = f"Version query failed: {error or 'USB cleanup not confirmed'}"
            print_status(message, file=sys.stderr, flush=True, ok=False)
    return exit_code


if __name__ == '__main__':
    raise SystemExit(run_cli(main))
