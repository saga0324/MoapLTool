import sys

import argparse
from common.io import print_status
from common.cli import error_text, run_cli
import time
from pathlib import Path
from types import SimpleNamespace

from protocol.omf.link import OMFLink
from protocol.omf.diagnostic import DiagnosticSession
from protocol.omf.nv_support import (
    PANASONIC_VERSION_READS,
    PANASONIC_VINTAGE_VERSION_READS,
    VersionLog,
    read_once,
    compare_panasonic_version,
)
from protocol.omf.panasonic_sd import add_vintage_argument


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read or compare Panasonic software versions.')
    parser.add_argument('--vid', type=lambda s: int(s, 0), required=True)
    parser.add_argument('--pid', type=lambda s: int(s, 0), required=True)
    parser.add_argument('--interface', type=int, default=0)
    parser.add_argument('--output', type=Path, help='session directory (default: console only)')
    parser.add_argument('-savelog', '--savelog', action='store_true')
    parser.add_argument('--delay', type=float, default=1.0)
    parser.add_argument('--compare', choices=('pre', 'user', 'cram'), help='compare version bytes (4D/12)')
    parser.add_argument('--expected-hex', help='exact 12/20/12-byte hex version for pre/user/cram')
    add_vintage_argument(parser, default=False)
    args = parser.parse_args(argv)
    if not 0 <= args.vid <= 0xffff or not 0 <= args.pid <= 0xffff:
        parser.error('VID/PID must be 16-bit integers')
    if not 0 <= args.interface <= 255 or not 0.1 <= args.delay <= 30:
        parser.error('interface must be 0..255 and delay must be 0.1..30 seconds')
    if bool(args.compare) != (args.expected_hex is not None):
        parser.error('--compare and --expected-hex must be used together')
    expected = None
    if args.compare:
        selector = ('pre', 'user', 'cram').index(args.compare)
        try:
            expected = bytes.fromhex(args.expected_hex)
        except ValueError:
            parser.error('--expected-hex must be valid hex')
        if len(expected) != (12, 20, 12)[selector]:
            parser.error('expected version must contain exactly 12/20/12 bytes for pre/user/cram')

    if args.output is not None:
        args.output.mkdir(parents=True, exist_ok=False)
    log = VersionLog(args.output, save_log=args.savelog)
    if log.save_log and log.root is not None:
        print_status(f'Log directory: {log.root.resolve()}', flush=True)
    options = SimpleNamespace(vid=args.vid, pid=args.pid, interface=args.interface,
                              timeout=2500, link_model=0,
                              interval=args.delay, response_timeout=5)
    result = {'profile': 'panasonic-software-version', 'vintage': bool(args.vintage), 'vid': args.vid, 'pid': args.pid,
              'interface': args.interface, 'delay_seconds': args.delay,
              'versions': [], 'completed': False}
    code = 1
    interrupted = False
    try:
        connection = DiagnosticSession if args.compare else OMFLink
        with connection(options, log) as link:
            result['endpoints'] = link.candidate
            if args.compare:
                result['comparison'] = compare_panasonic_version(link, selector, expected)
                result['comparison']['name'] = args.compare
                result['completed'] = True
                code = 0 if result['comparison']['matched'] else 2
            reads = () if args.compare else (PANASONIC_VINTAGE_VERSION_READS if args.vintage else PANASONIC_VERSION_READS)
            for correlation, spec in enumerate(reads, 1):
                if correlation > 1:
                    time.sleep(args.delay)
                try:
                    row = read_once(link, log, spec, correlation, 5,
                                    allowlist=reads)
                except Exception as error:
                    row = {'name': spec[0], 'ok': False, 'error': error_text(error)}
                row['text'] = 'NONE'
                if row.get('available'):
                    data = bytes.fromhex(row['data_hex'])
                    text = data.decode('ascii', errors='backslashreplace').strip(' \0\r\n\t')
                    row['available'] = bool(text)
                    row['text'] = text or 'NONE'
                result['versions'].append(row)
                log.result('result.log', result)
                if not row.get('ok'):
                    break
            else:
                result['completed'] = True
                if not args.compare:
                    code = 0
    except KeyboardInterrupt:
        interrupted = True
        result['error'] = 'Interrupted'
        code = 130
    except Exception as error:
        result['error'] = error_text(error)
        code = 1
    finally:
        result['usb_cleanup'] = log.cleanup
        if not log.cleanup or log.cleanup['errors']:
            result['completed'] = False
            code = 130 if interrupted else 1
        log.result('result.log', result)
        if result['completed'] and args.compare:
            comparison = result['comparison']
            matched = comparison['matched']
            print_status(f"{args.compare}-version: {'matched' if matched else 'different'}", ok=matched, flush=True)
        else:
            for row in result['versions']:
                if row['ok']:
                    print_status(f"{row['name']}: {row['text']}", flush=True)
            if interrupted:
                print_status('Interrupted', file=sys.stderr, flush=True, ok=False)
            elif not result['completed']:
                failed = next((row for row in result['versions'] if not row['ok']), None)
                error = result.get('error') or ', '.join(log.cleanup['errors'] if log.cleanup else ())
                if failed:
                    message = f"{failed['name']}: {failed['error']}"
                else:
                    message = f"Version query failed: {error or 'USB cleanup not confirmed'}"
                print_status(message, file=sys.stderr, flush=True, ok=False)
    return code


if __name__ == '__main__':
    raise SystemExit(run_cli(main))
