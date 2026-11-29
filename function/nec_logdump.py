from __future__ import annotations

import argparse
from common.io import print_status
from common.cli import print_cli_error, run_cli
import sys

from protocol.omf.diagnostic import (
    DiagnosticError, DiagnosticSession, checked_data, common_parser,
    new_capture, save_report, validate_options,
)
from protocol.omf.nec_mode import DiagnosticMode, add_nec_vintage_argument, is_vintage


EXPORTS = {
    'full': (0x65, 0x05, b'', '/dbgfile/<IMEI-or-IMEI_unknown>/<timestamp>/'),
    'trace': (0x65, 0x04, b'', '/SD_MT2/TRACELOG/'),
    'dumpinfo': (0x60, 0x01, b'\x00', '/SD_MT2/SD_LOG/LOG_OUT'),
}


class LogdumpSession(DiagnosticSession):
    def __exit__(self, *exc):
        if not getattr(self, 'shutdown_acknowledged', False):
            return super().__exit__(*exc)
        import usb.util
        errors = []
        for interface in reversed(self.claimed):
            try:
                usb.util.release_interface(self.dev, interface)
            except Exception as error:
                errors.append(repr(error))
        try:
            usb.util.dispose_resources(self.dev)
        except Exception as error:
            errors.append(repr(error))
        self.claimed.clear()
        self.dev = None
        self.log.add('usb_cleanup', errors=errors, shutdown_acknowledged=True,
                     local_resources_only=True)


class LogdumpMode(DiagnosticMode):
    mode_prefix = 'logdump'

    def __init__(self, session, log, result, folder):
        self.link, self.log, self.result, self.folder = session, log, result, folder
        self.owns_mode = False
        self.synchronized = True
        self.state = result['mode'] = {'phase': 'preflight'}

    def checkpoint(self, phase):
        self.state['phase'] = phase
        save_report(self.folder / 'result.log', self.result)

    def request(self, group, command, payload=b'', size=0, name=None, timeout=20):
        self.synchronized = False
        try:
            return checked_data(self.link.exchange(group, command, payload, timeout=timeout), size)
        finally:
            self.synchronized = not self.link.request_pending

    def restore(self):
        if not self.owns_mode or self.state.get('mode_exit_verified'):
            return
        if not self.synchronized or self.link.request_pending:
            self.state['mode_exit_deferred'] = 'Test-mode exit deferred: device state unknown'
            self.checkpoint('mode-exit-deferred')
            print_status(self.state['mode_exit_deferred'], file=sys.stderr, ok=False)
            return
        if not self.state.get('mode_entry_verified') and self.mode() == b'\x00':
            self.state['mode_exit_verified'] = True
            self.checkpoint('mode-unchanged')
            return
        self.leave()

    def leave(self):
        if not self.owns_mode or self.state.get('exit_acknowledged'):
            return
        self.checkpoint('exit-test-mode-and-shutdown')
        self.request(0x40, 2, name='logdump-exit-mode')
        self.state['exit_acknowledged'] = True
        self.state['shutdown_expected'] = True
        self.link.shutdown_acknowledged = True
        self.checkpoint('exit-acknowledged')


def export_to_sd(session, args, result, folder):
    from common.progress import bar as progress_bar

    group, command, payload, destination = EXPORTS[args.kind]
    result.update(kind=args.kind, omf=f'{group:02X}/{command:02X}',
                  handset_sd_path=destination)
    if args.kind == 'dumpinfo':
        present = checked_data(session.exchange(0x60, 0x00), 1)[0]
        result['dumpinfo_present'] = present == 0
        if present == 0xFF:
            raise DiagnosticError('The handset has no dumpinfo file')
        if present != 0:
            raise DiagnosticError(f'Unknown dumpinfo presence status: {present:02X}')

    with progress_bar(desc='SD log export', unit='s',
                      no_progress=getattr(args, 'no_progress', False),
                      bar_format='{desc}: {n:.0f}s [{elapsed}]') as bar:
        last = 0.

        def waiting(elapsed):
            nonlocal last
            bar.update(elapsed - last)
            last = elapsed

        result['request_may_have_been_sent'] = True
        save_report(folder / 'result.log', result)
        row = session.exchange(group, command, payload, timeout=args.operation_timeout,
                               waiting=waiting, accepted_statuses=range(0x10000))
    result['reply'] = {'status': f"{row['status']:04X}", 'data_hex': row['data'].hex(),
                       'elapsed_seconds': row['elapsed_seconds']}
    if row['status'] != 0:
        detail = ''
        if args.kind == 'full' and len(row['data']) == 4:
            result['library_error'] = int.from_bytes(row['data'], 'little')
            detail = f"; logging library error {result['library_error']}"
        elif row['data']:
            detail = f"; additional data {row['data'].hex().upper()}"
        raise DiagnosticError(f"Log export returned status {row['status']:04X}{detail}")
    expected = b'\x00' if args.kind == 'dumpinfo' else b''
    if checked_data(row, len(expected)) != expected:
        raise DiagnosticError('The dumpinfo reply did not confirm SD output mode')
    result['device_completion_confirmed'] = True


def run(args):
    validate_options(args)
    vintage = is_vintage(args)
    if vintage and (args.command == 'config' or args.kind != 'dumpinfo'):
        raise DiagnosticError(
            'vintage NEC firmware lacks group 65 (config/full/trace); use export --kind dumpinfo'
        )
    folder, log = new_capture(args, 'nec-logdump', required=(args.command != 'config'))
    result = {'tool': 'function.nec_logdump', 'command': args.command, 'vintage': vintage,
              'capture': str(folder.resolve()) if folder is not None else None, 'complete': False,
              'device_completion_confirmed': False, 'request_may_have_been_sent': False}
    if folder is not None:
        save_report(folder / 'result.log', result)
    try:
        with LogdumpSession(args, log) as session:
            result['device'] = {'vid': hex(session.dev.idVendor), 'pid': hex(session.dev.idProduct),
                                'endpoints': session.candidate}
            result['reported_model'] = checked_data(session.exchange(0x4D, 0x00, b'\x10'), 10).decode(
                'ascii', errors='backslashreplace').rstrip(' \0')
            if args.command == 'config':
                data = checked_data(session.exchange(0x65, 0x03), 2)
                result['trace_config'] = {'nv40': data[0], 'nv41': data[1]}
            else:
                mode = LogdumpMode(session, log, result, folder)
                try:
                    mode.enter()
                    export_to_sd(session, args, result, folder)
                except BaseException:
                    try:
                        mode.restore()
                    except BaseException as cleanup_error:
                        mode.state['restore_error'] = repr(cleanup_error)
                        mode.checkpoint('mode-restore-failed')
                        print_status(f'Test-mode exit was not confirmed: {cleanup_error}', file=sys.stderr, ok=False)
                    raise
                else:
                    mode.restore()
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
    add_nec_vintage_argument(common)
    defaults = {**defaults, 'vintage': False}
    p = argparse.ArgumentParser(description='Query NEC log config or export logs to handset SD.', parents=[common])
    p._defaults.update(defaults)
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('config', parents=[common], help='read NV40/NV41 logging configuration')
    export = sub.add_parser('export', parents=[common], help='export logs to the handset SD card')
    export.add_argument('--kind', choices=tuple(EXPORTS), default='full',
                        help='full (default), trace, or dumpinfo')
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = run(args)
        if args.command == 'config':
            config = result['trace_config']
            print_status(f"NV40=0x{config['nv40']:02X}, NV41=0x{config['nv41']:02X}")
        else:
            print_status(f"SD log export confirmed: {result['handset_sd_path']}")
        return 0
    except KeyboardInterrupt:
        print_status('Interrupted', file=sys.stderr, ok=False)
        return 130
    except Exception as error:
        print_cli_error(error, verbose=args.verbose)
        return 1


if __name__ == '__main__':
    raise SystemExit(run_cli(main))
