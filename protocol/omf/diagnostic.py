from __future__ import annotations
from common.io import logging_enabled, print_status
from common.textlog import write_report

import argparse
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
from protocol.omf.link import OMFLink, ToolLog, wire_frame
import protocol.omf.usb_core as usb


class DiagnosticError(RuntimeError):
    pass


def integer(value):
    return int(value, 0)


def save_report(path, value):
    if path is not None:
        write_report(path, value)


def common_parser(interface):
    p = argparse.ArgumentParser(add_help=False)
    for flag, kwargs in [
        ('--vid', {'type': integer}), ('--pid', {'type': integer}),
        ('--interface', {'type': int}),
        ('--timeout', {'type': int}), ('--response-timeout', {'type': float}),
        ('--operation-timeout', {'type': float}), ('--interval', {'type': float}),
        ('--link-model', {'type': int, 'choices': (0,1)}),
        ('--session-dir', {'type': Path}), ('--verbose', {'action': 'store_true'}),
        ('--no-progress', {'action': 'store_true'}),
    ]:
        p.add_argument(flag, default=argparse.SUPPRESS, **kwargs)
    defaults = dict(vid=None, pid=None, interface=interface,  timeout=5000,
                    response_timeout=15., operation_timeout=1800., interval=.25,
                    link_model=0, session_dir=None, verbose=False, no_progress=False)
    return p, defaults


def validate_options(args):
    if not (type(args.vid) is int and type(args.pid) is int and 0 <= args.vid <= 65535 and 0 <= args.pid <= 65535):
        raise DiagnosticError('VID/PID outside 16-bit range')
    if not (0 <= args.interface <= 255 and 1 <= args.timeout <= 60000
            and .1 <= args.response_timeout <= 3600 and .1 <= args.operation_timeout <= 86400
            and 0 <= args.interval <= 60):
        raise DiagnosticError('invalid interface, interval or timeout')


class CaptureLog(ToolLog):
    def __init__(self, root, args):
        super().__init__(root, save_log=logging_enabled(), verbose=args.verbose)
        self.cleanup = None

    def add(self, event, **fields):
        if event == 'usb_cleanup':
            self.cleanup = fields
        super().add(event, **fields)


class DiagnosticSession(OMFLink):
    def __init__(self, args, log):
        super().__init__(args, log)
        self.mid = 0
        self.last_completed = None
        self.request_pending = False
        self.decoder = usb.WireDecoder(max_body=4096)

    def exchange(self, group, command, payload=b'', *, timeout=None, waiting=None, accepted_statuses=(0,)):
        if self.last_completed is not None:
            delay = self.args.interval - (time.monotonic()-self.last_completed)
            if delay > 0:
                time.sleep(delay)
        self.mid = self.mid % 255+1
        mid = self.mid
        raw = wire_frame(bytes((mid,0x10,group,command))+payload, da=0xE0,sa=0xE1,pd=0x40)
        start = time.monotonic()
        self.log.add('diagnostic_request', mid=mid, group=group, command=command, payload_hex=payload.hex())
        self.request_pending = True
        usb.write_bulk(self.dev,self.candidate,raw,self.args.timeout,self.log,f'{group:02X}/{command:02X}')
        deadline = start + (self.args.response_timeout if timeout is None else timeout)
        while time.monotonic() < deadline:
            try:
                frame = self.next_frame(min(.5,max(.001,deadline-time.monotonic())))
            except TimeoutError:
                if waiting:
                    waiting(time.monotonic()-start)
                continue
            if (frame['da'],frame['sa'],frame['pd']) != (0xE1,0xE0,0x40):
                self.log.add('unmatched_diagnostic_frame',**frame); continue
            body = bytes.fromhex(frame['body_hex'])
            if len(body)<4 or body[:2]!=bytes((mid,0x10)):
                self.log.add('unmatched_diagnostic_frame',**frame); continue
            if body[2:4] != bytes((group|0x80,command)):
                if body[2] in (0xFE,0xFF):
                    raise DiagnosticError(f'device rejected {group:02X}/{command:02X}: {body.hex()}')
                self.log.add('unmatched_diagnostic_frame',**frame); continue
            if len(body)<6 or frame['body_length']!=len(body):
                raise DiagnosticError('malformed correlated diagnostic reply')
            status = int.from_bytes(body[4:6],'little')
            self.last_completed = time.monotonic()
            self.request_pending = False
            row = {'mid': mid, 'group': group, 'command': command, 'status': status,
                   'data': body[6:], 'elapsed_seconds': self.last_completed-start}
            self.log.add('diagnostic_reply',**{k:v for k,v in row.items() if k!='data'},data_hex=row['data'].hex())
            if status not in accepted_statuses:
                raise DiagnosticError(f'{group:02X}/{command:02X} returned status {status:04X}')
            return row
        raise TimeoutError(f'{group:02X}/{command:02X} response timeout')


def checked_data(row, length):
    data = row['data']
    if len(data)!=length:
        raise DiagnosticError(f'diagnostic payload length {len(data)} != {length}')
    return data


def new_capture(args, prefix, *, required=True):
    save_log = logging_enabled()
    if args.session_dir is not None:
        folder = args.session_dir
    elif required or save_log:
        folder = ROOT/'captures'/(prefix+'-'+str(time.time_ns()))
    else:
        return None, CaptureLog(None, args)
    folder.mkdir(parents=True,exist_ok=False)
    log = CaptureLog(folder,args)
    if log.save_log:
        print_status(f'Log directory: {folder.resolve()}')
    return folder, log


def wait_for_sd(session, group, command, payload, args, result, folder):
    from common.progress import bar as progress_bar
    with progress_bar(desc='Handset SD operation', unit='s',
                      no_progress=getattr(args, 'no_progress', False),
                      bar_format='{desc}: {n:.0f}s [{elapsed}]') as bar:
        last = 0.
        def waiting(elapsed):
            nonlocal last
            bar.update(elapsed-last); last=elapsed
        result['request_may_have_been_sent'] = True
        save_report(folder/'result.log',result)
        row = session.exchange(group,command,payload,timeout=args.operation_timeout,waiting=waiting)
        checked_data(row,0)
        result['device_completion_confirmed'] = True
        result['operation_elapsed_seconds'] = row['elapsed_seconds']
        result['status'] = '0000'
        return row
