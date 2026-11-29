#!/usr/bin/env python3
from __future__ import annotations

import argparse
from common.io import print_status
from common.cli import print_cli_error, run_cli
import struct
import sys

from protocol.omf.diagnostic import DiagnosticError, DiagnosticSession, checked_data, common_parser, integer, new_capture, save_report, validate_options, wait_for_sd, wire_frame
from protocol.omf.nec_mode import add_nec_vintage_argument, is_vintage


def text_size(raw_bytes):
    return raw_bytes*2+2*(raw_bytes//16)


def ram_payload(start, length, slot):
    if not (0 <= start < 2**32 and 0 < length <= 2**32 and start+length <= 2**32):
        raise DiagnosticError('invalid 32-bit start/length')
    if not 0 <= slot <= 255:
        raise DiagnosticError('--slot must fit uint8')
    end = start+length-1
    if end == 0xFFFFFFFF:
        raise DiagnosticError('firmware end+1 overflows at UINT32_MAX')
    return struct.pack('<IIB',start,end,slot)


def make_plan(args):
    vintage = is_vintage(args)
    command = 0x18
    payload = ram_payload(args.address,args.length,args.slot)
    raw_bytes = args.length
    path = f'SD_MT2/NOR_DUMP/MEM_DUMP{args.slot:02X}.txt'
    fmt = 'text'
    fields = {'address': args.address,'length': args.length,'inclusive_end': args.address+args.length-1,'vintage': vintage}
    fields.update(command='ram2sd',omf=f'46/{command:02X}',slot=args.slot,format=fmt,
                  handset_sd_file=path,raw_bytes=raw_bytes,
                  expected_file_bytes=text_size(raw_bytes),
                  payload_hex=payload.hex(),writes_handset_sd=True,
                  first_wire_hex=wire_frame(bytes((1,16,0x46,command))+payload,da=0xE0,sa=0xE1,pd=0x40).hex())
    return fields,command,payload


def run(args):
    validate_options(args)
    plan,command,payload = make_plan(args)
    folder,log = new_capture(args,'nec-ram2sd')
    result = {'tool': 'function.nec_ram2sd','plan': plan,'complete': False,'device_completion_confirmed': False,
              'capture': str(folder.resolve())}
    save_report(folder/'result.log',result)
    try:
        with DiagnosticSession(args,log) as session:
            result['device'] = {'vid': hex(session.dev.idVendor),'pid': hex(session.dev.idProduct),'endpoints': session.candidate}
            model = checked_data(session.exchange(0x4D,0,b'\x10'),10)
            result['reported_model'] = model.decode('ascii',errors='backslashreplace').rstrip(' \0')
            wait_for_sd(session,0x46,command,payload,args,result,folder)
        result['complete'] = True
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        result['usb_cleanup'] = log.cleanup
        save_report(folder/'result.log',result)
    return result


def parser():
    common,defaults = common_parser(2)
    p = argparse.ArgumentParser(description='Export NEC physical RAM range to handset SD.',parents=[common])
    p._defaults.update(defaults)
    add_nec_vintage_argument(p,default=False)
    p.add_argument('--address',type=integer,required=True)
    p.add_argument('--length',type=integer,required=True)
    p.add_argument('--slot',type=integer,default=0,help='two hex filename digits, 0..255')
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = run(args)
        print_status(f"SD dump confirmed: {result['plan']['handset_sd_file']}")
        return 0
    except KeyboardInterrupt:
        print_status('Interrupted',file=sys.stderr, ok=False); return 130
    except Exception as error:
        print_cli_error(error, verbose=args.verbose); return 1


if __name__ == '__main__':
    raise SystemExit(run_cli(main))
