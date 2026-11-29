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


def nand_payload(block, page, count, slot, binary=False, *, vintage=False):
    if vintage:
        if binary:
            raise DiagnosticError('vintage NEC 46/19 only supports text format; binary is unsupported')
        first = block*32+page
        if not (0 <= block < 4096 and 0 <= page < 32 and count > 0 and first+count <= 4096*32):
            raise DiagnosticError('invalid vintage NAND page range (4096 blocks, 32 pages/block)')
        if not 0 <= slot <= 255:
            raise DiagnosticError('--slot must fit uint8')
        last_block,last_page = divmod(first+count-1,32)
        return struct.pack('<HBHBB',block,page,last_block,last_page,slot)
    first = block*64+page
    if not (0 <= block < 4096 and 0 <= page < 64 and count > 0 and first+count <= 4096*64):
        raise DiagnosticError('invalid NAND page range')
    if not 0 <= slot <= 255:
        raise DiagnosticError('--slot must fit uint8')
    last_block,last_page = divmod(first+count-1,64)
    return struct.pack('<HBHBBB',block,page,last_block,last_page,slot,int(binary))


def make_plan(args):
    vintage = is_vintage(args)
    command = 0x19
    pages_per_block = 32 if vintage else 64
    bytes_per_page = 528 if vintage else 4224
    count = args.pages if args.pages is not None else args.blocks*pages_per_block
    fmt = args.format if args.format is not None else ('text' if vintage else 'binary')
    payload = nand_payload(args.start_block,args.start_page,count,args.slot,fmt == 'binary',vintage=vintage)
    raw_bytes = count*bytes_per_page
    path = f'SD_MT2/NAND_DUMP/MEM2_DUMP{args.slot:02X}.'+('bin' if fmt == 'binary' else 'txt')
    last = args.start_block*pages_per_block+args.start_page+count-1
    fields = {'first_block': args.start_block,'first_page': args.start_page,'pages': count,
              'last_block': last//pages_per_block,'last_page': last%pages_per_block,
              'pages_per_block': pages_per_block,'bytes_per_page': bytes_per_page,
              'vintage': vintage}
    if not vintage:
        fields.update(main_bytes_per_page=4096,oob_bytes_per_page=128)
    fields.update(command='nand2sd',omf=f'46/{command:02X}',slot=args.slot,format=fmt,
                  handset_sd_file=path,raw_bytes=raw_bytes,
                  expected_file_bytes=raw_bytes if fmt == 'binary' else text_size(raw_bytes),
                  payload_hex=payload.hex(),writes_handset_sd=True,
                  first_wire_hex=wire_frame(bytes((1,16,0x46,command))+payload,da=0xE0,sa=0xE1,pd=0x40).hex())
    return fields,command,payload


def run(args):
    validate_options(args)
    plan,command,payload = make_plan(args)
    folder,log = new_capture(args,'nec-nand2sd')
    result = {'tool': 'function.nec_nand2sd','plan': plan,'complete': False,'device_completion_confirmed': False,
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
    p = argparse.ArgumentParser(description='Export NEC NAND main+OOB pages to handset SD.',parents=[common])
    p._defaults.update(defaults)
    add_nec_vintage_argument(p,default=False)
    p.add_argument('--start-block',type=integer,default=0)
    p.add_argument('--start-page',type=integer,default=0)
    count = p.add_mutually_exclusive_group(required=True)
    count.add_argument('--pages',type=integer); count.add_argument('--blocks',type=integer)
    p.add_argument('--format',choices=('binary','text'),default=None,
                   help='output format (default: binary; text only with --vintage)')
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
