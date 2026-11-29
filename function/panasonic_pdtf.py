#!/usr/bin/env python3
from common.io import logging_enabled, configure_logging, print_status

from common.cli import OFFLINE_PDTF, MODEL_PDTF, require_usb_ids
import argparse
from common.cli import print_cli_error, run_cli
import sys
import time
from pathlib import Path
from crypto.nec_cp import FormatError, cps_decode, cps_encode, cbc
from crypto.profiles import panasonic_profile
from crypto.models import DEFAULT_ID, device_name
from common.cli import usb_id, new_write, SavedConsole
from common.progress import configure
from protocol.omf.panasonic_sd import add_vintage_argument
import function.panasonic_archive as archive


def parser_for_tool():
    flags=argparse.ArgumentParser(add_help=False);suppress=argparse.SUPPRESS
    flags.add_argument('--device','--model',dest='device',default=suppress,help='CP model (1..16 ASCII bytes)')
    add_vintage_argument(flags)
    flags.add_argument('--vid',type=usb_id,default=suppress,help='USB VID')
    flags.add_argument('--pid',type=usb_id,default=suppress,help='USB PID')
    flags.add_argument('--interface',type=int,default=suppress,help='OMF control interface')
    flags.add_argument('--link-model',type=int,choices=(0,1),default=suppress)
    flags.add_argument('--timeout',type=int,default=suppress,help='USB timeout in milliseconds')
    flags.add_argument('--response-timeout',type=float,default=suppress,help='Response timeout in seconds')
    flags.add_argument('--transfer-timeout',type=float,default=suppress,help='Overall operation timeout in seconds')
    flags.add_argument('--no-progress',action='store_true',default=suppress)
    flags.add_argument('-v','--verbose',action='store_true',default=suppress)
    flags.add_argument('-savelog','--savelog',action='store_true',default=suppress)
    parser=argparse.ArgumentParser(description='Panasonic DTM backup, restore and local CP tools.',parents=[flags])
    parser._defaults.update(device=None,vintage=False,vid=None,pid=None,interface=0,link_model=0,timeout=5000,
                            response_timeout=15,transfer_timeout=600,no_progress=False,verbose=False,savelog=False)
    commands=parser.add_subparsers(dest='command',metavar='ACTION',required=True)
    def command(name,help):return commands.add_parser(name,help=help,description=help,parents=[flags])
    def output(p,required=True):p.add_argument('--output',required=required)
    p=command('backup','Export file records, EEPROM and NO_CLEAR_BSS');output(p)
    p=command('unpack','Unpack a DTM capture into an editable backup');p.add_argument('capture');p.add_argument('--id');output(p)
    p=command('inspect','Validate original records and check the editable file tree');p.add_argument('backup')
    p=command('prepare-restore','Build a restore plan from the edited backup');p.add_argument('backup');output(p)
    p=command('restore','Restore a plan to the device');p.add_argument('plan');p.add_argument('--yes',dest='apply',action='store_true',required=True,help='Confirm device write');output(p,False)
    for name in ('cpsdecode','cpsencode'):
        p=command(name,'Local Panasonic DTM CP encoding/decoding');p.add_argument('input');p.add_argument('--id',default=DEFAULT_ID);output(p)
    for name in ('encrypt','decrypt'):
        p=command(name,'Local MISTY1 CBC');p.add_argument('input');p.add_argument('--key',required=True);p.add_argument('--iv',required=True);output(p)
    for name, help_text in (
        ('imei', 'Read IMEI'), ('ready', 'Query migration readiness'),
        ('estimate', 'Estimate export size'), ('id-set', 'Set a temporary migration ID'),
        ('reset', 'Reset user data'), ('initialize', 'Initialize the system'),
    ):
        p=command(name,help_text);output(p,False)
        if name in ('reset','initialize'):p.add_argument('--yes',dest='apply',action='store_true',required=True,help='Confirm device write')
        if name=='id-set':
            p.add_argument('--id',default=DEFAULT_ID);p.add_argument('--mode',choices=('export','import'),default='export');p.add_argument('--hold-seconds',type=float,default=0)
    return parser


def summary(message, manifest):
    print_status(f"{message} ({manifest['device']}, {len(manifest['records']):,} records, "
                 f"{manifest['plain_bytes']:,} content bytes)")


def main(argv=None):
    parser=parser_for_tool();args=parser.parse_args(argv);args.savelog = getattr(args,'savelog',False) or logging_enabled();configure_logging(args.savelog);configure(args.no_progress)
    if args.command in MODEL_PDTF and args.device is None:
        parser.error('explicit --device/--model is required')
    if not 1<=args.timeout<=60000 or not 1<=args.response_timeout<=600 or not 1<=args.transfer_timeout<=3600:
        parser.error('Timeout is out of range')
    if args.command not in OFFLINE_PDTF:
        require_usb_ids(args, parser)
    console=None;stdout,stderr=sys.stdout,sys.stderr
    try:
        if args.device is not None:args.device=device_name(args.device)
        if args.command=='id-set' and not 0<=args.hold_seconds<=3600:raise FormatError('hold-seconds must be 0..3600')
        if args.savelog:
            dest=Path(getattr(args,'output',None) or Path('logs')/('panasonic-'+str(time.time_ns())))
            if args.command=='backup':dest=Path(str(dest)+'.capture')
            elif args.command in ('cpsencode','cpsdecode','encrypt','decrypt'):dest=Path(str(dest)+'.logs')
            elif getattr(args,'output',None) is None:args.output=str(dest)
            dest.mkdir(parents=True,exist_ok=True);console=(dest/'console.log').open('w',encoding='utf8')
            sys.stdout=SavedConsole(stdout,console);sys.stderr=SavedConsole(stderr,console)
            print_status(f'Log directory: {dest.resolve()}')
        cmd=args.command
        if cmd=='backup':
            from protocol.pdtf.panasonic import backup_capture
            capture=Path(str(args.output)+'.capture');backup_capture(args,capture)
            manifest=archive.unpack_capture(capture,args.output,device=args.device,vintage=args.vintage)
            summary(f'Backup saved: {args.output}',manifest)
        elif cmd=='unpack':
            manifest=archive.unpack_capture(args.capture,args.output,args.id,args.device,vintage=args.vintage)
            summary(f'Backup unpacked: {args.output}',manifest)
        elif cmd=='inspect':summary('Backup validated',archive.load_backup(args.backup,args.device,vintage=args.vintage))
        elif cmd=='prepare-restore':
            plan=archive.prepare_restore(args.backup,args.output,device=args.device,vintage=args.vintage)
            print_status(f"Restore plan saved: {args.output} ({len(plan['records']):,} records, {plan['total_bytes']:,} bytes)")
        elif cmd=='restore':
            from protocol.pdtf.panasonic import restore_device
            result=restore_device(args,args.plan,args.apply)
            print_status(f"Restore confirmed ({result['records']:,} records)")
        elif cmd in ('cpsdecode','cpsencode'):
            func=cps_decode if cmd=='cpsdecode' else cps_encode
            result=func(Path(args.input).read_bytes(),args.id,args.device,profile=panasonic_profile(args.vintage))
            new_write(args.output,result);print_status(f'Saved {len(result):,} bytes: {args.output}')
        elif cmd in ('encrypt','decrypt'):
            result=cbc(Path(args.input).read_bytes(),bytes.fromhex(args.key),bytes.fromhex(args.iv),cmd=='decrypt')
            new_write(args.output,result);print_status(f'Saved {len(result):,} bytes: {args.output}')
        else:
            from protocol.pdtf.panasonic import service_device
            result=service_device(args)
            if cmd=='imei':
                detail=result.get('imei') or 'unknown'
                if detail=='unknown' and (result.get('imei_raw') or result.get('imei_hex')):
                    detail+=f" (raw={result.get('imei_raw') or result.get('imei_hex')})"
                print_status('IMEI: '+detail)
            elif cmd=='ready':
                ready = result['ready']
                print_status('Migration status: ' + ('ready' if ready else 'not ready'), ok=ready)
            elif cmd=='estimate':print_status(f"Estimated export size: {result['estimated_bytes']:,} bytes")
            elif cmd=='id-set':print_status('Temporary ID set and cleared')
            else:print_status(f'{cmd} confirmed')
        return 0
    except Exception as e:
        print_cli_error(e, verbose=args.verbose)
        return 1
    except KeyboardInterrupt:
        print_status('Interrupted',file=sys.stderr, ok=False);return 130
    finally:
        sys.stdout,sys.stderr=stdout,stderr
        if console:console.close()


if __name__=='__main__':raise SystemExit(run_cli(main))
