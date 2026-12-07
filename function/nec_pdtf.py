#!/usr/bin/env python3
from common.io import logging_enabled, configure_logging, print_status

from common.io import read_metadata
from common.cli import OFFLINE_PDTF, MODEL_PDTF, require_usb_ids
import argparse
from common.cli import print_cli_error, run_cli
import sys
import time
from pathlib import Path
from crypto.nec_cp import FormatError, cps_decode, cps_encode, cbc
from function.nec_archive import unpack_capture, load_backup, prepare_restore
from crypto.models import DEFAULT_ID, select_device, device_name
from common.progress import configure
from common.cli import new_write, usb_id, SavedConsole
from protocol.omf.nec_mode import add_nec_vintage_argument


def parser_for_tool():
    flags=argparse.ArgumentParser(add_help=False)
    suppress=argparse.SUPPRESS
    flags.add_argument('--device','--model',dest='device',default=suppress,help='CP model (1..16 ASCII bytes)')
    add_nec_vintage_argument(flags)
    flags.add_argument('--vid',type=usb_id,default=suppress,help='USB VID, e.g. 0x0409')
    flags.add_argument('--pid',type=usb_id,default=suppress,help='USB PID, e.g. 0x02d0')
    flags.add_argument('--interface',type=int,default=suppress,help='OMF control interface (default: 0)')
    flags.add_argument('--timeout',type=int,default=suppress,help='USB timeout in milliseconds')
    flags.add_argument('--response-timeout',type=float,default=suppress,help='Response timeout in seconds')
    flags.add_argument('--transfer-timeout',type=float,default=suppress,help='Migration/transfer timeout in seconds')
    flags.add_argument('--ready-delay',type=float,default=suppress,help='Delay before the first readiness query, in seconds')
    flags.add_argument('--no-progress',action='store_true',default=suppress,help='Disable progress bars')
    flags.add_argument('-v','--verbose',action='store_true',default=suppress,help='Show protocol and USB details')
    flags.add_argument('-savelog','--savelog',action='store_true',default=suppress,help='Save diagnostic logs and raw USB streams')
    parser=argparse.ArgumentParser(description='NEC PDTF backup, restore and migration.',parents=[flags])
    parser._defaults.update(device=None,vintage=False,vid=None,pid=None,interface=0,timeout=5000,
                            response_timeout=15,transfer_timeout=600,ready_delay=10,no_progress=False,
                            verbose=False,savelog=False)
    sub=parser.add_subparsers(dest='command',metavar='ACTION',required=True)
    def command(name,help):return sub.add_parser(name,help=help,description=help,parents=[flags])
    def output(p,required=True):p.add_argument('--output',required=required,help='Output path')
    p=command('backup','Back up handset data to tar, BSS and EEPROM');output(p)
    p=command('unpack','Unpack a CP capture into tar archives');p.add_argument('capture');output(p);p.add_argument('--id',default=None,help='Transfer ID (default: manifest value)')
    p=command('inspect','Validate backup objects and hashes');p.add_argument('backup')
    p=command('prepare-restore','Build a restore plan from the edited backup');p.add_argument('backup');output(p)
    p=command('restore','Restore a plan to the device');p.add_argument('plan');output(p,False);p.add_argument('--yes',dest='apply',action='store_true',required=True,help='Confirm device write');p.add_argument('--pacing',choices=('auto','balanced','fast','conservative'),default='auto',help='Restore fragment pacing profile (default: auto)')
    for name in ('cpsdecode','cpsencode'):
        p=command(name,'Decode a local CP file' if name=='cpsdecode' else 'Encode a local CP file');p.add_argument('input');output(p);p.add_argument('--id',default=DEFAULT_ID,help='Transfer ID (default: KEITAIWORLD)')
    for name in ('encrypt','decrypt'):
        p=command(name,'Local MISTY1 CBC without automatic padding');p.add_argument('input');output(p);p.add_argument('--key',required=True);p.add_argument('--iv',required=True)
    for name,help in (('imei','Read IMEI'),('ready','Query migration readiness'),('estimate','Estimate export size'),('time-read','Read handset local time'),
                      ('time-set','Set handset local time'),('id-set','Set and clear a temporary migration ID'),('id-clear','Clear the existing migration ID'),
                      ('reset','Reset user data'),('initialize','Initialize the system')):
        p=command(name,help);output(p,False)
        if name in ('time-set','reset','initialize'):p.add_argument('--yes',dest='apply',action='store_true',required=True,help='Confirm device write')
        if name=='ready':p.add_argument('--prepare',choices=('export','import'))
        if name=='time-set':p.add_argument('value',help='YYYY-MM-DDTHH:MM:SS')
        if name=='id-set':
            p.add_argument('--id',default=DEFAULT_ID);p.add_argument('--mode',choices=('export','import'),default='export');p.add_argument('--hold-seconds',type=float,default=0)
    return parser


def object_summary(manifest):
    print_status(f"Backup validated ({manifest['device']})")
    for row in manifest['objects']:
        status=' (modified; metadata recomputed)' if row.get('modified') else ''
        print_status(f"  {row['file']:<16} {row['size']:,} bytes{status}")


def service_summary(cmd,result):
    if cmd=='imei':print_status('IMEI: '+result.get('imei','unknown'))
    elif cmd=='ready':
        ready = bool(result.get('ready'))
        print_status('Migration status: ' + ('ready' if ready else 'not ready'), ok=ready)
    elif cmd=='estimate':print_status(f"Estimated export size: {result.get('estimated_kib',0):,} KiB")
    elif cmd=='time-read':print_status('Handset local time: '+result.get('local_time','unknown'))
    elif cmd=='time-set':print_status('Time set; readback: '+result.get('readback_local_time','unknown'))
    elif cmd=='id-set':print_status('Temporary ID set and cleared' if result.get('id_cleared') else 'Temporary ID set')
    elif cmd=='id-clear':print_status('Migration ID cleared')
    else:print_status(f'{cmd} confirmed')


def main(argv=None):
    parser=parser_for_tool();args=parser.parse_args(argv);args.savelog = getattr(args,'savelog',False) or logging_enabled();configure_logging(args.savelog);configure(args.no_progress)
    if getattr(args,'vintage',False):
        print_cli_error(FormatError('vintage NEC (N901iC generation) has no 6D/7E PDTF migration service or verified CP profile (6F is firmware delta-update, not PDTF); omit --vintage for generic local CP/CBC commands'), verbose=args.verbose)
        return 1
    if args.command in MODEL_PDTF and args.device is None:
        parser.error('explicit --device/--model is required')
    if not 1<=args.timeout<=60000 or not 0<=args.ready_delay<=60 or not 1<=args.response_timeout<=600 or not 1<=args.transfer_timeout<=3600:parser.error('Timeout or readiness delay is out of range')
    if args.command not in OFFLINE_PDTF:
        require_usb_ids(args, parser)
    console_file=None;original_stdout=sys.stdout;original_stderr=sys.stderr
    try:
        cmd=args.command
        if args.device is not None:device_name(args.device)
        if cmd=='id-set' and not 0<=args.hold_seconds<=3600:parser.error('--hold-seconds must be in 0..3600')
        services=('imei','ready','estimate','time-read','time-set','id-set','id-clear','reset','initialize')
        if args.savelog and cmd in services+('restore',) and not args.output:args.output=str(Path('logs')/(cmd+'-'+str(time.time_ns())))
        if args.savelog:
            dest=Path(getattr(args,'output',None) or Path('logs')/(cmd+'-'+str(time.time_ns())))
            if cmd == 'backup':dest=Path(str(dest)+'.capture')
            elif cmd in ('cpsdecode','cpsencode','encrypt','decrypt'):dest=Path(str(dest)+'.logs')
            dest.mkdir(parents=True,exist_ok=True)
            console_file=(dest/'console.log').open('w',encoding='utf8')
            sys.stdout=SavedConsole(original_stdout,console_file);sys.stderr=SavedConsole(original_stderr,console_file)
            print_status(f'Log directory: {dest.resolve()}')
        if cmd in services:
            from protocol.pdtf.nec import service_device
            service_summary(cmd,service_device(args))
        elif cmd=='backup':
            from protocol.pdtf.nec import backup_capture
            target=Path(args.output);capture=Path(str(target)+'.capture');model=select_device(args.device)
            backup_capture(args,capture,DEFAULT_ID)
            unpack_capture(capture,target,DEFAULT_ID,device=model)
            print_status(f'Backup saved: {target} ({model})')
        elif cmd=='unpack':
            result=read_metadata(Path(args.capture)/'capture.json');identity=args.id or result.get('pdtf_id',DEFAULT_ID)
            unpack_capture(args.capture,args.output,identity,device=args.device)
            print_status(f'Backup unpacked: {args.output}')
        elif cmd=='inspect':
            manifest,_=load_backup(args.backup);select_device(args.device,manifest['device']);object_summary(manifest)
        elif cmd=='prepare-restore':
            plan=prepare_restore(args.backup,args.output,DEFAULT_ID,device=args.device)
            print_status(f"Restore plan saved: {args.output} ({plan['device']}, {len(plan['volumes']):,} volumes)")
        elif cmd=='restore':
            from protocol.pdtf.nec import restore_device
            result=restore_device(args,args.plan,args.output,args.apply)
            print_status(f"Restore confirmed ({result['applied_volumes']:,} volumes)")
        elif cmd in ('cpsdecode','cpsencode'):
            data=Path(args.input).read_bytes();model=select_device(args.device);result=cps_decode(data,args.id,model) if cmd=='cpsdecode' else cps_encode(data,args.id,model)
            new_write(args.output,result);print_status(f'Saved {len(result):,} bytes: {args.output}')
        elif cmd in ('encrypt','decrypt'):
            result=cbc(Path(args.input).read_bytes(),bytes.fromhex(args.key),bytes.fromhex(args.iv),cmd=='decrypt');new_write(args.output,result);print_status(f'Saved {len(result):,} bytes: {args.output}')
        return 0
    except Exception as e:
        print_cli_error(e, verbose=args.verbose)
        return 1
    except KeyboardInterrupt:
        print_status('Interrupted',file=sys.stderr, ok=False);return 130
    finally:
        sys.stdout=original_stdout;sys.stderr=original_stderr
        if console_file is not None:console_file.close()


if __name__=='__main__':raise SystemExit(run_cli(main))
