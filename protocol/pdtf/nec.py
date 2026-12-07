from common.io import read_metadata, write_metadata
from collections import deque
import time
from pathlib import Path
import protocol.omf.usb_core as usb
from crypto.nec_cp import FormatError, cps_decode
from common.progress import track, TransferProgress
from common.parallel import ordered_map
from protocol.pdtf.nec_codec import request_frame, decode_response, OPERATIONS, validate_id, encode_datetime, decode_datetime, format_pdtp_reply
from crypto.models import select_device, device_name
from common.cli import require_usb_ids
from protocol.omf.link import OMFLink, ToolLog
from crypto.profiles import require_protocol


class Session(OMFLink):
    def __init__(self,args,log):
        super().__init__(args,log)
        self.pdtp_pending=deque()

    def send(self,cor,group,command,payload=b''):
        raw=usb.framed_omf_command(bytes([cor,16,group,command])+payload)
        usb.write_bulk(self.dev,self.candidate,raw,self.args.timeout,self.log,f'{group:02x}/{command:02x}')

    def wait_omf(self,cor,group,cmd,seconds=None):
        end=time.monotonic()+(seconds or self.args.response_timeout)
        while time.monotonic()<end:
            frame=self.next_frame(max(.001,end-time.monotonic()))
            if (frame['da'],frame['sa'],frame['pd'])!=(225,224,64):
                if (frame['da'],frame['sa'],frame['pd'])==(254,255,109):
                    self.pdtp_pending.append(decode_response(bytes.fromhex(frame['body_hex'])))
                self.log.add('other_frame',**frame);continue
            body=bytes.fromhex(frame['body_hex'])
            if len(body)<4:raise FormatError('short OMF body')
            self.log.add('omf_response',correlation=body[0],group=body[2],command=body[3],payload_hex=body[4:].hex())
            if body[:4]==bytes([cor,16,group,cmd]):return body[4:]
            if body[:3]==bytes([cor,16,254]) and len(body)==6 and body[4:]!=b'\0\0':
                raise FormatError(f'device rejected {body[3]:02x}: {body[4:].hex()}')
        raise TimeoutError('matching OMF response timeout')

    def status(self,cor,group,cmd,payload=b'',seconds=None):
        self.send(cor,group,cmd,payload)
        response=self.wait_omf(cor,254,cmd,seconds)
        if response!=b'\0\0':raise FormatError(f'{group:02x}/{cmd:02x} rejected: {response.hex()}')

    def send_pdtp(self,choice):
        usb.write_bulk(self.dev,self.candidate,request_frame(choice),self.args.timeout,self.log,f'PDTP choice {choice}')

    def next_pdtp(self,seconds):
        if self.pdtp_pending:return self.pdtp_pending.popleft()
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            frame=self.next_frame(max(.001,end-time.monotonic()))
            if (frame['da'],frame['sa'],frame['pd'])==(254,255,109):
                reply=decode_response(bytes.fromhex(frame['body_hex']))
                self.log.add('pdtp_response',**reply)
                return reply
            self.log.add('other_frame',**frame)
        raise TimeoutError('PDTP application response timeout')

    def wait_pdtp(self,choice,seconds=None,reject_choice=None,reject_statuses=None):
        if reject_statuses is None:reject_statuses=PDTP_ERROR_STATUSES
        end=time.monotonic()+(seconds or self.args.response_timeout)
        while time.monotonic()<end:
            reply=self.next_pdtp(max(.001,end-time.monotonic()))
            if reply['choice']==choice:return reply
            if (reply['choice'] in STATUS_REPLY_CHOICES
                and (reject_choice is None or reply['choice']==reject_choice)
                and reply['status_code'] in reject_statuses):
                raise FormatError(f'PDTP operation rejected: {format_pdtp_reply(reply)}')
            self.log.add('unmatched_pdtp',**reply)
        raise TimeoutError(f'PDTP choice {choice} response timeout')

    def query_ready(self,seconds=None,mode=None):
        self.send_pdtp(2)
        reply=self.wait_pdtp(3,seconds,reject_choice=OPERATIONS[mode][1] if mode else None,
                             reject_statuses=PDTP_PREPARE_REJECT_STATUSES)
        if reply['status_code'] not in (0,1):raise FormatError(f'unknown ready status: {format_pdtp_reply(reply)}')
        self.log.add('migration_ready',mode=mode,ready=reply['status_code']==1,**reply)
        return reply['status_code']==1

    def prepare_mode(self,mode):
        if mode not in ('export','import'):raise FormatError('invalid transfer mode')
        self.send_pdtp(OPERATIONS[mode][0])
        if mode == 'export' and getattr(self.args, 'device', None) == 'N01G':
            delay = max(10., self.args.ready_delay)
            if self.args.transfer_timeout < delay:
                raise TimeoutError('N01G export preparation requires at least 10 seconds')
            end = time.monotonic()+delay
            self.log.add('migration_prepare_window', mode=mode, model='N01G',
                         seconds=delay, completion_requires='matching command ACK')
            while time.monotonic()<end:
                try:reply=self.next_pdtp(min(.5,end-time.monotonic()))
                except TimeoutError:continue
                if reply['choice']==OPERATIONS[mode][1] and reply.get('status_code') in PDTP_PREPARE_REJECT_STATUSES:
                    raise FormatError(f'{mode} preparation rejected: {format_pdtp_reply(reply)}')
                self.log.add('prepare_pdtp',**reply)
            return
        self.wait_ready(mode)

    def wait_ready(self,mode):
        end=time.monotonic()+self.args.transfer_timeout
        delay=self.args.ready_delay
        while time.monotonic()<end:
            until=min(end,time.monotonic()+delay)
            while time.monotonic()<until:
                try:reply=self.next_pdtp(min(.5,until-time.monotonic()))
                except TimeoutError:continue
                if reply['choice']==OPERATIONS[mode][1] and reply.get('status_code') in PDTP_PREPARE_REJECT_STATUSES:
                    raise FormatError(f'{mode} preparation rejected: {format_pdtp_reply(reply)}')
                self.log.add('prepare_pdtp',**reply)
            if time.monotonic()>=end:break
            try:
                ready=self.query_ready(seconds=min(self.args.response_timeout,max(.001,end-time.monotonic())),mode=mode)
            except TimeoutError as e:
                self.log.add('migration_prepare_failed',mode=mode,reason='no readiness response')
                raise TimeoutError(f'{mode} readiness query timed out') from e
            if ready:return
            delay=1
        self.log.add('migration_prepare_failed',mode=mode,reason='device remained not ready')
        raise TimeoutError(f'{mode} migration mode not ready')

    def set_id(self,identity,cor=1):
        self.status(cor,126,7,validate_id(identity).encode('ascii')+b'\0')

    def clear_id(self,cor=3):
        self.status(cor,126,8)

    def read_time(self,cor=2):
        self.send(cor,126,5)
        payload=self.wait_omf(cor,254,5)
        if len(payload)!=9 or payload[:2]!=b'\0\0':raise FormatError(f'time read rejected: {payload.hex()}')
        return decode_datetime(payload[2:])

    def set_time(self,text,cor=2):
        self.status(cor,126,6,encode_datetime(text))

    def run_operation(self,operation):
        request,reply_choice=OPERATIONS[operation]
        expected={'reset':7,'initialize':8,'estimate':9}[operation]
        self.send_pdtp(request)
        end=time.monotonic()+self.args.transfer_timeout
        poll_at=time.monotonic()+self.args.ready_delay
        query_pending=False;query_deadline=None;ready=False
        while time.monotonic()<end:
            now=time.monotonic()
            if not ready and not query_pending and now>=poll_at:
                self.send_pdtp(2);query_pending=True
                query_deadline=now+self.args.response_timeout
            try:reply=self.next_pdtp(min(.5,end-time.monotonic()))
            except TimeoutError:
                if query_pending and time.monotonic()>=query_deadline:
                    raise TimeoutError('PDTP ready query timed out')
                continue
            if reply['choice']==reply_choice:
                if reply['status_code']!=expected:raise FormatError(f'{operation} failed: {format_pdtp_reply(reply)}')
                return reply
            if reply['choice']==3:
                if reply['status_code'] not in (0,1):raise FormatError(f'unknown ready response: {format_pdtp_reply(reply)}')
                ready=reply['status_code']==1;query_pending=False;poll_at=time.monotonic()+1
            elif reply['choice'] in STATUS_REPLY_CHOICES and reply['status_code'] in PDTP_ERROR_STATUSES:
                raise FormatError(f'{operation} failed: {format_pdtp_reply(reply)}')
            else:self.log.add('unmatched_pdtp',**reply)
        raise TimeoutError(f'{operation} completion not confirmed')

    def prepare(self,identity,restore=False):
        validate_id(identity)
        mode='import' if restore else 'export'
        self.log.add('migration_prepare',mode=mode,id_sent=False)
        self.prepare_mode(mode)
        self.set_id(identity)


STATUS_REPLY_CHOICES={5,7,9,11,13}
PDTP_ERROR_STATUSES=(2,3,4)
PDTP_PREPARE_REJECT_STATUSES=(2,3,4,6)


NEC_RESTORE_FRAGMENT_SIZE=240
NEC_RESTORE_MIN_GAP_SECONDS=.002
NEC_RESTORE_BURST_BYTES=7680
NEC_RESTORE_BURST_PAUSE_SECONDS=.030

NEC_RESTORE_PACING_CHOICES=('auto','balanced','fast','conservative')
NEC_RESTORE_PACING_PROFILES={
    'conservative':{
        'profile':'nec-conservative',
        'fragment_bytes':NEC_RESTORE_FRAGMENT_SIZE,
        'min_gap_seconds':NEC_RESTORE_MIN_GAP_SECONDS,
        'burst_bytes':NEC_RESTORE_BURST_BYTES,
        'burst_pause_seconds':NEC_RESTORE_BURST_PAUSE_SECONDS,
    },
    'fullspeed':{
        'profile':'nec-fullspeed',
        'fragment_bytes':1020,
        'min_gap_seconds':0.,
        'burst_bytes':3060,
        'burst_pause_seconds':.015,
    },
    'balanced':{
        'profile':'nec-balanced',
        'fragment_bytes':1968,
        'min_gap_seconds':0.,
        'burst_bytes':31488,
        'burst_pause_seconds':.010,
    },
    'fast':{
        'profile':'nec-fast',
        'fragment_bytes':2044,
        'min_gap_seconds':0.,
        'burst_bytes':32704,
        'burst_pause_seconds':.005,
    },
}


def select_restore_pacing(mode='auto',bulk_out_mps=None):
    """Select an NEC PDTF restore pacing profile from mode and endpoint max packet size."""
    if mode not in NEC_RESTORE_PACING_CHOICES:
        raise FormatError(f'unsupported NEC restore pacing mode: {mode}')
    if mode=='auto':
        if isinstance(bulk_out_mps,int) and bulk_out_mps>=512:
            key='balanced'
        elif isinstance(bulk_out_mps,int) and bulk_out_mps>0:
            key='fullspeed'
        else:
            key='conservative'
    else:
        key=mode
    selected=dict(NEC_RESTORE_PACING_PROFILES[key])
    selected['selected_mode']=mode
    selected['bulk_out_mps']=bulk_out_mps
    return selected


class _NecRestorePacer:
    def __init__(self,clock=None,sleep=None,*,min_gap_seconds=NEC_RESTORE_MIN_GAP_SECONDS,
                 burst_bytes=NEC_RESTORE_BURST_BYTES,burst_pause_seconds=NEC_RESTORE_BURST_PAUSE_SECONDS):
        self.clock=clock or time.monotonic
        self.sleep=sleep or time.sleep
        self.min_gap_seconds=min_gap_seconds
        self.burst_bytes=burst_bytes
        self.burst_pause_seconds=burst_pause_seconds
        self.next_write_not_before=None
        self.bytes_since_burst_pause=0
        self.fragments=0
        self.payload_bytes=0
        self.sleep_seconds=0.
        self.burst_pauses=0

    def wait_turn(self):
        if self.next_write_not_before is None:return
        delay=self.next_write_not_before-self.clock()
        if delay>0:
            self.sleep(delay)
            self.sleep_seconds+=delay

    def write_completed(self,payload_bytes,more_in_cp):
        self.fragments+=1
        self.payload_bytes+=payload_bytes
        self.bytes_since_burst_pause+=payload_bytes
        delay=self.min_gap_seconds
        if more_in_cp and self.burst_bytes>0 and self.bytes_since_burst_pause>=self.burst_bytes:
            delay=max(delay,self.burst_pause_seconds)
            self.bytes_since_burst_pause=0
            self.burst_pauses+=1
        self.next_write_not_before=(self.clock()+delay) if delay>0 else None


def reject_vintage_pdtf(args):
    if getattr(args, 'vintage', False):
        raise FormatError(
            'vintage NEC (N901iC generation) has no 6D/7E PDTF migration service or verified CP profile '
            '(6F is firmware delta-update, not PDTF); omit --vintage for generic local CP/CBC commands'
        )


def service_device(args):
    reject_vintage_pdtf(args)
    cmd=args.command
    mutating=cmd in ('reset','initialize','time-set')
    if cmd=='time-set':encode_datetime(args.value)
    if cmd=='id-set':validate_id(args.id)
    if mutating and not getattr(args, 'apply', False):
        raise FormatError('device write requires --yes')
    require_usb_ids(args)
    log=ToolLog(args.output,save_log=getattr(args,'savelog',False),verbose=getattr(args,'verbose',False))
    result={'command':cmd,'status':'running','protocol_confirmed':False}
    try:
        with Session(args,log) as session:
            if cmd=='imei':
                session.send_pdtp(0)
                result.update(session.wait_pdtp(1))
            elif cmd=='ready':
                if args.prepare:
                    session.prepare_mode(args.prepare);result['ready']=True
                else:result['ready']=session.query_ready()
            elif cmd in ('estimate','reset','initialize'):
                result.update(session.run_operation(cmd))
            elif cmd=='time-read':
                session.prepare_mode('export');result['local_time']=session.read_time()
            elif cmd=='time-set':
                session.prepare_mode('import');session.set_time(args.value)
                result.update(local_time=args.value,time_write_acknowledged=True)
                result['readback_local_time']=session.read_time(cor=4)
            elif cmd=='id-set':
                session.prepare_mode(args.mode);session.set_id(args.id)
                result.update(id_set_acknowledged=True,id_cleared=False)
                try:
                    end=time.monotonic()+args.hold_seconds
                    while time.monotonic()<end:
                        try:reply=session.next_pdtp(min(.5,end-time.monotonic()))
                        except TimeoutError:continue
                        if reply['choice'] in STATUS_REPLY_CHOICES and reply['status_code'] in PDTP_PREPARE_REJECT_STATUSES:
                            raise FormatError(f'ID session failed: {format_pdtp_reply(reply)}')
                finally:
                    session.clear_id();result['id_cleared']=True
            elif cmd=='id-clear':
                session.clear_id();result['id_cleared']=True
            else:raise FormatError('unknown service command')
            result['protocol_confirmed']=True
        result['status']='completed'
        return result
    except BaseException as e:
        result.update(status='error',error=repr(e));raise
    finally:
        log.result('service-result.log',result)


def backup_capture(args,output,identity,limit=-1):
    reject_vintage_pdtf(args)
    model=select_device(getattr(args,'device',None))
    require_usb_ids(args)
    core=usb
    log=ToolLog(output,save_log=getattr(args,'savelog',False),verbose=getattr(args,'verbose',False),capture=True)
    result={'protocol':'nec-pdtf','status':'running','device':model,'pdtf_id':identity}
    settings=type('ReceiverSettings',(),{'timeout':args.timeout,'receive_cp':limit,'export_timeout':args.transfer_timeout})()
    try:
        with Session(args,log) as session:
            session.prepare(identity)
            session.send(2,126,1)
            result['start_export_requested']=True
            with TransferProgress('Backup received', total=limit if limit > 0 else None) as progress:
                log.progress = progress
                try:
                    core.receive_cp(session.dev,session.candidate,settings,log,result,session.decoder)
                finally:
                    log.progress = None
            session.send(2,254,2)
            payload=session.wait_omf(2,254,1)
            if payload!=b'\0\0':raise FormatError('export end was rejected')
            session.status(3,126,8)
            result['application_data_session_closed']=True
        result['status']='completed'
        return result
    except BaseException as e:
        result.update(status='error',error=repr(e));raise
    finally:
        write_metadata(Path(output)/'capture.json',result)


def _preflight_restore_volume(task):
    path_str, expected_size, expected_sha256, expected_plain_size, expected_plain_sha256, pdtf_id, device = task
    from function.nec_archive import digest
    raw = Path(path_str).read_bytes()
    if len(raw) != expected_size or digest(raw) != expected_sha256:
        raise FormatError('restore plan hash/order mismatch')
    plain = cps_decode(raw, pdtf_id, device)
    if digest(plain) != expected_plain_sha256 or len(plain) != expected_plain_size:
        raise FormatError('restore plain hash mismatch')
    return raw, plain


def validate_restore_plan(root):
    root=Path(root)
    plan=read_metadata(root/'restore.json')
    require_protocol(plan,'nec-pdtf')
    if plan.get('format')!='PdtfTool.restore.v1' or not plan.get('validated'):
        raise FormatError('unsupported/unvalidated restore plan')
    device=device_name(plan.get('device'))
    from function.nec_archive import MARKER, join_tar_volumes, validate_tar
    expected=1;contents=[];groups={3:[],4:[],5:[]}
    if not 1<=len(plan['volumes'])<=4096:raise FormatError('restore volume count out of bounds')
    if not 1<=len(plan['pdtf_id'])<=32 or not plan['pdtf_id'].isascii() or not plan['pdtf_id'].isalnum():
        raise FormatError('invalid plan PDTF ID')
    for row in plan['volumes']:
        if Path(row['file']).name!=row['file']:raise FormatError('unsafe restore plan path')
    tasks=[(str(root/row['file']),row['size'],row['sha256'],row['plain_size'],row['plain_sha256'],plan['pdtf_id'],device)
           for row in plan['volumes']]
    for row,(raw,plain) in track(zip(plan['volumes'],ordered_map(_preflight_restore_volume,tasks)),
                                 total=len(plan['volumes']),desc='Preflight'):
        if expected>5:raise FormatError('restore plan has extra volumes after object 5')
        if row['object']!=expected:
            raise FormatError('restore plan hash/order mismatch')
        if expected==1:
            if len(plain)!=1048576:raise FormatError('BSS size mismatch')
            expected=2
        elif expected==2:
            if not plain:
                raise FormatError('empty raw EEPROM object')
            expected=3
        else:
            if len(plain)%10240:
                raise FormatError('restore tar volume must use full GNU 10240-byte records; regenerate the restore plan')
            groups[expected].append(plain)
            if plain[265:283]==MARKER:expected+=1
        contents.append(raw)
    if expected==6:
        object_ids=(1,2,3,4,5)
    elif expected==5 and not groups[5]:
        object_ids=(1,2,3,4)
    else:
        raise FormatError('restore plan lacks 4 or 5 complete objects')
    roots={}
    if 'source_objects' in plan:
        if [r['object'] for r in plan['source_objects']]!=list(object_ids):
            raise FormatError('restore plan object list mismatch')
        roots={r['object']:r.get('root') for r in plan['source_objects']}
    for ident in (i for i in object_ids if i>=3):
        validate_tar(join_tar_volumes(groups[ident]),ident,root=roots.get(ident))
    return plan,contents


def restore_device(args,source,output,apply=False):
    reject_vintage_pdtf(args)
    device=select_device(getattr(args,'device',None))
    if not apply:
        raise FormatError('restore requires --yes')
    require_usb_ids(args)
    pacing_mode=getattr(args,'pacing','auto')
    if pacing_mode not in NEC_RESTORE_PACING_CHOICES:
        raise FormatError(f'unsupported NEC restore pacing mode: {pacing_mode}')
    plan,contents=validate_restore_plan(source)
    device=select_device(device,plan.get('device'))
    log=ToolLog(output,save_log=getattr(args,'savelog',False),verbose=getattr(args,'verbose',False))
    result={'status':'running','device':device,'applied_volumes':0,'restore_complete':False}
    try:
        with Session(args,log) as session:
            bulk_out_mps=session.candidate.get('bulk_out_mps') if session.candidate else None
            pacing=select_restore_pacing(pacing_mode,bulk_out_mps)
            fragment_size=pacing['fragment_bytes']
            pacing_profile={
                'profile':pacing['profile'],
                'selected_mode':pacing['selected_mode'],
                'bulk_out_mps':pacing['bulk_out_mps'],
                'fragment_bytes':fragment_size,
                'minimum_gap_after_usb_write_ms':round(pacing['min_gap_seconds']*1000,3),
                'burst_bytes':pacing['burst_bytes'],
                'burst_pause_ms':round(pacing['burst_pause_seconds']*1000,3),
            }
            result['fragment_pacing']=pacing_profile
            log.add('restore_pacing',**pacing_profile)
            session.prepare(plan['pdtf_id'],True)
            session.send(2,126,3)
            with TransferProgress('Restore confirmed', total=len(contents)) as progress:
                for i,cp in enumerate(contents,1):
                    progress.start(i, len(cp))
                    result['current_volume']=i
                    result['phase']='declare_length'
                    log.result('restore-result.log',result)
                    session.status(2,126,9,len(cp).to_bytes(4,'little'))
                    result['phase']='upload_cp'
                    pacer=_NecRestorePacer(min_gap_seconds=pacing['min_gap_seconds'],
                                           burst_bytes=pacing['burst_bytes'],
                                           burst_pause_seconds=pacing['burst_pause_seconds'])
                    fragment_count=0
                    for off in range(0,len(cp),fragment_size):
                        chunk = cp[off:off+fragment_size]
                        pacer.wait_turn()
                        session.send(2,126,11,chunk)
                        fragment_count+=1
                        pacer.write_completed(len(chunk),off+len(chunk)<len(cp))
                        progress.advance(len(chunk))
                    result['last_volume_fragment_pacing']={'fragments':pacer.fragments,
                        'payload_bytes':pacer.payload_bytes,'sleep_seconds':round(pacer.sleep_seconds,6),
                        'burst_pauses':pacer.burst_pauses}
                    log.add('restore_volume_fragments',index=i,fragment_bytes=fragment_size,
                            fragment_count=fragment_count,
                            pacing_profile=pacing_profile['profile'],
                            enforced_sleep_seconds=round(pacer.sleep_seconds,6),
                            burst_pauses=pacer.burst_pauses)
                    result['phase']='await_device_write_status'
                    progress.waiting()
                    session.status(2,126,10,seconds=args.transfer_timeout)
                    progress.confirm()
                    result['applied_volumes']=i
                    log.add('restore_volume',index=i,total=len(contents),size=len(cp))
                    log.result('restore-result.log',result)
            result['phase']='end_import'
            session.status(2,126,4)
            result['phase']='await_import_complete'
            log.result('restore-result.log',result)
            import_status=session.wait_omf(2,254,3,seconds=args.transfer_timeout)
            if import_status!=b'\0\0':
                raise FormatError(f'7e/03 import completion rejected: {import_status.hex()}')
            result['phase']='clear_id'
            log.result('restore-result.log',result)
            session.status(3,126,8)
            result['phase']='await_pdtp_complete'
            log.result('restore-result.log',result)
            completion=session.wait_pdtp(7)
            if completion.get('status_code')!=6:
                raise FormatError(f'PDTP import completion rejected: {format_pdtp_reply(completion)}')
            session.application_shutdown_verified=True
            result.update(status='completed',restore_complete=True,post_reset_performed=False,
                          protocol_write_confirmed=True,application_shutdown_verified=True,
                          import_completion_status=completion['status_code'],phase='finished')
        return result
    except BaseException as e:
        result.update(status='error',error=repr(e));raise
    finally:
        log.result('restore-result.log',result)
