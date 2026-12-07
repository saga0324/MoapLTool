from common.io import write_metadata, print_status
from collections import deque
import time
import queue
import threading
from pathlib import Path
import protocol.omf.usb_core as usb
from protocol.omf.link import OMFLink, ToolLog, wire_frame
from crypto.nec_cp import FormatError, cps_decode, cp_info
from crypto.profiles import panasonic_profile
from crypto.models import DEFAULT_ID
from crypto.models import device_name
from common.cli import require_usb_ids
from protocol.omf.panasonic_sd import is_vintage
from protocol.pdtf.panasonic_codec import request_body, decode_body, decode_datetime
from function.panasonic_archive import save_blob, checked_file, parse_metadata, metadata, validate_plan
from common.progress import bar, track

POST_EXPORT_SETTLE_SECONDS = 0.5


class Session(OMFLink):
    def __init__(self,args,log):
        super().__init__(args,log)
        self.vintage=is_vintage(args)
        self.messages=deque();self.started=False
        self.reader=None;self.reader_stop=threading.Event();self.incoming=queue.Queue()

    def start_reader(self):
        if self.dev is None or self.reader is not None:return
        self.prev_include_hex=getattr(self.decoder,'include_hex',True)
        self.decoder.include_hex=getattr(self.log,'save_log',True) or getattr(self.log,'verbose',False)
        def receive():
            while not self.reader_stop.is_set():
                try:frame=self.next_frame(.5)
                except TimeoutError:continue
                except BaseException as error:
                    self.incoming.put(error);return
                self.incoming.put(frame)
        self.reader_stop.clear()
        self.reader=threading.Thread(target=receive,name='panasonic-usb-reader',daemon=True)
        self.reader.start()

    def stop_reader(self):
        if self.reader is None:return
        try:
            self.reader_stop.set();self.reader.join(timeout=2)
            if self.reader.is_alive():raise TimeoutError('DTM USB reader did not stop')
            self.reader=None
        finally:
            self.decoder.include_hex=getattr(self,'prev_include_hex',True)

    def send(self,choice,**fields):
        body=request_body(choice,vintage=self.vintage,**fields)
        usb.write_bulk(self.dev,self.candidate,wire_frame(body),self.args.timeout,self.log,f'DTM choice {choice}')

    def next_reply(self,seconds):
        if self.messages:return self.messages.popleft()
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            seconds_left=max(.001,end-time.monotonic())
            if self.reader is not None:
                try:frame=self.incoming.get(timeout=seconds_left)
                except queue.Empty:raise TimeoutError('DTM response timed out') from None
                if isinstance(frame,BaseException):raise frame
            else:frame=self.next_frame(seconds_left)
            if (frame['da'],frame['sa'],frame['pd'])!=(254,255,109):
                self.log.add('other_frame',**frame);continue
            should_log=getattr(self.log,'save_log',True) or getattr(self.log,'verbose',False)
            raw_body=frame['body'] if 'body' in frame else bytes.fromhex(frame['body_hex'])
            row=decode_body(raw_body,vintage=self.vintage,include_hex=should_log)
            if should_log:
                self.log.add('dtm_reply',**{k:(v.hex() if isinstance(v,bytes) else v) for k,v in row.items() if k!='data'})
            return row
        raise TimeoutError('DTM response timed out')

    def wait(self,choice,statuses=None,seconds=None):
        end=time.monotonic()+(seconds or self.args.response_timeout);held=[]
        try:
            while time.monotonic()<end:
                row=self.next_reply(max(.001,end-time.monotonic()))
                if row['choice']==choice:
                    if statuses is not None and row.get('status_code') not in statuses:
                        raise FormatError(f'DTM choice {choice} rejected: {row}')
                    return row
                if row['choice'] in (5,7,9,11,13,15,19,25,27) and row.get('status_code') in (2,3,4,9,11,12,13,14,15,18):
                    raise FormatError(f'DTM operation rejected: {row}')
                held.append(row)
            raise TimeoutError(f'DTM choice {choice} completion not confirmed')
        finally:
            self.messages.extendleft(reversed(held))

    def begin(self):
        self.send(0);self.started=True;return self.wait(1)

    def check_device_errors(self):
        if self.dev is None:return
        if any(row['choice']==7 for row in self.messages):
            raise FormatError('DTM import ended before END_OF_DATA')
        raw=usb.read_endpoint(self.dev,self.log,self.candidate['bulk_in'],16384,1,'DTM-error-check')
        frames=list(self.pending);self.pending.clear();frames.extend(self.decoder.feed(raw or b''))
        should_log=getattr(self.log,'save_log',True) or getattr(self.log,'verbose',False)
        for frame in frames:
            if (frame['da'],frame['sa'],frame['pd'])!=(254,255,109):continue
            raw_body=frame['body'] if 'body' in frame else bytes.fromhex(frame['body_hex'])
            row=decode_body(raw_body,vintage=self.vintage,include_hex=should_log)
            if row['choice']==7:raise FormatError(f'DTM import ended before END_OF_DATA: {row}')
            self.messages.append(row)
        if self.decoder.errors:raise FormatError('malformed DTM wire frame: '+str(self.decoder.errors))

    def prepare(self,operation,identity=None,*,import_reset=False):
        if operation==1 and identity is not None and not import_reset:
            raise FormatError('Panasonic import ID requires the restore preparation reset; use restore --yes')
        self.send(12,operation=operation)
        self.wait(13,{1},self.args.transfer_timeout)
        if operation==1 and import_reset:
            self.log.add('dtm_import_preparation_reset',automatic_retry=False)
            self.send(8);self.wait(9,{7},self.args.transfer_timeout)
        if identity is not None:
            self.send(14,identity=identity);self.wait(15,{16})

    def close_application(self,*,allow_partial=False):
        if not self.started:return None
        self.send(22);reply=self.wait(23,{16} if self.vintage else {16,20,21})
        self.started=False
        if reply['status_code']==20 and allow_partial and not self.vintage:
            self.log.add('dtm_session_partial_status',status_code=reply['status_code'],body_hex=reply.get('body_hex'))
            print_status(f"DTM session ended with partial status (status_code=20): {reply}",ok=False)
            self.application_shutdown_verified=True
            return reply
        if reply['status_code']!=16:raise FormatError(f'DTM session ended with partial/error status: {reply}')
        self.application_shutdown_verified=True
        return reply

    def __exit__(self,*exc):
        cleanup=None
        if self.started:
            try:self.close_application()
            except Exception as error:
                cleanup=error;self.log.add('dtm_cleanup_failed',error=str(error))
        try:
            try:self.stop_reader()
            finally:super().__exit__(*exc)
        except Exception:
            if exc[0] is None:raise
        if cleanup is not None and exc[0] is None:raise cleanup


class Receiver:
    def __init__(self,root,device,identity,*,vintage=False):
        self.root=Path(root);self.device=device;self.identity=identity
        self.vintage=bool(vintage);self.profile=panasonic_profile(self.vintage)
        self.records=[];self.current=None;self.cipher=bytearray();self.complete=False;self.total=0;self.end_cp=None

    def decode(self,cp):return cps_decode(cp,self.identity,self.device,profile=self.profile)

    def feed(self,row):
        if self.complete:raise FormatError('DTM data after END_OF_DATA')
        data=row['data']
        if row['kind']==1:
            if self.current:raise FormatError('new DTM header before current record ended')
            cp_info(data,profile=self.profile);plain=self.decode(data);parsed=parse_metadata(plain,vintage=self.vintage)
            if row['terminal']:
                if plain!=metadata(b'END_OF_DATA',b'',self.total,vintage=self.vintage):raise FormatError('DTM end marker/total mismatch')
                self.end_cp=save_blob(self.root,'end.meta.cp',data);self.complete=True;return
            self.current={'total':row['total'],'checksum':row['checksum'],
                          'metadata_cp':save_blob(self.root,f'cp/{len(self.records):06d}.meta.cp',data),
                          'content_cp':None,'parsed':parsed}
            if row['total']==0:self.finish(b'')
            return
        if self.current is None or row['terminal']:
            raise FormatError('DTM fragment without matching metadata')
        self.cipher.extend(data)
        if len(self.cipher)>self.profile.max_cp:raise FormatError('DTM CP exceeds maximum size')
        if row['kind']==2:self.finish(bytes(self.cipher))

    def finish(self,cp):
        row=self.current;flag=row['parsed']['chunk']
        data=self.decode(cp) if cp else b''
        if sum(data)&65535!=row['checksum']:raise FormatError('DTM plaintext checksum mismatch')
        if flag==0 and len(data)!=row['total'] or flag!=0 and not 0<len(data)<=min(row['total'],self.profile.max_plain):
            raise FormatError('DTM content length disagrees with object header')
        if cp:row['content_cp']=save_blob(self.root,f'cp/{len(self.records):06d}.data.cp',cp)
        row.pop('parsed');self.records.append(row);self.total+=len(data)
        self.current=None;self.cipher.clear()


def require_live_ids(args):
    try:
        require_usb_ids(args)
    except ValueError as error:
        raise FormatError('Panasonic live operations require explicit --vid and --pid from the actual device') from error


def record_imei(result, reply, log):
    if reply.get('imei'):
        result['imei']=reply['imei']
        return
    result['imei']='unknown'
    if reply.get('imei_raw'):result['imei_raw']=reply['imei_raw']
    if reply.get('body_hex'):result['imei_hex']=reply['body_hex']
    log.add('dtm_imei_ignored',body_hex=reply.get('body_hex'),imei_raw=reply.get('imei_raw'))


def backup_capture(args,output,identity=DEFAULT_ID):
    model=device_name(getattr(args,'device',None))
    vintage=is_vintage(args);profile=panasonic_profile(vintage)
    require_live_ids(args);root=Path(output);root.mkdir(parents=True,exist_ok=True);(root/'cp').mkdir(parents=True,exist_ok=True)
    log=ToolLog(root,save_log=args.savelog,verbose=args.verbose)
    receiver=Receiver(root,model,identity,vintage=vintage)
    result={'format':'PanaPdtfTool.capture.v1','protocol':profile.name,'device':model,'pdtf_id':identity,
            'whole_export_complete':False,'records':receiver.records}
    write_metadata(root/'capture.json',result)
    try:
        with Session(args,log) as session:
            record_imei(result,session.begin(),log);session.prepare(0,identity)
            session.start_reader()
            session.send(4);started=session.wait(5,{5},args.transfer_timeout)
            result['estimated_bytes']=started['total_bytes'];end=time.monotonic()+args.transfer_timeout
            with bar(total=started['total_bytes'],desc='DTM backup',unit='B',unit_scale=True,unit_divisor=1024) as progress:
                while not receiver.complete:
                    if time.monotonic()>=end:raise TimeoutError('DTM export deadline reached')
                    row=session.next_reply(min(args.response_timeout,max(.001,end-time.monotonic())))
                    if row['choice']!=24:raise FormatError(f'unexpected DTM export reply: {row}')
                    before=receiver.total;receiver.feed(row);progress.update(receiver.total-before)
                    if args.verbose:log.add('dtm_saved',records=len(receiver.records),plain_bytes=receiver.total)
            if POST_EXPORT_SETTLE_SECONDS>0:
                time.sleep(POST_EXPORT_SETTLE_SECONDS)
            session.send(16);clock=session.wait(17);result['calendar_hex']=clock['calendar'].hex()
            if clock['calendar']==bytes(8):
                result['local_time']='Time Not Set'
                log.add('dtm_calendar_not_set',status_code=clock.get('status_code'))
                print_status('Time Not Set',ok=False)
            elif clock.get('status_code')!=16:
                raise FormatError(f'DTM choice 17 rejected: {clock}')
            else:
                result['local_time']=decode_datetime(clock['calendar'])
            close_reply=session.close_application(allow_partial=True)
            if close_reply and close_reply.get('status_code')!=16:
                result['close_status_code']=close_reply['status_code']
        result.update(whole_export_complete=True,plain_bytes=receiver.total,end_cp=receiver.end_cp)
    except BaseException as error:
        result['error']=str(error);raise
    finally:write_metadata(root/'capture.json',result)
    return result


def restore_device(args,source,apply=False):
    model=device_name(getattr(args,'device',None))
    vintage=is_vintage(args);profile=panasonic_profile(vintage)
    if not apply:raise FormatError('restore requires --yes')
    require_live_ids(args)
    plan=validate_plan(source,model,vintage=vintage);root=Path(source)
    result={'protocol':profile.name,'device':plan['device'],'total_bytes':plan['total_bytes'],
            'records':len(plan['records']),'usb_opened':False,
            'device_transfer_confirmed':False}
    log=ToolLog(args.output,save_log=args.savelog,verbose=args.verbose)
    try:
        with Session(args,log) as session:
            result['usb_opened']=True;session.begin();session.prepare(1,plan['pdtf_id'],import_reset=True)
            result['import_preparation_reset_confirmed']=True
            session.send(6,total=plan['total_bytes']);session.wait(25,{6})
            deadline=time.monotonic()+args.transfer_timeout
            total_cp_bytes=sum(row['content_cp']['size'] for row in plan['records'] if row.get('content_cp'))
            with (bar(total=len(plan['records']),desc='DTM upload',unit='record',position=0) as rec_bar,
                  bar(total=total_cp_bytes,desc='DTM bytes',unit='B',unit_scale=True,unit_divisor=1024,position=1,leave=False) as byte_bar):
                def send_record(row,terminal=0):
                    if time.monotonic()>=deadline:raise TimeoutError('DTM restore deadline reached')
                    header=checked_file(root,row['metadata_cp'])
                    session.send(24,kind=1,terminal=terminal,total=row['total'],checksum=row['checksum'],data=header)
                    if not terminal:session.check_device_errors()
                    if row.get('content_cp'):
                        cp=checked_file(root,row['content_cp'])
                        for off in range(0,len(cp),2000):
                            if time.monotonic()>=deadline:raise TimeoutError('DTM restore deadline reached')
                            chunk=cp[off:off+2000]
                            session.send(24,kind=2 if off+2000>=len(cp) else 0,total=row['total'],checksum=row['checksum'],data=chunk)
                            session.check_device_errors()
                            byte_bar.update(len(chunk))
                    if terminal:result['end_marker_sent']=True
                    else:
                        result['sent_records']=result.get('sent_records',0)+1
                        rec_bar.update(1)
                    log.add('dtm_record_sent',records=result.get('sent_records',0),terminal=bool(terminal),
                            total_records=len(plan['records']))
                for row in plan['records']:send_record(row)
                send_record({'metadata_cp':plan['end_cp'],'total':0,'checksum':0},1)
            session.wait(7,{6},max(.001,deadline-time.monotonic()))
            result['device_transfer_confirmed']=True
            session.close_application()
    except BaseException as error:
        result['error']=str(error);raise
    finally:log.result('restore-result.log',result)
    return result


def service_device(args):
    cmd=args.command
    vintage=is_vintage(args);profile=panasonic_profile(vintage)
    if vintage and cmd=='initialize':
        raise FormatError('vintage Panasonic DTM has no choice 26/27 initialize operation')
    if cmd=='id-set' and args.mode=='import':
        raise FormatError('Panasonic import ID requires restore preparation cleanup; use the complete restore --yes workflow')
    if cmd in ('reset','initialize') and not getattr(args,'apply',False):
        raise FormatError('device write requires --yes')
    require_live_ids(args);log=ToolLog(args.output,save_log=args.savelog,verbose=args.verbose)
    result={'command':cmd,'protocol':profile.name,'protocol_confirmed':False}
    with Session(args,log) as session:
        record_imei(result,session.begin(),log)
        if cmd=='ready':
            session.send(2);reply=session.wait(3);result['ready']=reply['status_code']==1;result['status_code']=reply['status_code']
        elif cmd in ('estimate','reset','initialize'):
            operation={'estimate':2,'reset':3,'initialize':4}[cmd];session.prepare(operation)
            choice={'estimate':10,'reset':8,'initialize':26}[cmd]
            expected={'estimate':8,'reset':7,'initialize':19}[cmd]
            session.send(choice);reply=session.wait({10:11,8:9,26:27}[choice],{expected},args.transfer_timeout)
            if reply['status_code']!=expected:raise FormatError(f'DTM {cmd} completion rejected: {reply}')
            if cmd=='estimate':result['estimated_bytes']=reply['total_bytes']
        elif cmd=='id-set':
            session.prepare(0 if args.mode=='export' else 1,args.id)
            if args.hold_seconds:time.sleep(args.hold_seconds)
        session.close_application();result.update(protocol_confirmed=True,id_cleared=True)
    log.result('service-result.log',result);return result
