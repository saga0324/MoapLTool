from common.textlog import append_event, write_report, event_text
from common.io import logging_enabled, invalidate_metadata, console_text
from collections import deque
import time
import sys
import threading
from pathlib import Path
import protocol.omf.usb_core as usb
from crypto.nec_cp import FormatError


def wire_frame(body, da=255, sa=254, pd=109):
    if len(body)>65535:raise FormatError('wire body exceeds 16-bit length')
    raw=bytes((da,sa,pd))+len(body).to_bytes(2,'little')+body
    escaped=raw.replace(b'\xfd',b'\xfd\xed').replace(b'\xfe',b'\xfd\xee').replace(b'\xff',b'\xfd\xef')
    return b'\xff'+escaped+b'\xfe'


def matching_devices(args,backend):
    import usb.core
    if (type(getattr(args,'vid',None)) is not int or type(getattr(args,'pid',None)) is not int
            or not 0 <= args.vid <= 0xffff or not 0 <= args.pid <= 0xffff):
        raise FormatError('device operations require explicit --vid and --pid')
    return list(usb.core.find(find_all=True, backend=backend,
                              idVendor=args.vid, idProduct=args.pid) or [])


class ToolLog:
    progress = None

    def __init__(self, root=None, *, save_log=False, verbose=False, capture=False):
        save_log = save_log or logging_enabled()
        if save_log and root is None:
            root = Path('logs') / ('session-' + str(time.time_ns()))
        self.root = Path(root) if root is not None else None
        self.save_log, self.verbose = save_log, verbose
        self.path = self.root / 'events.log' if self.root else None
        self.appended = set()
        self.event_lock = threading.Lock()
        if self.root is not None and (save_log or capture):
            self.root.mkdir(parents=True, exist_ok=True)
            if capture:
                for old in self.root.glob('cp-[0-9][0-9][0-9][0-9].*'):
                    if old.is_file() and old.suffix in ('.bin', '.partial'):
                        old.unlink()
                invalidate_metadata(self.root / 'capture.json')
            if save_log:
                self.path.write_text('', encoding='utf-8')

    def append(self, name, raw):
        if not self.save_log:
            return
        mode = 'ab' if name in self.appended else 'wb'
        with (self.root / name).open(mode) as stream:
            stream.write(raw)
        self.appended.add(name)

    def save(self, name, raw):
        if self.root is None:
            return
        (self.root / name).write_bytes(raw)
        self.add('artifact', file=name, length=len(raw), sha256=__import__('hashlib').sha256(raw).hexdigest())

    def result(self, name, result):
        if self.root is not None:
            write_report(self.root / name, result)

    def add(self, event, **fields):
        if self.save_log:
            with self.event_lock:
                append_event(self.path, event, **fields)
        if self.verbose:
            from tqdm import tqdm
            failed = (bool(fields.get('error') or fields.get('errors'))
                      or any(fields.get(key) is False for key in ('ok', 'success', 'valid'))
                      or event.endswith(('_failed', '_timeout')))
            message = event_text(event, fields).rstrip()
            tqdm.write(console_text(message, ok=not failed), file=sys.stderr)
        if self.progress is not None:
            self.progress.event(event, fields)


class OMFLink:
    def __init__(self, args, log):
        self.args,self.log=args,log
        self.dev=None;self.claimed=[];self.link=False;self.active=False
        self.shutdown_acknowledged = False
        self.decoder=usb.WireDecoder();self.pending=deque();self.candidate=None

    def __enter__(self):
        from common.cli import require_usb_ids
        require_usb_ids(self.args)
        import usb.core
        import usb.util
        backend,label=globals()['usb'].find_libusb()
        devices=matching_devices(self.args,backend)
        if len(devices)!=1:raise FormatError(f'Found {len(devices)} matching devices; check --vid/--pid or connect only one handset')
        self.dev=devices[0]
        self.log.add('device',vid=self.dev.idVendor,pid=self.dev.idProduct,backend=label)
        try:
            core=globals()['usb']
            head=core.control(self.dev,self.log,0x80,6,0x100,0,18,'device-descriptor',self.args.timeout)
            configs=[core.parse_descriptors(core.read_config(self.dev,self.log,i,self.args.timeout)) for i in range(head[17])]
            active=core.control(self.dev,self.log,0x80,8,0,0,1,'configuration',self.args.timeout)[0]
            if active==0:
                self.log.add('set_configuration',value=1)
                self.dev.set_configuration(1);active=1
            config=next((c for c in configs if c['configuration_value']==active),None)
            if config is None:raise FormatError('active USB configuration was not described')
            self.candidate=next((c for c in config['candidates'] if c['control_interface']==self.args.interface and 192 in c['capabilities'].get('0',[])),None)
            if self.candidate is None or any(self.candidate[k] is None for k in ('data_interface','bulk_in','bulk_out','interrupt_in')):
                raise FormatError('requested OMF interface or its endpoints are absent/ambiguous')
            c=self.candidate
            modes=core.control(self.dev,self.log,0xC1,0x61,0,c['control_interface'],64,'modes',self.args.timeout)
            if not modes or modes[0]!=len(modes) or 192 not in modes[1:]:raise FormatError('mode C0 query failed')
            for i in (c['control_interface'],c['data_interface']):
                usb.util.claim_interface(self.dev,i);self.claimed.append(i)
                alt=core.control(self.dev,self.log,0x81,10,0,i,1,'alternate',self.args.timeout)
                if alt!=b'\0':raise FormatError('only current alternate zero is supported')
            core.drain_notifications(self.dev,c['interrupt_in'],self.log)
            core.control(self.dev,self.log,0x41,0x62,getattr(self.args,'link_model',0),c['control_interface'],b'\x02\xc0','link',self.args.timeout)
            self.link=core.wait_ack(self.dev,c['interrupt_in'],c['control_interface'],self.args.timeout,self.log,'link')
            if not self.link:raise FormatError('link refused; device may retain a previous session')
            core.drain_notifications(self.dev,c['interrupt_in'],self.log)
            core.control(self.dev,self.log,0x41,0x60,192,c['control_interface'],b'','activate',self.args.timeout)
            self.active=core.wait_ack(self.dev,c['interrupt_in'],c['control_interface'],self.args.timeout,self.log,'activate')
            if not self.active:raise FormatError('activation not acknowledged')
            return self
        except BaseException as e:
            self.__exit__(type(e),e,e.__traceback__)
            raise

    def __exit__(self,*exc):
        import usb.util
        errors=[]
        shutdown_acknowledged = getattr(self, 'shutdown_acknowledged', False)
        if self.dev:
            core=globals()['usb']; c=self.candidate
            if self.link and not shutdown_acknowledged:
                for req,value,label in ([(0x60,0,'deactivate')] if self.active else [])+[(0x63,getattr(self.args,'link_model',0),'close-link')]:
                    try:
                        core.drain_notifications(self.dev,c['interrupt_in'],self.log)
                        core.control(self.dev,self.log,0x41,req,value,c['control_interface'],b'',label,self.args.timeout)
                        if not core.wait_ack(self.dev,c['interrupt_in'],c['control_interface'],self.args.timeout,self.log,label):errors.append(label)
                    except Exception as e:errors.append(repr(e))
            for i in reversed(self.claimed):
                try:usb.util.release_interface(self.dev,i)
                except Exception as e:errors.append(repr(e))
            try:usb.util.dispose_resources(self.dev)
            except Exception as e:errors.append(repr(e))
        self.log.add('usb_cleanup',errors=errors,application_shutdown_verified=getattr(self,'application_shutdown_verified',False),
                     shutdown_acknowledged=shutdown_acknowledged, local_resources_only=shutdown_acknowledged)
        self.dev=None
        if errors and exc[0] is None and not shutdown_acknowledged:raise FormatError(f'USB cleanup incomplete: {errors}')

    def next_frame(self,seconds):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            if self.pending:return self.pending.popleft()
            raw=usb.read_endpoint(self.dev,self.log,self.candidate['bulk_in'],16384,min(500,max(1,int((deadline-time.monotonic())*1000))),'application')
            if raw:
                self.pending.extend(self.decoder.feed(raw))
                if self.decoder.errors:raise FormatError('malformed wire frame: '+str(self.decoder.errors))
        raise TimeoutError('device application response timeout')
