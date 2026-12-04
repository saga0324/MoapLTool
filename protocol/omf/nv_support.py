import hashlib
import time
from protocol.omf.link import ToolLog
import protocol.omf.usb_core as usb

INFO_READS = (
    ('device-model', 0x4D, 0x00, bytes.fromhex('10'), 10),
    ('rewrite-version', 0x4D, 0x00, bytes.fromhex('13'), 8),
)
NEC_VINTAGE_INFO_READS = (
    ('device-model', 0x4D, 0x00, bytes.fromhex('10'), 10),
    ('aladin-version', 0x4D, 0x00, bytes.fromhex('13'), 8),
    ('drewrite-a-version', 0x4D, 0x00, bytes.fromhex('14'), 2),
    ('rom-versions', 0x4D, 0x00, bytes.fromhex('11'), 4),
    ('internal-versions', 0x4D, 0x00, bytes.fromhex('12'), 10),
)
ALL_READS = INFO_READS

PANASONIC_VERSION_READS = (
    ('pre-version', 0x4D, 0x11, b'\x00', 12),
    ('user-version', 0x4D, 0x11, b'\x01', 20),
    ('cram-version', 0x4D, 0x11, b'\x02', 12),
)

PANASONIC_VINTAGE_VERSION_READS = (
    ('device-model', 0x4D, 0x00, b'\x13', 10),
    *PANASONIC_VERSION_READS,
)


def compare_panasonic_version(session, selector, expected):
    if type(selector) is not int or selector not in range(3):
        raise ValueError('version selector must be 0, 1 or 2')
    length = (12, 20, 12)[selector]
    if len(expected) != length:
        raise ValueError(f'expected version must contain exactly {length} bytes')
    reply = session.exchange(0x4D, 0x12, bytes((selector,)) + expected,
                             accepted_statuses=(0, 0xFFFF))
    status, data = reply['status'], reply['data']
    if status == 0 and not data:
        return {'matched': True, 'expected_hex': expected.hex()}
    if status == 0xFFFF and len(data) == length:
        return {'matched': False, 'expected_hex': expected.hex(), 'current_hex': data.hex()}
    raise ValueError('version comparison failed or returned an invalid payload length')

class VersionLog(ToolLog):
    def __init__(self, root, *, save_log=False):
        super().__init__(root, save_log=save_log)
        self.cleanup = None

    def add(self, event, **fields):
        if event == 'usb_cleanup':
            self.cleanup = fields
        super().add(event, **fields)


def read_once(link, log, spec, correlation, response_timeout, *, allowlist=ALL_READS):
    if spec not in allowlist:
        raise ValueError('request is not in immutable read allowlist')
    name, group, command, payload, size = spec
    body = bytes((correlation, 0x10, group, command)) + payload
    raw = usb.framed_omf_command(body)
    log.save(name + '-request.bin', raw)
    row = {'name': name, 'request_group': group, 'command': command,
           'correlation': correlation, 'payload_hex': payload.hex(),
           'request_wire_hex': raw.hex(), 'expected_data_length': size,
           'started_at': time.time()}
    usb.write_bulk(link.dev, link.candidate, raw, link.args.timeout, log, name)
    deadline = time.monotonic() + response_timeout
    while time.monotonic() < deadline:
        frame = link.next_frame(max(.001, deadline - time.monotonic()))
        log.add('omf_response_frame', **frame)
        if (frame['da'], frame['sa'], frame['pd']) != (0xE1, 0xE0, 0x40):
            continue
        answer = bytes.fromhex(frame['body_hex'])
        if len(answer) < 4 or answer[0] != correlation:
            continue
        row['response'] = frame
        row['finished_at'] = time.time()
        log.save(name + '-response-tlpc.bin', bytes.fromhex(frame['tlpc_hex']))
        if answer[:4] != bytes((correlation, 0x10, group | 0x80, command)):
            row['ok'] = False
            row['error'] = 'unexpected or rejected response header: ' + answer.hex()
            return row
        reply = answer[4:]
        row['status_hex'] = reply[:2].hex()
        if len(reply) < 2:
            row.update(ok=False, error='missing diagnostic status')
            return row
        if reply[:2] != b'\0\0':
            row.update(ok=True, available=False, reason='device did not provide a version')
            return row
        data = reply[2:]
        row['actual_data_length'] = len(data)
        if not data:
            row.update(ok=True, available=False, reason='empty version payload')
            return row
        if len(data) != size:
            row['ok'] = False
            row['error'] = 'response length mismatch'
            return row
        filename = name + '.bin'
        log.save(filename, data)
        row.update(ok=True, available=True, data_hex=data.hex(),
                   sha256=hashlib.sha256(data).hexdigest())
        if log.root is not None:
            row['data_file']=filename
        return row
    raise TimeoutError('matching diagnostic response timeout')
