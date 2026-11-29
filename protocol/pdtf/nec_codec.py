from datetime import datetime
from crypto.nec_cp import FormatError
from protocol.omf.link import wire_frame

REQUESTS = {0, 2, 4, 6, 8, 10, 12}
STATUS_CHOICES = {3, 5, 7, 9, 11, 13}
OPERATIONS = {'export': (4, 5), 'import': (6, 7),
              'reset': (8, 9), 'initialize': (10, 11), 'estimate': (12, 13)}
PDTP_STATUS_NAMES = {
    0: 'not ready',
    1: 'ready',
    2: 'low battery',
    3: 'rejected by handset UI or busy/communication check',
    4: 'operation failed',
    5: 'export completed',
    6: 'import completed',
    7: 'reset completed',
    8: 'initialize completed',
    9: 'estimate completed',
}


def pdtp_status_text(status_code):
    return PDTP_STATUS_NAMES.get(status_code, f'unknown status {status_code}')


def format_pdtp_reply(reply):
    choice = reply.get('choice')
    status = reply.get('status_code')
    raw = reply.get('body_hex')
    parts = [f'choice={choice}']
    if status is not None:
        parts.append(f'status={status}')
    if raw:
        parts.append(f'raw={raw}')
    detail = ', '.join(parts)
    if status is None:
        return detail
    return f'{pdtp_status_text(status)} ({detail})'


def request_body(choice):
    if choice not in REQUESTS:
        raise FormatError('unsupported PDTP request choice')
    return bytes([choice << 3])


def request_frame(choice):
    body = request_body(choice)
    return wire_frame(body)


def decode_response(body):
    if not body or body[0] & 0x80:
        raise FormatError('short or extended PDTP response')
    choice = body[0] >> 3
    value = int.from_bytes(body, 'big')
    total = len(body) * 8
    used = 5

    def take(n):
        nonlocal used
        if used + n > total:
            raise FormatError('truncated PDTP response')
        result = (value >> (total - used - n)) & ((1 << n) - 1)
        used += n
        return result

    row = {'choice': choice, 'body_hex': body.hex()}
    if choice == 1:
        if take(2):
            raise FormatError(f'unsupported PDTP IMEI length encoding (raw={body.hex()})')
        digits = [take(4) for _ in range(15)]
        raw_imei = ''.join(f'{d:X}' for d in digits)
        if any(d > 9 for d in digits):
            raise FormatError(f'invalid IMEI decimal digit: {raw_imei} (raw={body.hex()})')
        row['imei'] = raw_imei
    elif choice in STATUS_CHOICES:
        status = take(6)
        if status > 12:
            raise FormatError('invalid PDTP status enumeration')
        row['status_code'] = status
        if choice == 13:
            if take(1):
                raise FormatError('unsupported PDTP estimate integer encoding')
            size = take(2) + 1
            if take((-used) % 8):
                raise FormatError('nonzero PDTP integer alignment bits')
            amount = take(size * 8)
            if size > 1 and amount < 1 << ((size - 1) * 8):
                raise FormatError('noncanonical PDTP integer length')
            row.update(estimated_kib=amount, estimated_bytes=amount * 1024)
    else:
        raise FormatError(f'unsupported PDTP response choice {choice}')
    if total - used >= 8 or take(total - used):
        raise FormatError('extra bytes or nonzero PDTP padding')
    return row


def validate_id(identity):
    if not isinstance(identity, str) or not 1 <= len(identity) <= 32 or not identity.isascii() or not identity.isalnum():
        raise FormatError('PDTF ID must be 1..32 ASCII alphanumeric characters')
    return identity


def encode_datetime(text):
    try:
        date = datetime.strptime(text, '%Y-%m-%dT%H:%M:%S')
    except ValueError as e:
        raise FormatError('date must be valid local handset time YYYY-MM-DDTHH:MM:SS') from e
    if date.strftime('%Y-%m-%dT%H:%M:%S') != text:
        raise FormatError('date must use exact YYYY-MM-DDTHH:MM:SS format')
    nums = (date.year % 100, date.year // 100, date.month, date.day,
            date.hour, date.minute, date.second)
    return bytes((n // 10) * 16 + n % 10 for n in nums)


def decode_datetime(raw):
    if len(raw) != 7 or any((x >> 4) > 9 or (x & 15) > 9 for x in raw):
        raise FormatError('invalid seven-byte BCD calendar response')
    nums = [(x >> 4) * 10 + (x & 15) for x in raw]
    try:
        date = datetime(nums[1] * 100 + nums[0], *nums[2:])
    except ValueError as e:
        raise FormatError('invalid calendar date returned by phone') from e
    return date.isoformat(timespec='seconds')
