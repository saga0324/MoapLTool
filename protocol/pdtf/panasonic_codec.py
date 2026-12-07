from datetime import datetime
import struct
from crypto.nec_cp import FormatError
from protocol.pdtf.nec_codec import validate_id

_RECORD_HDR = struct.Struct('>BIBHBHBH')


class Bits:
    def __init__(self, raw=b''):
        self.bits=''.join(f'{b:08b}' for b in raw)
        self.pos=0

    def put(self, value, width):
        if not isinstance(value,int) or not 0<=value<1<<width:
            raise FormatError('PER integer outside field range')
        self.bits+=f'{value:0{width}b}' if width else ''

    def take(self, width):
        if self.pos+width>len(self.bits):raise FormatError('truncated DTM PER')
        value=int(self.bits[self.pos:self.pos+width] or '0',2);self.pos+=width
        return value

    def align(self, reading=False):
        if reading:
            if self.take((-self.pos)%8):raise FormatError('nonzero DTM PER alignment')
        else:self.bits+='0'*((-len(self.bits))%8)

    def octets(self, data):
        for b in data:self.put(b,8)

    def read(self, size):return bytes(self.take(8) for _ in range(size))

    def packed(self):
        self.align()
        return bytes(int(self.bits[i:i+8],2) for i in range(0,len(self.bits),8))

    def finish(self):
        left=len(self.bits)-self.pos
        if left>=8 or self.take(left):raise FormatError('extra DTM PER bytes/padding')


def put_length(bits, size):
    if not 0<=size<16384:raise FormatError('DTM PER open type exceeds limit')
    if size<128:bits.put(size,8)
    else:bits.put(0x8000|size,16)


def take_length(bits):
    first=bits.take(8)
    if first<128:return first
    if first>=192:raise FormatError('fragmented PER length unsupported')
    size=((first&63)<<8)|bits.take(8)
    if size<128:raise FormatError('noncanonical PER length')
    return size


def envelope(choice, inner, *, vintage=False):
    outer=Bits()
    if not 0<=choice<=(25 if vintage else 27):raise FormatError('unknown Panasonic DTM choice')
    if choice<12:
        outer.put(choice,5);outer.bits+=inner.bits
    else:
        outer.put(0x80+choice-12,8)
        raw=inner.packed();put_length(outer,len(raw));outer.octets(raw)
    return outer.packed()


def record_fields(kind, terminal, total, checksum, data):
    if kind not in (0,1,2) or terminal not in (0,1) or not 1<=len(data)<=2000:
        raise FormatError('invalid DTM segment kind, terminal flag or length')
    b=Bits();b.put(0,1);b.put(0,1);b.put(kind,2);b.put(terminal,1);b.align()
    b.put(total,32)
    for value in (checksum,len(data)-1,len(data)-1):
        b.put(0,8);b.put(value,16)
    b.octets(data)
    return b


def _encode_record_24(kind, terminal, total, checksum, data):
    if kind not in (0, 1, 2) or terminal not in (0, 1) or not 1 <= len(data) <= 2000:
        raise FormatError('invalid DTM segment kind, terminal flag or length')
    if not isinstance(total, int) or not 0 <= total < 0x100000000:
        raise FormatError('PER integer outside field range')
    if not isinstance(checksum, int) or not 0 <= checksum < 0x10000:
        raise FormatError('PER integer outside field range')
    n = len(data)
    inner_len = 14 + n
    prefix = bytes((0x8C, inner_len)) if inner_len < 128 else struct.pack('>BH', 0x8C, 0x8000 | inner_len)
    return prefix + _RECORD_HDR.pack((kind << 4) | (terminal << 3), total, 0, checksum, 0, n - 1, 0, n - 1) + bytes(data)


def _decode_record_24(raw, include_hex):
    if len(raw) < 2:
        raise FormatError('truncated DTM PER')
    first = raw[1]
    if first < 128:
        size = first
        off = 2
    elif first >= 192:
        raise FormatError('fragmented PER length unsupported')
    else:
        if len(raw) < 3:
            raise FormatError('truncated DTM PER')
        size = ((first & 63) << 8) | raw[2]
        if size < 128:
            raise FormatError('noncanonical PER length')
        off = 3
    if off + size > len(raw):
        raise FormatError('truncated DTM PER')
    if off + size != len(raw):
        raise FormatError('extra DTM PER bytes/padding')
    if size < 14:
        return None
    flags, total, z0, checksum, z1, n_m1, z2, decl_m1 = _RECORD_HDR.unpack_from(raw, off)
    if flags & 0xC0:
        raise FormatError('extended DTM data record')
    kind = (flags >> 4) & 3
    if kind > 2:
        raise FormatError('invalid DTM segment')
    terminal = (flags >> 3) & 1
    if flags & 0x07:
        raise FormatError('nonzero DTM PER alignment')
    if z0 or z1 or z2:
        raise FormatError('extended DTM record integer')
    n = n_m1 + 1
    declared = decl_m1 + 1
    if n != declared or n > 2000:
        raise FormatError('invalid DTM fragment length')
    if 14 + n > size:
        raise FormatError('truncated DTM PER')
    if 14 + n != size:
        raise FormatError('extra DTM PER bytes/padding')
    row = {'choice': 24, 'kind': kind, 'terminal': terminal, 'total': total,
           'checksum': checksum, 'data': bytes(raw[off + 14:off + size])}
    if include_hex:
        row['body_hex'] = raw.hex()
    return row


def request_body(choice, *, operation=0, identity=None, total=0, calendar=None,
                 kind=0, terminal=0, checksum=0, data=b'', vintage=False):
    if choice not in range(0,26 if vintage else 28,2):raise FormatError('not a DTM request choice')
    if choice==24:
        return _encode_record_24(kind,terminal,total,checksum,data)
    b=Bits()
    if choice<12:b.put(choice,5)
    if choice in (0,2,4,8,10,16,20,22,26):b.put(0,1)
    elif choice==6:
        b.put(1,1);b.put(0,7);b.put(1,1);b.align();b.put(4,8);b.put(total,32)
    elif choice==12:
        if operation not in range(4 if vintage else 5):raise FormatError('invalid DTM preparation operation')
        b.put(0,1);b.put(0,1);b.put(operation,2 if vintage else 3)
    elif choice==14:
        raw=validate_id(identity).encode('ascii').ljust(33,b'\0')
        b.put(0,1);b.align();b.octets(raw)
    elif choice==18:
        raw=encode_datetime(calendar)
        b.put(0,1);b.octets(raw+bytes(8))
    return b.packed() if choice<12 else envelope(choice,b,vintage=vintage)


def decode_body(raw, *, vintage=False, include_hex=True):
    if raw and raw[0] == 0x8C:
        fast = _decode_record_24(raw, include_hex)
        if fast is not None:
            return fast
    b=Bits(raw)
    extended=b.take(1)
    if extended:
        if b.take(1):raise FormatError('large DTM choice index unsupported')
        choice=b.take(6)+12
        size=take_length(b);inner=b.read(size);b.finish();b=Bits(inner)
    else:choice=b.take(4)
    if choice>(25 if vintage else 27):raise FormatError('unknown DTM choice')
    row={'choice':choice,'body_hex':raw.hex()}
    if choice==1:
        imei=None
        if len(raw)==9 and not b.take(2):
            digits=[b.take(4) for _ in range(15)]
            if b.take(len(b.bits)-b.pos)==0:
                raw_imei=''.join(f'{x:X}' for x in digits)
                if all(x<=9 for x in digits):imei=raw_imei
                else:row['imei_raw']=raw_imei
        row['imei']=imei
        return row
    elif choice==24:
        if b.take(2):raise FormatError('extended DTM data record')
        kind=b.take(2)
        if kind>2:raise FormatError('invalid DTM segment')
        terminal=b.take(1);b.align(True);total=b.take(32)
        values=[]
        for _ in range(3):
            if b.take(8):raise FormatError('extended DTM record integer')
            values.append(b.take(16))
        checksum,n,declared=values;n+=1;declared+=1
        if n!=declared or n>2000:raise FormatError('invalid DTM fragment length')
        row.update(kind=kind,terminal=terminal,total=total,checksum=checksum,data=b.read(n))
    elif choice%2:
        seq_extension=b.take(1)
        if b.take(1):
            if b.take(1):raise FormatError('large DTM status extension')
            status=b.take(6)+12
        else:
            status=b.take(4)
            if status>=12:raise FormatError('invalid root DTM status')
        if status>(18 if vintage else 21):raise FormatError('unknown DTM status')
        row['status_code']=status
        if choice==5:
            if seq_extension!=1 or b.take(7)!=0 or b.take(1)!=1:
                raise FormatError('missing DTM export amount extension')
            b.align(True)
            if take_length(b)!=4:raise FormatError('invalid export amount length')
            row['total_bytes']=b.take(32)
        else:
            if seq_extension:raise FormatError('unexpected DTM sequence extension')
            if choice==11:
                b.align(True);row['total_bytes']=b.take(32)
            elif choice==17:row['calendar']=b.read(8)
            elif choice==21:
                b.align(True);row['processed_bytes']=b.take(32);row['total_bytes']=b.take(32)
    else:raise FormatError('unexpected DTM request in response stream')
    b.finish();return row


def encode_datetime(text):
    try:date=datetime.strptime(text,'%Y-%m-%dT%H:%M:%S')
    except (ValueError,TypeError) as e:raise FormatError('invalid local calendar YYYY-MM-DDTHH:MM:SS') from e
    if date.isoformat(timespec='seconds')!=text:raise FormatError('calendar must use exact YYYY-MM-DDTHH:MM:SS')
    return date.year.to_bytes(2,'big')+bytes((date.month,date.day,date.isoweekday()%7,date.hour,date.minute,date.second))


def decode_datetime(raw):
    if len(raw)!=8:raise FormatError('invalid DTM calendar length')
    if raw[4]>6:raise FormatError('invalid DTM calendar weekday')
    try:return datetime(int.from_bytes(raw[:2],'big'),*raw[2:4],*raw[5:8]).isoformat(timespec='seconds')
    except ValueError as e:raise FormatError('invalid DTM calendar') from e
