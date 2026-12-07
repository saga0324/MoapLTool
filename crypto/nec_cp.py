import secrets
import struct
from .misty1 import FormatError, Misty1, cbc, xor, MASK
from .constants import HASH_INITIAL, IDENTITY_TABLE
from .profiles import NEC

def rol(value, n):
    return ((value << n) | (value >> (32-n))) & MASK


def compression(block, *, profile=NEC):
    if len(block) != 64:
        raise FormatError('handset hash compression needs exactly 64 bytes')
    h = struct.unpack('>5I', HASH_INITIAL)
    words = list(struct.unpack('>16I', block))
    for i in range(16, 80):
        words.append(rol(words[i-3]^words[i-8]^words[i-14]^words[i-16], 1))
    a,b,c,d,e = h
    for i,w in enumerate(words):
        if i<20:
            f,k = (b&c)|((~b)&d), 0x5A827999
        elif i<40:
            f,k = b^c^d, 0x6ED9EBA1
        elif i<60:
            f,k = (b&c)|(b&d)|(c&d), 0x8F1BBCDC
        else:
            f,k = b^c^d, 0xCA62C1D6
        a,b,c,d,e = (rol(a,5)+f+(0 if profile.omit_hash_e else e)+k+w)&MASK,a,rol(b,30),c,d
    return struct.pack('>5I', *((x+y)&MASK for x,y in zip(h,(a,b,c,d,e))))


def handset_hash(data, *, profile=NEC):
    padded = data + b'\x80'
    padded += bytes((56-len(padded))%64) + struct.pack('>Q', len(data)*8)
    return compression(padded[:64], profile=profile)


def wrapping_key(device, identity, index, *, profile=NEC):
    if not 1 <= len(identity) <= 32 or not identity.isascii() or not identity.isalnum():
        raise FormatError('PDTF ID must be 1..32 ASCII alphanumeric characters')
    if not isinstance(device,str) or not device or not device.isascii() or '\0' in device or len(device)>16 or not 0<=index<192:
        raise FormatError('invalid device name or identity index')
    fixed = IDENTITY_TABLE
    first = bytes(fixed[(index+i)%192] for i in range(64))
    name = (device+identity).encode('ascii')
    second = (name*((64+len(name)-1)//len(name)))[:64]
    return xor(compression(first,profile=profile)[:16], compression(second,profile=profile)[:16])


def segmented(data, key, iv, decrypt=False, plain_size=None):
    if len(iv) != 8:
        raise FormatError('CBC requires an 8-byte IV and complete 8-byte blocks')
    view = memoryview(data)
    if decrypt:
        if not data or len(data)%8:
            raise FormatError('invalid ciphertext length')
        if plain_size is None:raise FormatError('segment decryption requires declared plaintext length')
        split = ((plain_size-1)//1024)*1024
        out = bytearray()
        cipher = Misty1(key)
        for off in range(0, split, 1024):
            out.extend(cipher.cbc_decrypt(view[off:off+1024], iv))
        tail = cipher.cbc_decrypt(view[split:], iv)
        n = tail[-1]
        if not 1<=n<=8 or tail[-n:]!=bytes([n])*n:
            raise FormatError('CP content padding failed (ID/key or damaged ciphertext)')
        return bytes(out)+tail[:-n]
    if not data:
        raise FormatError('CP plaintext must not be empty')
    split = ((len(data)-1)//1024)*1024
    cipher = Misty1(key)
    out = bytearray()
    for off in range(0,split,1024):
        out.extend(cipher.cbc_encrypt(view[off:off+1024],iv))
    tail=data[split:]
    n=8-len(tail)%8
    out.extend(cipher.cbc_encrypt(tail+bytes([n])*n,iv))
    return bytes(out)


def cp_info(blob, *, profile=NEC):
    def u16(off):
        if not 0<=off<=len(blob)-2: raise FormatError('CP offset out of bounds')
        return struct.unpack_from('>H',blob,off)[0]
    def u32(off):
        if not 0<=off<=len(blob)-4: raise FormatError('CP offset out of bounds')
        return struct.unpack_from('>I',blob,off)[0]
    def sub(off, size):
        n=u32(off)
        if n!=size or off+4+n>len(blob): raise FormatError('invalid CP subtable length')
        return blob[off+4:off+4+n]
    if not 168<=len(blob)<=profile.max_cp or blob[:4]!=b'CP\x01\x00' or u16(14)!=0x101 or u16(32)!=4:
        raise FormatError('not a supported CP container format')
    co,cr,ident=u32(20),u32(34),u32(38)
    plain=u32(co+6)
    if any(u16(co+i) for i in (14,16,18)) or not 1<=plain<=profile.max_plain:
        raise FormatError('invalid CP count information')
    if u16(cr)!=0x101: raise FormatError('unsupported CP cipher identifier')
    iv=sub(u32(cr+2),8)
    content=u32(cr+6)
    clen=u32(content)
    if clen!=(plain//8+1)*8 or content+4+clen!=len(blob):
        raise FormatError('CP declared plain/cipher sizes mismatch')
    index=u16(ident)
    ki=u32(ident+2)
    if index>=192 or u16(ki)!=0x101 or u16(ki+10)!=1:
        raise FormatError('unsupported CP key information')
    return {'plain_size':plain,'identity_index':index,'iv':iv,'key_iv':sub(u32(ki+2),8),
            'wrapped_key':sub(u32(ki+6),16),'key_hash':sub(u32(ki+12),20),
            'ciphertext':blob[content+4:],'size':len(blob)}


def cps_decode(blob, identity, device, *, profile=NEC):
    info=cp_info(blob,profile=profile)
    kti=wrapping_key(device,identity,info['identity_index'],profile=profile)
    key=cbc(info['wrapped_key'],kti,info['key_iv'],True)
    if handset_hash(key,profile=profile)!=info['key_hash']:
        raise FormatError('CP key hash mismatch: wrong PDTF ID/device or corrupt CP')
    plain=segmented(info['ciphertext'],key,info['iv'],True,info['plain_size'])
    if len(plain)!=info['plain_size']: raise FormatError('CP decoded length mismatch')
    return plain


def cps_encode(plain, identity, device, *, index=None, key=None, iv=None, key_iv=None, profile=NEC):
    if not 1<=len(plain)<=profile.max_plain: raise FormatError('plaintext outside CP size limit')
    index=128+secrets.randbelow(64) if index is None else index
    key=secrets.token_bytes(16) if key is None else key
    iv=secrets.token_bytes(8) if iv is None else iv
    key_iv=secrets.token_bytes(8) if key_iv is None else key_iv
    kti=wrapping_key(device,identity,index,profile=profile)
    ciphertext=segmented(plain,key,iv)
    blob=bytearray(168+len(ciphertext))
    def w16(off,v): struct.pack_into('>H',blob,off,v)
    def w32(off,v): struct.pack_into('>I',blob,off,v)
    blob[:2]=b'CP';w16(2,256);w16(14,257);w16(32,4)
    for off,v in ((20,44),(34,64),(38,86),(50,len(plain)),(66,74),(70,164),(88,92),(94,108),(98,120),(104,140),(74,8),(108,8),(120,16),(140,20),(164,len(ciphertext))):w32(off,v)
    w16(64,257);w16(86,index);w16(92,257);w16(102,1)
    blob[78:86]=iv;blob[112:120]=key_iv
    blob[124:140]=cbc(key,kti,key_iv);blob[144:164]=handset_hash(key,profile=profile)
    blob[168:]=ciphertext
    return bytes(blob)
