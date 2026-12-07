import struct

from .constants import S7, S9
MASK = 0xFFFFFFFF
_U32_PAIR = struct.Struct('>II')


class FormatError(ValueError):
    pass


def fi(value, key):
    a, b = value >> 7, value & 127
    a = S9[a] ^ b
    b = S7[b] ^ (a & 127) ^ (key >> 9)
    a = S9[a ^ (key & 511)] ^ b
    return (b << 9) | a


class Misty1:
    def __init__(self, key):
        if len(key) != 16:
            raise FormatError('MISTY1 key must be 16 bytes')
        self.k = struct.unpack('>8H', key)
        self.ek = tuple(fi(self.k[i], self.k[(i+1)&7]) for i in range(8))
        k, ek = self.k, self.ek
        self._fl_keys = tuple(
            (k[(i // 2) & 7], ek[(i // 2 + 6) & 7]) if i % 2 == 0
            else (ek[((i - 1) // 2 + 2) & 7], k[((i - 1) // 2 + 4) & 7])
            for i in range(10)
        )
        self._fo_keys = tuple(
            (
                k[i & 7], ek[(i + 5) & 7] >> 9, ek[(i + 5) & 7] & 511,
                k[(i + 2) & 7], ek[(i + 1) & 7] >> 9, ek[(i + 1) & 7] & 511,
                k[(i + 7) & 7], ek[(i + 3) & 7] >> 9, ek[(i + 3) & 7] & 511,
                k[(i + 4) & 7],
            )
            for i in range(8)
        )

    def fo(self, x, i):
        k, ek = self.k, self.ek
        a, b = x >> 16, x & 65535
        a = fi(a ^ k[i&7], ek[(i+5)&7]) ^ b
        b = fi(b ^ k[(i+2)&7], ek[(i+1)&7]) ^ a
        a = fi(a ^ k[(i+7)&7], ek[(i+3)&7]) ^ b
        b ^= k[(i+4)&7]
        return (b << 16) | a

    def fl(self, x, i, inverse=False):
        a, b = x >> 16, x & 65535
        if i % 2 == 0:
            ka, kb = self.k[(i//2)&7], self.ek[(i//2+6)&7]
        else:
            ka, kb = self.ek[((i-1)//2+2)&7], self.k[((i-1)//2+4)&7]
        if inverse:
            a ^= b | kb
            b ^= a & ka
        else:
            b ^= a & ka
            a ^= b | kb
        return (a << 16) | b

    def encrypt_block(self, block):
        a, b = _U32_PAIR.unpack(block)
        for i in (0, 2, 4, 6):
            a, b = self.fl(a, i), self.fl(b, i+1)
            b ^= self.fo(a, i)
            a ^= self.fo(b, i+1)
        return _U32_PAIR.pack(self.fl(b, 9), self.fl(a, 8))

    def decrypt_block(self, block):
        b, a = _U32_PAIR.unpack(block)
        a, b = self.fl(a, 8, True), self.fl(b, 9, True)
        for i in (6, 4, 2, 0):
            a ^= self.fo(b, i+1)
            b ^= self.fo(a, i)
            a, b = self.fl(a, i, True), self.fl(b, i+1, True)
        return _U32_PAIR.pack(a, b)

    def cbc_encrypt(self, data, iv):
        s7, s9 = S7, S9
        (fl0a, fl0b), (fl1a, fl1b), (fl2a, fl2b), (fl3a, fl3b), (fl4a, fl4b), \
            (fl5a, fl5b), (fl6a, fl6b), (fl7a, fl7b), (fl8a, fl8b), (fl9a, fl9b) = self._fl_keys
        fo0, fo1, fo2, fo3, fo4, fo5, fo6, fo7 = self._fo_keys
        rounds = (
            (fl0a, fl0b, fl1a, fl1b, fo0, fo1),
            (fl2a, fl2b, fl3a, fl3b, fo2, fo3),
            (fl4a, fl4b, fl5a, fl5b, fo4, fo5),
            (fl6a, fl6b, fl7a, fl7b, fo6, fo7),
        )
        out = bytearray(len(data))
        pack_into = _U32_PAIR.pack_into
        p_hi, p_lo = _U32_PAIR.unpack(iv)
        off = 0
        for m_hi, m_lo in _U32_PAIR.iter_unpack(data):
            x_hi = m_hi ^ p_hi
            x_lo = m_lo ^ p_lo
            a_h, a_l = x_hi >> 16, x_hi & 65535
            b_h, b_l = x_lo >> 16, x_lo & 65535
            for fla, flb, flc, fld, \
                (fk0, fe0h, fe0l, fk1, fe1h, fe1l, fk2, fe2h, fe2l, fk3), \
                (gk0, ge0h, ge0l, gk1, ge1h, ge1l, gk2, ge2h, ge2l, gk3) in rounds:
                a_l ^= a_h & fla; a_h ^= a_l | flb
                b_l ^= b_h & flc; b_h ^= b_l | fld

                x, y = a_h ^ fk0, a_l
                u = s9[x >> 7] ^ (x & 127); v = s7[x & 127] ^ (u & 127) ^ fe0h; x = ((v << 9) | (s9[u ^ fe0l] ^ v)) ^ y
                y ^= fk1
                u = s9[y >> 7] ^ (y & 127); v = s7[y & 127] ^ (u & 127) ^ fe1h; y = ((v << 9) | (s9[u ^ fe1l] ^ v)) ^ x
                x ^= fk2
                u = s9[x >> 7] ^ (x & 127); v = s7[x & 127] ^ (u & 127) ^ fe2h; x = ((v << 9) | (s9[u ^ fe2l] ^ v)) ^ y
                b_h ^= y ^ fk3; b_l ^= x

                x, y = b_h ^ gk0, b_l
                u = s9[x >> 7] ^ (x & 127); v = s7[x & 127] ^ (u & 127) ^ ge0h; x = ((v << 9) | (s9[u ^ ge0l] ^ v)) ^ y
                y ^= gk1
                u = s9[y >> 7] ^ (y & 127); v = s7[y & 127] ^ (u & 127) ^ ge1h; y = ((v << 9) | (s9[u ^ ge1l] ^ v)) ^ x
                x ^= gk2
                u = s9[x >> 7] ^ (x & 127); v = s7[x & 127] ^ (u & 127) ^ ge2h; x = ((v << 9) | (s9[u ^ ge2l] ^ v)) ^ y
                a_h ^= y ^ gk3; a_l ^= x

            b_l ^= b_h & fl9a; b_h ^= b_l | fl9b
            a_l ^= a_h & fl8a; a_h ^= a_l | fl8b
            p_hi = (b_h << 16) | b_l
            p_lo = (a_h << 16) | a_l
            pack_into(out, off, p_hi, p_lo)
            off += 8
        return bytes(out)

    def cbc_decrypt(self, data, iv):
        s7, s9 = S7, S9
        (fl0a, fl0b), (fl1a, fl1b), (fl2a, fl2b), (fl3a, fl3b), (fl4a, fl4b), \
            (fl5a, fl5b), (fl6a, fl6b), (fl7a, fl7b), (fl8a, fl8b), (fl9a, fl9b) = self._fl_keys
        fo0, fo1, fo2, fo3, fo4, fo5, fo6, fo7 = self._fo_keys
        rounds = (
            (fo7, fo6, fl6a, fl6b, fl7a, fl7b),
            (fo5, fo4, fl4a, fl4b, fl5a, fl5b),
            (fo3, fo2, fl2a, fl2b, fl3a, fl3b),
            (fo1, fo0, fl0a, fl0b, fl1a, fl1b),
        )
        out = bytearray(len(data))
        pack_into = _U32_PAIR.pack_into
        p_hi, p_lo = _U32_PAIR.unpack(iv)
        off = 0
        for c_hi, c_lo in _U32_PAIR.iter_unpack(data):
            a_h, a_l = c_lo >> 16, c_lo & 65535
            a_h ^= a_l | fl8b; a_l ^= a_h & fl8a
            b_h, b_l = c_hi >> 16, c_hi & 65535
            b_h ^= b_l | fl9b; b_l ^= b_h & fl9a

            for (fk0, fe0h, fe0l, fk1, fe1h, fe1l, fk2, fe2h, fe2l, fk3), \
                (gk0, ge0h, ge0l, gk1, ge1h, ge1l, gk2, ge2h, ge2l, gk3), \
                fla, flb, flc, fld in rounds:
                x, y = b_h ^ fk0, b_l
                u = s9[x >> 7] ^ (x & 127); v = s7[x & 127] ^ (u & 127) ^ fe0h; x = ((v << 9) | (s9[u ^ fe0l] ^ v)) ^ y
                y ^= fk1
                u = s9[y >> 7] ^ (y & 127); v = s7[y & 127] ^ (u & 127) ^ fe1h; y = ((v << 9) | (s9[u ^ fe1l] ^ v)) ^ x
                x ^= fk2
                u = s9[x >> 7] ^ (x & 127); v = s7[x & 127] ^ (u & 127) ^ fe2h; x = ((v << 9) | (s9[u ^ fe2l] ^ v)) ^ y
                a_h ^= y ^ fk3; a_l ^= x

                x, y = a_h ^ gk0, a_l
                u = s9[x >> 7] ^ (x & 127); v = s7[x & 127] ^ (u & 127) ^ ge0h; x = ((v << 9) | (s9[u ^ ge0l] ^ v)) ^ y
                y ^= gk1
                u = s9[y >> 7] ^ (y & 127); v = s7[y & 127] ^ (u & 127) ^ ge1h; y = ((v << 9) | (s9[u ^ ge1l] ^ v)) ^ x
                x ^= gk2
                u = s9[x >> 7] ^ (x & 127); v = s7[x & 127] ^ (u & 127) ^ ge2h; x = ((v << 9) | (s9[u ^ ge2l] ^ v)) ^ y
                b_h ^= y ^ gk3; b_l ^= x

                a_h ^= a_l | flb; a_l ^= a_h & fla
                b_h ^= b_l | fld; b_l ^= b_h & flc

            pack_into(out, off, ((a_h << 16) | a_l) ^ p_hi, ((b_h << 16) | b_l) ^ p_lo)
            p_hi, p_lo = c_hi, c_lo
            off += 8
        return bytes(out)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc(data, key, iv, decrypt=False):
    if len(iv) != 8 or len(data) % 8:
        raise FormatError('CBC requires an 8-byte IV and complete 8-byte blocks')
    cipher = key if isinstance(key, Misty1) else Misty1(key)
    return cipher.cbc_decrypt(data, iv) if decrypt else cipher.cbc_encrypt(data, iv)
