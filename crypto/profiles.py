from dataclasses import dataclass


@dataclass(frozen=True)
class ProtocolProfile:
    name: str
    omit_hash_e: bool
    max_plain: int
    max_cp: int


NEC = ProtocolProfile('nec-pdtf', False, 0x100350, 0x100400)
PANASONIC = ProtocolProfile('panasonic-dtm', True, 0x500000, 0x500400)
PANASONIC_VINTAGE = ProtocolProfile('panasonic-dtm-vintage', True, 0x600000, 0x600400)


def panasonic_profile(vintage=False):
    return PANASONIC_VINTAGE if vintage else PANASONIC


def require_protocol(manifest, expected):
    protocol = manifest.get('protocol', 'nec-pdtf')
    if protocol != expected:
        from crypto.misty1 import FormatError
        raise FormatError(f'protocol mismatch: expected {expected}, found {protocol}')
