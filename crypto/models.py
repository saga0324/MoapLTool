from crypto.misty1 import FormatError

DEFAULT_ID = 'KEITAIWORLD'


def device_name(value):
    if not isinstance(value, str) or not value or not value.isascii() or '\0' in value or len(value)>16:
        raise FormatError('CP model must be a case-sensitive ASCII string of 1..16 bytes (e.g. CA01C)')
    return value


def select_device(explicit=None, recorded=None):
    if explicit is not None and recorded is not None and explicit != recorded:
        raise FormatError(f'Model {explicit} does not match {recorded} in the backup or restore plan')
    if explicit is None:
        raise FormatError('CP model is required; pass explicit --device/--model')
    return device_name(explicit)
