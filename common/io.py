from contextvars import ContextVar
import json
import os
from pathlib import Path
import sys
from common.textlog import write_report, append_event

_logging = ContextVar("moap_savelog", default=False)


def console_text(message, *, ok=True):
    prefix = '[OK] ' if ok else '[NG] '
    return ''.join(prefix + line if line.strip() else line
                   for line in str(message).splitlines(keepends=True))


def print_status(message, *, ok=True, file=None, flush=False):
    print(console_text(message, ok=ok), file=file, flush=flush)


def print_hex(data, address=0, *, label=None, file=None, ok=True):
    output = file or sys.stdout
    if label:
        print_status(label, file=output, ok=ok)
    for pos in range(0, len(data), 16):
        part = data[pos:pos + 16]
        ascii_text = ''.join(chr(value) if 32 <= value < 127 else '.' for value in part)
        print_status(f'{address + pos:08X}  {part.hex(" ").upper():<47}  |{ascii_text}|', file=output, ok=ok)


def configure_logging(enabled=False):
    return _logging.set(bool(enabled))


def logging_enabled():
    return _logging.get()


def metadata_exists(path):
    return Path(path).is_file()


def invalidate_metadata(path):
    Path(path).unlink(missing_ok=True)


def read_metadata(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def write_metadata(path, value):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(destination)


def save_log(path, value):
    if logging_enabled():
        write_report(path, value)


def append_log(path, value):
    if logging_enabled():
        fields = dict(value) if isinstance(value, dict) else {'message': value}
        event = fields.pop('event', 'result')
        append_event(path, event, **fields)


def write_record(stream, value):
    from urllib.parse import quote
    fields = []
    for key, item in value.items():
        if item is None:
            kind, content = 'none', ''
        elif type(item) is bool:
            kind, content = 'bool', str(int(item))
        elif type(item) is int:
            kind, content = 'int', str(item)
        elif type(item) is float:
            kind, content = 'float', repr(item)
        elif isinstance(item, str):
            kind, content = 'str', quote(item, safe='-_.:/ ')
        else:
            raise ValueError('index values must be scalar')
        fields.append(f'{quote(str(key), safe="-_ ")}:{kind}={content}')
    raw = ('\t'.join(fields) + '\n').encode('utf-8')
    if len(raw) > 1024*1024:
        raise ValueError('oversized index record')
    if stream.write(raw) != len(raw):
        raise OSError('short index write')


def read_record(stream):
    from urllib.parse import unquote
    raw = stream.readline(1024*1024+1)
    if not raw or len(raw)>1024*1024 or not raw.endswith(b'\n'):
        raise ValueError('truncated or oversized index record')
    result = {}
    for field in raw.decode('utf-8').rstrip('\n').split('\t'):
        name, content = field.split('=', 1)
        key, kind = name.rsplit(':', 1)
        key = unquote(key)
        if key in result:
            raise ValueError('duplicate index key')
        if kind == 'none' and content == '':
            value = None
        elif kind == 'bool' and content in ('0','1'):
            value = content == '1'
        elif kind == 'int':
            value = int(content)
        elif kind == 'float':
            value = float(content)
        elif kind == 'str':
            value = unquote(content)
        else:
            raise ValueError('invalid index type')
        result[key] = value
    return result
