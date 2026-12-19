from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import unicodedata

from common.io import print_status, read_metadata, write_metadata
from crypto.nec_cp import FormatError
from crypto.profiles import panasonic_profile
from function.panasonic_archive import metadata, record_data


SPECIAL = {b'EEPROM': 'eeprom.bin', b'NO_CLEAR_BSS': 'no_clear_bss.bin'}
SPECIAL_FILES = set(SPECIAL.values())
SYMLINKS_MANIFEST = 'symlinks.json'
SYMLINKS_FORMAT = 'PanaPdtfTool.symlinks.v1'
_SYMLINK_FALLBACK_WINERRORS = frozenset((1, 5, 50, 1314))
_SYMLINK_FALLBACK_ERRNOS = frozenset(
    code for name in ('EPERM', 'EACCES', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS')
    if (code := getattr(errno, name, None)) is not None
)


def display_component(raw):
    if not raw or raw in (b'.', b'..') or b'/' in raw or b'\0' in raw:
        raise FormatError('unsafe handset tree component')
    out = ''
    for char in raw.decode('cp932', 'surrogateescape'):
        if (char in '%<>:"\\|?*' or ord(char) < 32 or ord(char) == 127
                or 0xDC80 <= ord(char) <= 0xDCFF):
            out += ''.join(f'%{byte:02X}' for byte in char.encode('cp932', 'surrogateescape'))
        else:
            out += char
    while out.endswith((' ', '.')):
        char = out[-1]
        out = out[:-1] + f'%{ord(char):02X}'
    if out.split('.')[0].upper() in {'CON', 'PRN', 'AUX', 'NUL',
            *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))}:
        out = f'%{ord(out[0]):02X}' + out[1:]
    return out


def native_component(text):
    text = unicodedata.normalize('NFC', text)
    try:
        parts = re.split(r'(%[0-9a-fA-F]{2})', text)
        raw = b''.join(bytes.fromhex(part[1:]) if re.fullmatch(r'%[0-9a-fA-F]{2}', part)
                       else part.encode('cp932') for part in parts)
    except UnicodeEncodeError as error:
        raise FormatError(f'filename cannot be encoded as CP932: {text!r}') from error
    display_component(raw)
    return raw


def tree_key(row):
    path, name = bytes.fromhex(row['path_hex']), bytes.fromhex(row['name_hex'])
    if path in SPECIAL:
        return SPECIAL[path]
    raw = path.rstrip(b'/') + (b'/' + name if name else b'')
    parts = [display_component(part) for part in raw.split(b'/') if part]
    return '/'.join(['files', *parts])


def groups(records):
    current = []
    seen = set()
    for index, row in enumerate(records):
        current.append(index)
        if row['chunk'] in (0, 3):
            key = tree_key(records[current[0]])
            folded = unicodedata.normalize('NFC', key).casefold()
            if folded in seen:
                raise FormatError('handset paths collide in editable tree: ' + key)
            seen.add(folded)
            yield key, current
            current = []


def link_display(data):
    raw = data.rstrip(b'\0')
    if not raw or b'\0' in raw:
        raise FormatError('invalid native symlink target')
    return '/'.join(part.decode('ascii') if part in (b'', b'.', b'..')
                    else display_component(part) for part in raw.split(b'/'))


def link_native(text):
    return b'/'.join(part.encode('ascii') if part in ('', '.', '..')
                     else native_component(part) for part in text.split('/'))


def _is_symlink_unsupported(error):
    if isinstance(error, NotImplementedError):
        return True
    if not isinstance(error, OSError):
        return False
    winerror = getattr(error, 'winerror', None)
    if winerror is not None:
        return winerror in _SYMLINK_FALLBACK_WINERRORS
    return error.errno in _SYMLINK_FALLBACK_ERRNOS


def write_symlinks_manifest(root, links):
    write_metadata(Path(root) / SYMLINKS_MANIFEST, {'format': SYMLINKS_FORMAT, 'links': dict(links)})


def load_symlinks_manifest(root, *, required=False, vintage=False):
    path = Path(root) / SYMLINKS_MANIFEST
    if path.is_symlink():
        raise FormatError('symlinks.json must be a regular file')
    if not path.exists():
        if required:
            raise FormatError('missing symlinks.json for manifest-mode backup')
        return {}
    if not path.is_file():
        raise FormatError('symlinks.json must be a regular file')
    try:
        data = read_metadata(path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise FormatError('invalid symlinks.json') from error
    if not isinstance(data, dict) or data.get('format') != SYMLINKS_FORMAT or not isinstance(data.get('links'), dict):
        raise FormatError('unsupported or invalid symlinks.json')
    links = {}
    for key, target in data['links'].items():
        if not isinstance(key, str) or not isinstance(target, str):
            raise FormatError('unsupported or invalid symlinks.json')
        if vintage:
            raise FormatError('vintage Panasonic does not support symlink entries: ' + key)
        if '\\' in key or not key.startswith('files/'):
            raise FormatError('invalid symlink key in symlinks.json: ' + key)
        parts = key.split('/')
        if len(parts) < 2 or any(part in ('', '.', '..') for part in parts[1:]):
            raise FormatError('invalid symlink key in symlinks.json: ' + key)
        for part in parts[1:]:
            native_component(part)
        raw_target = link_native(target)
        if not raw_target or b'\0' in raw_target:
            raise FormatError('invalid symlink target in symlinks.json: ' + key)
        links[key] = target
    return links


def read_link_target(root, key, manifest_links=None):
    if manifest_links is not None and key in manifest_links:
        return manifest_links[key]
    target = os.readlink(Path(root) / key)
    if os.name == 'nt':
        target = target.replace('\\', '/')
    return target


def export_tree(root, records, *, vintage=False):
    root = Path(root)
    (root/'files').mkdir(exist_ok=False)
    links = []
    spellings = {}
    for key, indices in groups(records):
        for component_path in (Path(key), *Path(key).parents):
            name = unicodedata.normalize('NFC', component_path.as_posix())
            folded = name.casefold()
            if folded in spellings and spellings[folded] != name:
                raise FormatError('handset directory names collide: ' + key)
            spellings[folded] = name
        row = records[indices[0]]
        target = root/key
        target.parent.mkdir(parents=True, exist_ok=True)
        mode = row['mode']
        if key == 'files' and not stat.S_ISDIR(mode):
            raise FormatError('handset root must be a directory')
        if key not in SPECIAL_FILES and stat.S_ISDIR(mode):
            target.mkdir(exist_ok=True)
        elif key not in SPECIAL_FILES and stat.S_ISLNK(mode):
            if vintage:
                raise FormatError('vintage Panasonic does not support symlink entries: ' + key)
            _, data = record_data(root, row, vintage=vintage)
            links.append((key, target, link_display(data)))
        else:
            with target.open('xb') as stream:
                for index in indices:
                    stream.write(record_data(root, records[index], vintage=vintage)[1])
    if links:
        created = []
        fallback_error = None
        for _, target, link in links:
            try:
                os.symlink(link, target)
            except (OSError, NotImplementedError) as error:
                if not _is_symlink_unsupported(error):
                    raise
                fallback_error = error
                break
            created.append(target)
        if fallback_error is not None:
            for target in created:
                target.unlink(missing_ok=True)
            write_symlinks_manifest(root, {key: link for key, _, link in links})
            print_status(f'OS symlink unavailable ({fallback_error}); saved {len(links):,} symlinks to {SYMLINKS_MANIFEST}')
            return 'manifest'
    return 'native'


def inventory(root, *, vintage=False, symlink_mode=None):
    profile = panasonic_profile(vintage)
    root = Path(root)
    tree = root/'files'
    if tree.is_symlink() or not tree.is_dir():
        raise FormatError('editable files/ must be a real directory')
    nodes = {'files': stat.S_IFDIR}
    folded = {'files'}
    dir_spellings = {'files': 'files'}
    native_names = set()
    def walk(directory, prefix, native_prefix=()):
        with os.scandir(directory) as stream:
            entries = sorted(stream, key=lambda item: item.name)
        for entry in entries:
            name = unicodedata.normalize('NFC', entry.name)
            native_path = native_prefix + (native_component(name),)
            if native_path in native_names:
                raise FormatError('editable names encode to the same handset path: ' + entry.name)
            native_names.add(native_path)
            key = prefix + '/' + entry.name
            identity = unicodedata.normalize('NFC', key).casefold()
            if identity in folded:
                raise FormatError('editable paths collide: ' + key)
            folded.add(identity)
            info = entry.stat(follow_symlinks=False)
            mode = info.st_mode
            kind = stat.S_IFMT(mode)
            if vintage and kind == stat.S_IFLNK:
                raise FormatError('vintage Panasonic does not support symlink entries: ' + key)
            if kind not in (stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK):
                raise FormatError('unsupported editable file type: ' + key)
            if kind == stat.S_IFREG:
                if info.st_size > 0xFFFFFFFF:
                    raise FormatError('DTM file exceeds 32-bit length: ' + key)
                if vintage and info.st_size > profile.max_plain:
                    raise FormatError('vintage Panasonic file exceeds 6 MiB limit: ' + key)
            nodes[key] = kind
            if kind == stat.S_IFDIR:
                dir_spellings[identity] = unicodedata.normalize('NFC', key)
                walk(entry.path, key, native_path)
    walk(tree, 'files')
    manifest_links = load_symlinks_manifest(root, required=(symlink_mode == 'manifest'), vintage=vintage)
    for key in manifest_links:
        parts = key.split('/')
        native_path = tuple(native_component(part) for part in parts[1:])
        if native_path in native_names:
            raise FormatError('editable names encode to the same handset path: ' + key)
        native_names.add(native_path)
        identity = unicodedata.normalize('NFC', key).casefold()
        if identity in folded:
            raise FormatError('editable paths collide: ' + key)
        folded.add(identity)
        parent_key = '/'.join(parts[:-1])
        parent_nfc = unicodedata.normalize('NFC', parent_key)
        parent_folded = parent_nfc.casefold()
        if parent_folded not in dir_spellings:
            raise FormatError('symlink parent directory missing in files/: ' + key)
        if dir_spellings[parent_folded] != parent_nfc:
            raise FormatError('handset directory names collide: ' + key)
        nodes[key] = stat.S_IFLNK
    for name in SPECIAL.values():
        path = root/name
        if path.is_symlink() or not path.is_file():
            raise FormatError(f'{name} must be a regular file')
        size = path.stat().st_size
        if size > 0xFFFFFFFF:
            raise FormatError('DTM file exceeds 32-bit length: ' + name)
        if vintage and size > profile.max_plain:
            raise FormatError('vintage Panasonic object exceeds 6 MiB limit: ' + name)
        nodes[name] = stat.S_IFREG
    return nodes


@contextmanager
def regular_file(path):
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise FormatError('expected a regular editable file: ' + str(path))
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise FormatError('editable file changed while opening: ' + str(path))
        yield stream, opened.st_size
        after = os.fstat(stream.fileno())
        if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise FormatError('editable file changed while reading: ' + str(path))


def file_fingerprint(path):
    value = hashlib.sha256()
    with regular_file(path) as (stream, size):
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return size, value.digest()


def original_fingerprint(root, records, indices, *, vintage=False):
    value = hashlib.sha256()
    size = 0
    for index in indices:
        _, data = record_data(root, records[index], vintage=vintage)
        value.update(data)
        size += len(data)
    return size, value.digest()


def edited_records(root, key, kind, original=None, old_data=b'', *, vintage=False, manifest_links=None):
    profile = panasonic_profile(vintage)
    if key in SPECIAL_FILES:
        path = b'EEPROM' if key == 'eeprom.bin' else b'NO_CLEAR_BSS'
        name, mode = bytes.fromhex(original['name_hex']), original['mode']
    else:
        parts = [native_component(part) for part in key.split('/')[1:]]
        path, name = b'/' + b'/'.join(parts[:-1]), parts[-1] if parts else b''
        mode = original['mode'] if original and stat.S_IFMT(original['mode']) == kind else {
            stat.S_IFREG: stat.S_IFREG | 0o644,
            stat.S_IFDIR: stat.S_IFDIR | 0o755,
            stat.S_IFLNK: stat.S_IFLNK | 0o777,
        }[kind]
        if original and kind == stat.S_IFMT(original['mode']):
            path, name = bytes.fromhex(original['path_hex']), bytes.fromhex(original['name_hex'])
    if kind == stat.S_IFDIR:
        yield metadata(path, name, mode, vintage=vintage), b'', 0, 0
    elif kind == stat.S_IFLNK:
        if vintage:
            raise FormatError('vintage Panasonic does not support symlink entries: ' + key)
        trailer = old_data[len(old_data.rstrip(b'\0')):] if original and stat.S_ISLNK(original['mode']) else b'\0'
        data = link_native(read_link_target(root, key, manifest_links)) + trailer
        yield metadata(path, name, mode, vintage=vintage), data, len(data), sum(data) & 65535
    else:
        with regular_file(Path(root)/key) as (stream, size):
            if size > 0xFFFFFFFF:
                raise FormatError('DTM file exceeds 32-bit length: ' + key)
            if vintage and size > profile.max_plain:
                raise FormatError('vintage Panasonic object exceeds 6 MiB limit: ' + key)
            count = 1 if vintage else max(1, (size + profile.max_plain - 1) // profile.max_plain)
            for index in range(count):
                data = stream.read(min(profile.max_plain, max(0, size - index * profile.max_plain)))
                if len(data) != min(profile.max_plain, max(0, size - index * profile.max_plain)):
                    raise FormatError('editable file truncated while reading: ' + key)
                flag = 0 if count == 1 else 1 if index == 0 else 3 if index == count - 1 else 2
                yield metadata(path, name, mode, flag, vintage=vintage), data, size, sum(data) & 65535


def restore_records(root, manifest, *, vintage=False):
    records = manifest['records']
    symlink_mode = manifest.get('symlink_mode')
    nodes = inventory(root, vintage=vintage, symlink_mode=symlink_mode)
    manifest_links = load_symlinks_manifest(root, required=(symlink_mode == 'manifest'), vintage=vintage)
    by_name = {unicodedata.normalize('NFC', key): key for key in nodes}
    original_groups = list(groups(records))
    implicit = {'files'}
    for key, _ in original_groups:
        implicit.update(unicodedata.normalize('NFC', parent.as_posix())
                        for parent in Path(key).parents if str(parent) != '.')
    handled = set()
    for original_key, indices in original_groups:
        key = by_name.get(unicodedata.normalize('NFC', original_key))
        if key is None:
            continue
        handled.add(key)
        original = records[indices[0]]
        kind = nodes[key]
        old_data = b''
        special = key in SPECIAL_FILES
        same = special or kind == stat.S_IFMT(original['mode'])
        if same and kind == stat.S_IFREG:
            same = file_fingerprint(Path(root)/key) == original_fingerprint(root, records, indices, vintage=vintage)
        elif same and kind == stat.S_IFLNK:
            _, old_data = record_data(root, original, vintage=vintage)
            same = link_native(read_link_target(root, key, manifest_links)) == old_data.rstrip(b'\0')
        if same:
            for index in indices:
                row = records[index]
                raw, data = record_data(root, row, vintage=vintage)
                yield raw, data, row['total'], row['checksum']
        else:
            yield from edited_records(root, key, kind, original, old_data, vintage=vintage, manifest_links=manifest_links)
    for key, kind in nodes.items():
        if key in handled or kind == stat.S_IFDIR and unicodedata.normalize('NFC', key) in implicit:
            continue
        yield from edited_records(root, key, kind, vintage=vintage, manifest_links=manifest_links)
