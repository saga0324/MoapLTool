from common.io import read_metadata, write_metadata, invalidate_metadata
import stat
import struct
from pathlib import Path,PurePosixPath
from crypto.nec_cp import FormatError, cps_decode, cps_encode
from crypto.profiles import panasonic_profile, require_protocol
from crypto.models import DEFAULT_ID, device_name
from common.progress import track, bar
from common.parallel import ordered_map

import hashlib
def digest(data):return hashlib.sha256(data).hexdigest()


def checked_file(root,row):
    name=row['file']
    parts=PurePosixPath(name).parts
    if not parts or name.startswith('/') or any(x in ('..','.') for x in parts) or '\\' in name or ':' in name:
        raise FormatError('unsafe manifest path')
    path=Path(root).joinpath(*parts)
    if not path.resolve().is_relative_to(Path(root).resolve()):raise FormatError('manifest path escapes root')
    data=path.read_bytes()
    if len(data)!=row['size'] or digest(data)!=row['sha256']:raise FormatError('manifest hash mismatch: '+name)
    return data


def save_blob(root,name,data):
    p=Path(root)/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    return {'file':name,'size':len(data),'sha256':digest(data)}


def metadata(path,name,mode,chunk=0,*,vintage=False):
    if not isinstance(path,bytes) or not isinstance(name,bytes) or len(path)>259 or len(name)>259 or b'\0' in path+name or chunk not in range(4):
        raise FormatError('invalid DTM path/name or chunk flag')
    if vintage:
        if chunk:raise FormatError('vintage Panasonic metadata has no split-file flag')
        return path.ljust(260,b'\0')+name.ljust(260,b'\0')+struct.pack('<I',mode)
    return path.ljust(260,b'\0')+name.ljust(260,b'\0')+struct.pack('<IB',mode,chunk)


def parse_metadata(raw,*,vintage=False):
    size=524 if vintage else 525
    if len(raw)!=size:raise FormatError(f'DTM object metadata must be {size} bytes')
    path,name=[raw[i:i+260].split(b'\0',1)[0] for i in (0,260)]
    for i,v in [(0,path),(260,name)]:
        if len(v)==260 or any(raw[i+len(v):i+260]):raise FormatError('invalid DTM string padding')
    mode=struct.unpack_from('<I',raw,520)[0]
    chunk=0 if vintage else raw[524]
    if chunk>3:raise FormatError('invalid DTM file chunk flag')
    return {'path_hex':path.hex(),'name_hex':name.hex(),'mode':mode,'chunk':chunk}


def record_data(root,row,*,vintage=False):
    raw=checked_file(root,row['metadata']);info=parse_metadata(raw,vintage=vintage)
    if any(row[k]!=v for k,v in info.items()):raise FormatError('metadata/manifest mismatch')
    data=checked_file(root,row['content']) if row.get('content') else b''
    if sum(data)&65535!=row['checksum']:raise FormatError('DTM content checksum mismatch')
    return raw,data


def validate_layout(records,*,vintage=False):
    profile=panasonic_profile(vintage)
    current=None;seen=set();special=set()
    for row in records:
        n=row['content']['size'] if row.get('content') else 0
        path=bytes.fromhex(row['path_hex']);flag=row['chunk'];total=row['total']
        if not 0<=total<=0xffffffff or not 0<=row['checksum']<=65535 or n>profile.max_plain:
            raise FormatError('DTM record size/checksum outside range')
        if vintage and flag:
            raise FormatError('vintage Panasonic metadata has no split-file flag')
        if path in (b'EEPROM',b'NO_CLEAR_BSS'):
            if flag in (0,1):
                if current or path in special:
                    raise FormatError('invalid/duplicate DTM special object')
                special.add(path);current=(row,0)
        else:
            name=(row['path_hex'],row['name_hex'])
            if vintage and stat.S_ISLNK(row['mode']):
                raise FormatError('vintage Panasonic does not support symlink entries')
            if not (stat.S_ISREG(row['mode']) or stat.S_ISDIR(row['mode']) or stat.S_ISLNK(row['mode'])):
                raise FormatError('unsupported DTM file type')
            if stat.S_ISDIR(row['mode']) and (n or total or flag):raise FormatError('invalid directory record')
            if not stat.S_ISREG(row['mode']) and flag:raise FormatError('split non-file record')
            if flag in (0,1):
                if current or name in seen:raise FormatError('duplicate/interleaved DTM file')
                seen.add(name);current=(row,0)
        if current is None:raise FormatError('orphan DTM file continuation')
        first,size=current
        if any(first[k]!=row[k] for k in ('path_hex','name_hex','mode','total')):raise FormatError('DTM file identity changed')
        size+=n
        if size>total:raise FormatError('DTM file exceeds total')
        if flag in (0,3):
            if size!=total:raise FormatError('DTM file incomplete')
            current=None
        else:
            if n==0:raise FormatError('empty split DTM file chunk')
            current=(first,size)
    if current or special!={b'EEPROM',b'NO_CLEAR_BSS'}:raise FormatError('incomplete Panasonic objects')


def publish(root,records,end,device,identity,source,*,vintage=False):
    from function.panasonic_tree import export_tree
    profile=panasonic_profile(vintage)
    root=Path(root)
    for row in records:record_data(root,row,vintage=vintage)
    validate_layout(records,vintage=vintage)
    total=sum(row['content']['size'] if row.get('content') else 0 for row in records)
    if end!=metadata(b'END_OF_DATA',b'',total,vintage=vintage):raise FormatError('DTM end/total mismatch')
    symlink_mode=export_tree(root,records,vintage=vintage)
    m={'format':'PanaPdtfTool.backup.v3','protocol':profile.name,'device':device_name(device),
       'pdtf_id':identity,'complete':True,'records':records,
       'end_metadata':save_blob(root,'end.meta',end),'plain_bytes':total,'source':source}
    if symlink_mode=='manifest':
        m['symlink_mode']='manifest'
        m['symlinks_file']='symlinks.json'
    write_metadata(root/'backup.json',m);return m


def _unpack_dtm_record(task):
    source_str, output_str, index, row, identity, model, vintage = task
    source, output = Path(source_str), Path(output_str)
    profile = panasonic_profile(vintage)
    meta = cps_decode(checked_file(source, row['metadata_cp']), identity, model, profile=profile)
    parsed = parse_metadata(meta, vintage=vintage)
    data = cps_decode(checked_file(source, row['content_cp']), identity, model, profile=profile) if row.get('content_cp') else b''
    if sum(data) & 65535 != row['checksum']:
        raise FormatError('DTM checksum mismatch')
    return len(data), {**parsed, 'total': row['total'], 'checksum': row['checksum'],
                       'metadata': save_blob(output, f'records/{index:06d}.meta', meta),
                       'content': save_blob(output, f'records/{index:06d}.bin', data) if data else None}


def _encode_dtm_record(task):
    output_str, index, meta, data, size, checksum, identity, model, vintage = task
    output = Path(output_str)
    profile = panasonic_profile(vintage)
    args = {'profile': profile}
    cp = cps_encode(meta, identity, model, **args)
    if cps_decode(cp, identity, model, **args) != meta:
        raise FormatError('DTM metadata CP roundtrip failed')
    body = cps_encode(data, identity, model, **args) if data else None
    if body and cps_decode(body, identity, model, **args) != data:
        raise FormatError('DTM CP roundtrip failed')
    row = {'total': size, 'checksum': checksum,
           'metadata_cp': save_blob(output, f'cp/{index:06d}.meta.cp', cp),
           'content_cp': save_blob(output, f'cp/{index:06d}.data.cp', body) if body else None}
    layout_row = {**parse_metadata(meta, vintage=vintage), 'total': size, 'checksum': checksum,
                  'content': {'size': len(data)} if data else None}
    return row, len(data), layout_row


def _preflight_dtm_record(task):
    root_str, row, pdtf_id, dev_name, vintage = task
    root = Path(root_str)
    profile = panasonic_profile(vintage)
    meta = cps_decode(checked_file(root, row['metadata_cp']), pdtf_id, dev_name, profile=profile)
    parsed = parse_metadata(meta, vintage=vintage)
    data = cps_decode(checked_file(root, row['content_cp']), pdtf_id, dev_name, profile=profile) if row.get('content_cp') else b''
    if sum(data) & 65535 != row['checksum']:
        raise FormatError('restore checksum mismatch')
    layout_row = {**parsed, 'total': row['total'], 'checksum': row['checksum'],
                  'content': {'size': len(data)} if data else None}
    return len(data), layout_row


def unpack_capture(source,output,identity=None,device=None,*,vintage=False):
    model=device_name(device)
    profile=panasonic_profile(vintage)
    source=Path(source);output=Path(output);m=read_metadata(source/'capture.json');require_protocol(m,profile.name)
    if m.get('format')!='PanaPdtfTool.capture.v1' or not m.get('whole_export_complete'):raise FormatError('Panasonic capture incomplete/unsupported')
    if device and device!=m['device']:raise FormatError('capture device mismatch')
    identity=identity or m['pdtf_id'];records=[]
    if source.resolve()==output.resolve():raise FormatError('capture and unpack output must differ')
    if any((output/name).exists() or (output/name).is_symlink()
           for name in ('backup.json','records','files','end.meta','eeprom.bin','no_clear_bss.bin','symlinks.json')):
        raise FormatError('output already contains backup data; choose a new directory')
    output.mkdir(parents=True,exist_ok=True);(output/'records').mkdir(parents=True,exist_ok=True)
    invalidate_metadata(output/'backup.json')
    total=0
    tasks=((str(source),str(output),index,row,identity,model,vintage) for index,row in enumerate(m['records']))
    for data_len,rec in track(ordered_map(_unpack_dtm_record,tasks),total=len(m['records']),desc='DTM unpack',unit='record'):
        total+=data_len
        records.append(rec)
    end=cps_decode(checked_file(source,m['end_cp']),identity,model,profile=profile)
    if end!=metadata(b'END_OF_DATA',b'',total,vintage=vintage) or total!=m['plain_bytes']:raise FormatError('capture END_OF_DATA/total mismatch')
    return publish(output,records,end,model,identity,'Panasonic DTM capture',vintage=vintage)


def load_backup(root,device=None,*,vintage=False):
    from function.panasonic_tree import inventory
    profile=panasonic_profile(vintage)
    root=Path(root);m=read_metadata(root/'backup.json');require_protocol(m,profile.name)
    if m.get('format')!='PanaPdtfTool.backup.v3' or m.get('complete') is not True:raise FormatError('incomplete Panasonic backup')
    device_name(m['device'])
    if device is not None and device!=m['device']:raise FormatError('backup device mismatch')
    for row in m['records']:record_data(root,row,vintage=vintage)
    validate_layout(m['records'],vintage=vintage)
    total=sum(row['content']['size'] if row.get('content') else 0 for row in m['records'])
    end=checked_file(root,m['end_metadata'])
    if end!=metadata(b'END_OF_DATA',b'',total,vintage=vintage) or total!=m['plain_bytes']:raise FormatError('DTM end/total mismatch')
    symlink_mode=m.get('symlink_mode')
    if symlink_mode not in (None,'native','manifest'):
        raise FormatError('unsupported Panasonic symlink mode')
    inventory(root,vintage=vintage,symlink_mode=symlink_mode)
    return m


def prepare_restore(root,output,identity=DEFAULT_ID,device=None,*,vintage=False):
    from function.panasonic_tree import restore_records
    profile=panasonic_profile(vintage)
    model=device_name(device);m=load_backup(root,vintage=vintage)
    if model!=m['device']:raise FormatError('backup device mismatch')
    root=Path(root);output=Path(output)
    if root.resolve().is_relative_to(output.resolve()) or output.resolve().is_relative_to(root.resolve()):
        raise FormatError('backup and plan output must not overlap')
    output.mkdir(parents=True,exist_ok=True);(output/'cp').mkdir(parents=True,exist_ok=True);invalidate_metadata(output/'restore.json');rows=[];total=0;layout=[]
    tasks=((str(output),index,meta,data,size,checksum,identity,model,vintage)
           for index,(meta,data,size,checksum) in enumerate(restore_records(root,m,vintage=vintage)))
    with bar(desc='DTM encode',unit='record') as progress:
        for row,data_len,layout_row in ordered_map(_encode_dtm_record,tasks):
            rows.append(row)
            total+=data_len
            layout.append(layout_row)
            progress.update(1)
    validate_layout(layout,vintage=vintage)
    if total>0xffffffff:raise FormatError('DTM content total exceeds 32-bit length')
    end=metadata(b'END_OF_DATA',b'',total,vintage=vintage)
    end_cp=cps_encode(end,identity,model,profile=profile)
    plan={'format':'PanaPdtfTool.restore.v1','protocol':profile.name,'device':model,'pdtf_id':identity,
          'records':rows,'total_bytes':total,'end_cp':save_blob(output,'cp/end.meta.cp',end_cp),
          'source_backup_sha256':digest((root/'backup.json').read_bytes())}
    write_metadata(output/'restore.json',plan);return plan


def validate_plan(root,device=None,*,vintage=False):
    device_name(device)
    profile=panasonic_profile(vintage)
    root=Path(root);m=read_metadata(root/'restore.json');require_protocol(m,profile.name)
    if m.get('format')!='PanaPdtfTool.restore.v1':raise FormatError('unsupported Panasonic restore plan')
    if device and device!=m['device']:raise FormatError('restore device mismatch')
    device_name(m['device']);total=0;layout=[]
    tasks=((str(root),row,m['pdtf_id'],m['device'],vintage) for row in m['records'])
    for data_len,layout_row in track(ordered_map(_preflight_dtm_record,tasks),total=len(m['records']),desc='DTM preflight',unit='record'):
        layout.append(layout_row)
        total+=data_len
    validate_layout(layout,vintage=vintage)
    end=cps_decode(checked_file(root,m['end_cp']),m['pdtf_id'],m['device'],profile=profile)
    if end!=metadata(b'END_OF_DATA',b'',total,vintage=vintage) or total!=m['total_bytes']:raise FormatError('DTM end/total mismatch')
    return m
