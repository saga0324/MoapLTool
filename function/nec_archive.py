from common.io import read_metadata, write_metadata, invalidate_metadata
import hashlib
import io
import tarfile
from pathlib import Path
from crypto.nec_cp import FormatError, cps_decode, cps_encode
from common.parallel import ordered_map
from common.progress import track
from crypto.models import DEFAULT_ID, select_device, device_name
from crypto.profiles import require_protocol

MARKER = b'NEC PDTF LAST DATA'
NAMES = {1:'bss',2:'eeprom',3:'home',4:'data',5:'contents3'}
TAR_ROOTS = {
    3: ('home',),
    4: ('mnt/data',),
    5: ('mnt/data/contents3', 'mnt/data4', 'mnt/data5'),
}


def digest(data): return hashlib.sha256(data).hexdigest()


def restore_last_header(volume):
    data=bytearray(volume)
    last=data[265:283]==MARKER
    if last:
        data[265:297]=data[297:329]
    return bytes(data),last


def tar_info(header):
    if len(header)!=512: raise FormatError('short tar header')
    try: return tarfile.TarInfo.frombuf(header,encoding='utf-8',errors='surrogateescape')
    except tarfile.TarError as e: raise FormatError(f'invalid tar header: {e}') from e


def join_tar_volumes(volumes):
    out=bytearray();remaining=0;pending_name=None;file_offset=0;padding=0;ended=False
    for index,raw in enumerate(volumes):
        data,last=restore_last_header(raw)
        if len(data)%512: raise FormatError('tar volume is not block-aligned')
        pos=0
        if index and remaining:
            header=data[:512]; info=tar_info(header)
            if info.type==b'V':
                pos+=512;header=data[pos:pos+512];info=tar_info(header)
            if info.type!=b'M' or info.name!=pending_name or info.size!=remaining:
                raise FormatError('GNU multivolume continuation does not match previous file')
            off=tarfile.nti(header[369:381])
            if off!=file_offset: raise FormatError('GNU continuation offset mismatch')
            pos+=512
        while pos<len(data):
            if remaining:
                n=min(remaining,len(data)-pos)
                out.extend(data[pos:pos+n]);pos+=n;remaining-=n;file_offset+=n
                if remaining: break
                pad=min(padding,len(data)-pos)
                if pad!=padding: raise FormatError('tar file padding spans an unsupported boundary')
                out.extend(data[pos:pos+pad]);pos+=pad;padding=0
                continue
            header=data[pos:pos+512]
            if not any(header):
                if any(data[pos:]): raise FormatError('nonzero tar data after end marker')
                ended=True;break
            info=tar_info(header)
            pos+=512
            if info.type==b'V': continue
            if info.type==b'M': raise FormatError('orphan GNU continuation header')
            if ended: raise FormatError('tar data after end-of-archive')
            out.extend(header);remaining=info.size;pending_name=info.name;file_offset=0
            padding=(-remaining)%512
        if last != (index==len(volumes)-1): raise FormatError('unexpected/missing last-volume marker')
    if remaining: raise FormatError('truncated file at end of tar volumes')
    if not ended: raise FormatError('tar is missing its end-of-archive blocks')
    out.extend(bytes(1024))
    return bytes(out)


def split_tar(data, limit=300*1024):
    if len(data)%512 or not data: raise FormatError('tar must be block-aligned')
    output=[];vol=bytearray();pos=0
    while pos+512<=len(data):
        header=data[pos:pos+512]
        if not any(header):
            if any(data[pos:]):raise FormatError('nonzero trailing tar data')
            break
        info=tar_info(header)
        if info.type in (b'M',b'V'):raise FormatError('input must be a normal tar, not GNU multivolume')
        if info.type in (b'x',b'g'):raise FormatError('PAX headers are not supported by the handset tar; use GNU or USTAR')
        if len(vol)+512>limit: output.append(bytes(vol));vol=bytearray()
        vol.extend(header);pos+=512
        n=info.size;off=0;pad=(-n)%512
        if pos+n+pad>len(data): raise FormatError('tar file body is truncated')
        while n:
            room=limit-len(vol)
            if room==0:
                output.append(bytes(vol));vol=bytearray()
                cont=bytearray(header);cont[156]=ord('M')
                cont[124:136]=tarfile.itn(n,12,tarfile.GNU_FORMAT)
                cont[369:381]=tarfile.itn(off,12,tarfile.GNU_FORMAT)
                cont[148:156]=b'        '
                cont[148:156]=f'{sum(cont):06o}\0 '.encode()
                vol.extend(cont);room=limit-512
            take=min(n,room)
            vol.extend(data[pos:pos+take]);pos+=take;off+=take;n-=take
        if len(vol)+pad>limit:raise FormatError('tar padding does not fit')
        vol.extend(data[pos:pos+pad]);pos+=pad
    if pos>=len(data) or any(data[pos:]): raise FormatError('tar end marker missing')
    if len(vol)+1024>limit: output.append(bytes(vol));vol=bytearray()
    if not vol:
        label=tarfile.TarInfo('PDTF END');label.type=b'V'
        vol.extend(label.tobuf(format=tarfile.GNU_FORMAT))
    vol.extend(bytes(1024))
    vol.extend(bytes((-len(vol)) % 10240))
    if len(vol)>limit:raise FormatError('final GNU record exceeds volume limit')
    output.append(bytes(vol))
    last=bytearray(output[-1]);last[297:329]=last[265:297];last[265:283]=MARKER
    output[-1]=bytes(last)
    joined=join_tar_volumes(output)
    if joined.rstrip(b'\0')!=data.rstrip(b'\0'):raise FormatError('tar multivolume roundtrip failed')
    return output


def _unpack_cp_volume(task):
    path_str, expected_size, expected_sha256, identity, device = task
    blob = Path(path_str).read_bytes()
    if len(blob) != expected_size or digest(blob) != expected_sha256:
        raise FormatError('capture manifest hash mismatch')
    return expected_sha256, cps_decode(blob, identity, device)


def _encode_cp_volume(task):
    ident, vol, identity, device = task
    cp = cps_encode(vol, identity, device)
    if cps_decode(cp, identity, device) != vol:
        raise FormatError('new CP roundtrip failed')
    return ident, cp, digest(cp), len(vol), digest(vol)


def unpack_capture(source, output, identity=DEFAULT_ID, progress=None, device=None):
    device=select_device(device)
    source,output=Path(source),Path(output)
    result=read_metadata(source/'capture.json')
    require_protocol(result,'nec-pdtf')
    if not result.get('whole_export_complete'):raise FormatError('capture is not a complete export')
    recorded=result.get('device')
    device=select_device(device,recorded if isinstance(recorded,str) else None)
    items=result['cp_volumes']
    for item in items:
        if (source/item['file']).name!=item['file']:raise FormatError('unsafe capture path')
    output.mkdir(parents=True,exist_ok=True)
    invalidate_metadata(output/'backup.json')
    volumes=output/'volumes';volumes.mkdir(exist_ok=True)
    for old in volumes.glob('[0-9][0-9][0-9][0-9]-*'):
        if old.is_file() and old.suffix in ('.bin','.tar'):old.unlink()
    records=[];object_id=1;tar_groups={3:[],4:[],5:[]}
    tasks=[(str(source/item['file']),item['size'],item['sha256'],identity,device) for item in items]
    for i,(cp_sha256,plain) in enumerate(track(ordered_map(_unpack_cp_volume,tasks),total=len(items),desc='Decrypt backup'),1):
        if object_id>5:raise FormatError('extra volumes after contents3')
        name=f'{i:04d}-{NAMES[object_id]}.bin' if object_id<=2 else f'{i:04d}-{NAMES[object_id]}.tar'
        (volumes/name).write_bytes(plain)
        row={'file':'volumes/'+name,'object':object_id,'size':len(plain),'sha256':digest(plain),'cp_sha256':cp_sha256}
        records.append(row)
        if object_id==1:
            if len(plain)!=0x100000:raise FormatError('BSS must be 1 MiB')
            (output/'bss.bin').write_bytes(plain);object_id=2
        elif object_id==2:
            (output/'eeprom.bin').write_bytes(plain)
            object_id=3
        else:
            tar_groups[object_id].append(plain)
            if plain[265:283]==MARKER:object_id+=1
        if progress is not None:
            progress(f'{i}/{len(items)} {NAMES[row["object"]]} {len(plain)} bytes')
    if object_id == 6:
        object_ids = (1, 2, 3, 4, 5)
    elif object_id == 5 and not tar_groups[5]:
        object_ids = (1, 2, 3, 4)
    else:
        raise FormatError('not all objects ended (expected 4 or 5 complete objects)')
    if 5 not in object_ids:
        stale = output / 'contents3.tar'
        if stale.is_file() or stale.is_symlink():
            stale.unlink()
    objects=[]
    for ident in track(object_ids, desc='Build objects', unit='object'):
        name=NAMES[ident]+('.bin' if ident<=2 else '.tar')
        if ident>=3:(output/name).write_bytes(join_tar_volumes(tar_groups[ident]))
        raw=(output/name).read_bytes()
        row={'object':ident,'name':NAMES[ident],'file':name,'size':len(raw),'sha256':digest(raw),
             'volumes':sum(r['object']==ident for r in records)}
        if ident>=3:
            tar_root = detect_tar_root(raw, ident)
            if tar_root is not None:
                row['root'] = tar_root
        objects.append(row)
    manifest={'format':'PdtfTool.backup.v1','protocol':'nec-pdtf','device':device,'pdtf_id':identity,'complete':True,
              'objects':objects,'source_volumes':records,'restored':False}
    write_metadata(output/'backup.json',manifest)
    return manifest


def load_backup(root):
    root=Path(root)
    m=read_metadata(root/'backup.json')
    require_protocol(m,'nec-pdtf')
    if m.get('format')!='PdtfTool.backup.v1' or not m.get('complete'):
        raise FormatError('unsupported or incomplete backup')
    device_name(m.get('device'))
    object_ids = [r['object'] for r in m['objects']]
    if object_ids not in ([1,2,3,4], [1,2,3,4,5]):
        raise FormatError('backup must contain 4 or 5 objects in order')
    blobs=[];objects=[]
    for row in m['objects']:
        expected=NAMES[row['object']]+('.bin' if row['object']<=2 else '.tar')
        if row['file']!=expected:raise FormatError('unexpected backup object path')
        path=root/expected
        if path.is_symlink() or not path.is_file():raise FormatError('backup object must be a regular file: '+expected)
        data=path.read_bytes();sha256=digest(data)
        item={'object':row['object'],'name':NAMES[row['object']],'file':expected,
              'size':len(data),'sha256':sha256,
              'modified':len(data)!=row['size'] or sha256!=row['sha256']}
        if row['object']==1 and len(data)!=0x100000:raise FormatError('invalid BSS length')
        if row['object']==2 and not data:raise FormatError('raw EEPROM cannot be empty')
        if row['object']>=3:
            tar_root = detect_tar_root(data, row['object'], root=row.get('root'))
            recorded_root = tar_root if tar_root is not None else row.get('root')
            if recorded_root is not None:
                item['root'] = recorded_root
        objects.append(item)
        blobs.append(data)
    return {**m,'objects':objects},blobs


def _inspect_tar(data, object_id, root=None):
    if object_id not in TAR_ROOTS:
        raise FormatError(f'unsupported tar object {object_id}')
    allowed = TAR_ROOTS[object_id]
    if root is not None:
        if root not in allowed:
            raise FormatError(f'unsupported object {object_id} tar root: {root}')
        candidates = (root,)
    else:
        candidates = allowed
    if len(data)%512:raise FormatError('tar must be block-aligned')
    pos=0;count=0
    while pos+512<=len(data):
        head=data[pos:pos+512]
        if not any(head):
            if len(data)-pos<1024 or any(data[pos:]):raise FormatError('invalid tar termination')
            break
        info=tar_info(head)
        if info.type in (b'M',b'V',b'x',b'g'):raise FormatError('input must be normal GNU/USTAR without multivolume/PAX headers')
        pos+=512+((info.size+511)//512)*512
        if pos>len(data):raise FormatError('truncated tar body')
        count+=1
    else:raise FormatError('tar end blocks missing')
    matched = root
    try:
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
            for member in archive:
                path=member.name.rstrip('/')
                if path.startswith('/') or '..' in path.split('/'):
                    raise FormatError(f'tar path outside object {object_id} root: {member.name}')
                if matched is not None:
                    if not (path==matched or path.startswith(matched+'/')):
                        raise FormatError(f'tar path outside object {object_id} root: {member.name}')
                else:
                    prefix = next((p for p in candidates if path==p or path.startswith(p+'/')), None)
                    if prefix is None:
                        raise FormatError(f'tar path outside object {object_id} root: {member.name}')
                    matched = prefix
    except tarfile.TarError as e:raise FormatError(str(e)) from e
    return count, matched


def validate_tar(data, object_id, root=None):
    return _inspect_tar(data, object_id, root=root)[0]


def detect_tar_root(data, object_id, root=None):
    return _inspect_tar(data, object_id, root=root)[1]


def prepare_restore(root, output, identity=DEFAULT_ID,device=None):
    device=select_device(device)
    m,blobs=load_backup(root)
    device=select_device(device,m['device'])
    source_hash=digest((Path(root)/'backup.json').read_bytes())
    root,output=Path(root),Path(output)
    if root.resolve().is_relative_to(output.resolve()) or output.resolve().is_relative_to(root.resolve()):
        raise FormatError('backup and plan output must not overlap')
    output.mkdir(parents=True,exist_ok=True)
    invalidate_metadata(output/'restore.json')
    for old in output.glob('cp-[0-9][0-9][0-9][0-9].bin'):
        if old.is_file():old.unlink()
    records=[]
    grouped=[(ident,[data] if ident<=2 else split_tar(data)) for ident,data in enumerate(blobs,1)]
    tasks=[(ident,vol,identity,device) for ident,vols in grouped for vol in vols]
    for ident,cp,cp_sha256,plain_size,plain_sha256 in track(ordered_map(_encode_cp_volume,tasks),total=len(tasks),desc='Encode restore'):
        name=f'cp-{len(records)+1:04d}.bin'
        (output/name).write_bytes(cp)
        records.append({'file':name,'object':ident,'size':len(cp),'sha256':cp_sha256,
                        'plain_size':plain_size,'plain_sha256':plain_sha256})
    plan={'format':'PdtfTool.restore.v1','protocol':'nec-pdtf','device':device,'pdtf_id':identity,'volumes':records,
          'source_backup_sha256':source_hash,'source_objects':m['objects'],'validated':True}
    write_metadata(output/'restore.json',plan)
    return plan
