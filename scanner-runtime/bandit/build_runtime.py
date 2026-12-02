"""Build isolated candidate from pinned administrative runtime and reviewed wheels."""
import base64,csv,hashlib,io,json,os,re,stat,struct,sys,tarfile,zipfile
from pathlib import Path
from qualification import wheel_inventory,sha,require
BASE=Path(__file__).parent
OUT=Path('/evidence')
PREFIX='usr/local/lib/python3.13/'
EXCLUDED={'usr/lib/liblzma.so.5.8.4','usr/local/lib/python3.13/lzma.py'}
LIB_ALIASES={'libc.musl-x86_64.so.1':'lib/ld-musl-x86_64.so.1','libbz2.so.1':'usr/lib/libbz2.so.1.0.8','libz.so.1':'usr/lib/libz.so.1.3.2'}
def native_deps(b):
    require(b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',b,18)[0]==62,'unexpected ELF format')
    phoff,shoff=struct.unpack_from('<QQ',b,32);phsize,phnum,shsize,shnum=struct.unpack_from('<HHHH',b,54)
    require(phsize==56 and shsize==64 and 0<shnum<65535,'unsupported ELF tables')
    sections=[struct.unpack_from('<IIQQQQIIQQ',b,shoff+i*shsize) for i in range(shnum)]
    interp=[];deps=[]
    for i in range(phnum):
        kind,_,offset,_,_,size,_,_=struct.unpack_from('<IIQQQQQQ',b,phoff+i*phsize)
        if kind==3:interp.append(b[offset:offset+size].rstrip(b'\0').decode('ascii'))
    for s in sections:
        if s[1]!=6:continue
        strings=sections[s[6]]; table=b[strings[4]:strings[4]+strings[5]]
        for pos in range(s[4],s[4]+s[5],16):
            tag,v=struct.unpack_from('<qQ',b,pos)
            if tag==1:deps.append(table[v:table.index(b'\0',v)].decode('ascii'))
    return {'needed':sorted(set(deps)),'interpreter':interp}

def wheel_files(raw,record):
    inventory,notices,_=wheel_inventory(raw,record)
    kept={};excluded=[]
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for n in z.namelist():
            if n.endswith('/'):continue
            b=z.read(n)
            if n.endswith('/RECORD') and '.dist-info/' in n:record_name=n;continue
            if '.data/' in n or '/tests/' in n or '/test/' in n or n.startswith('yaml/_yaml.'):
                excluded.append(n);continue
            require(not b.startswith(b'\x7fELF') and not n.endswith(('.so','.dll','.pyd','.dylib','.pth')),'unexpected native or startup hook')
            kept[n]=b
    output=io.StringIO();writer=csv.writer(output,lineterminator='\n')
    for n,b in sorted(kept.items()):writer.writerow([n,'sha256='+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip('='),len(b)])
    writer.writerow([record_name,'','']);kept[record_name]=output.getvalue().encode()
    require(all(kept.get(n)==b for n,b in notices.items()),'notice removed')
    return kept,excluded

def construct():
    require(sys.version_info[:3]==(3,13,18),'wrong interpreter')
    rows=json.loads((BASE/'observed-runtime.json').read_text());lock=json.loads((BASE/'wheel-lock.json').read_text())
    files={};origins={};excluded=[]
    def add(n,b,origin,mode=0o644):
        require(n not in files and not n.startswith('/') and '..' not in n.split('/') and '\\' not in n,'unsafe or duplicate path')
        files[n]=(b,mode);origins[n]=origin
    for r in rows:
        n=r['path'].lstrip('/')
        if n.startswith('work/venv/'):continue
        require(n.startswith(PREFIX) or n in {'usr/local/bin/python3.13','usr/local/lib/libpython3.13.so.1.0','lib/ld-musl-x86_64.so.1','usr/lib/libbz2.so.1.0.8','usr/lib/libcrypto.so.3','usr/lib/liblzma.so.5.8.4','usr/lib/libz.so.1.3.2'},'unreviewed runtime path '+n)
        b=Path('/'+n).read_bytes();require(sha(b)==r['sha256'] and len(b)==r['bytes'],'observed runtime changed '+n)
        if n in EXCLUDED or '/_lzma.' in n:excluded.append(n);continue
        add(n,b,{'kind':'observed-runtime','source':r['path'],'sha256':r['sha256'],'apkOwner':r['apkOwner']},0o755 if n=='usr/local/bin/python3.13' or n.startswith('lib/ld-') else 0o644)
    # Explicit, pinned-image encoding modules support common source encodings.
    for stem in ('ascii','latin_1','utf_8_sig','cp1252'):
        n=PREFIX+'encodings/'+stem+'.py'
        if n not in files:
            b=Path('/'+n).read_bytes();add(n,b,{'kind':'pinned-runtime-addition','source':'/'+n,'sha256':sha(b)})
    for alias,src in LIB_ALIASES.items():
        n=str(Path(src).parent/alias);b,mode=files[src];add(n,b,{'kind':'verified-native-alias','source':src,'sha256':sha(b)},mode)
    for rec in lock:
        raw=(BASE/rec['filename']).read_bytes();require(sha(raw)==rec['sha256'],'wheel mismatch')
        kept,removed=wheel_files(raw,rec);excluded.extend(rec['name']+':'+n for n in removed)
        for n,b in kept.items():add(PREFIX+'site-packages/'+n,b,{'kind':'regenerated-record' if n.endswith('/RECORD') else 'wheel','wheel':rec['filename'],'source':n,'sha256':sha(b)})
    for n,b in [('quilons-bandit.py',(BASE/'worker.py').read_bytes()),('fixed.yaml',b'{}\n'),('fixed.ini',b'[bandit]\n'),('third-party/CPython-LICENSE.txt',(BASE/'CPython-LICENSE.txt').read_bytes())]:add(n,b,{'kind':'worker-or-notice','sha256':sha(b)})
    # Preserve collected source notices; the candidate is not registered until review.
    source_notices=json.loads((OUT/'runtime-notice-result.json').read_text())
    require(len(source_notices)==5,'runtime notice records missing')
    for row in source_notices:
        origin='CPython' if row['package']=='CPython' else row['origin']
        if row['status']!='COLLECTED_REVIEW_REQUIRED':continue
        for notice in row['notices']:
            name=notice['path'];require(not name.startswith('/') and '..' not in name.split('/') and '\\' not in name,'unsafe notice')
            b=(OUT/'runtime-notices'/origin/name).read_bytes();require(sha(b)==notice['sha256'] and len(b)==notice['bytes'],'notice digest mismatch')
            add('third-party/runtime/'+origin+'/'+name,b,{'kind':'source-notice','package':row['package'],'sha256':sha(b)})
    native={n:native_deps(b) for n,(b,_) in files.items() if b.startswith(b'\x7fELF')}
    for n,info in native.items():
        for dep in info['needed']:
            require(any(str(Path(d)/dep) in files for d in ('lib','usr/lib','usr/local/lib')),'unapproved ELF dependency '+n+': '+dep)
        require(all(p.lstrip('/') in files for p in info['interpreter']),'unapproved interpreter')
        require(not any(re.search(r'lib(?:gcc|stdc\+\+|lzma|c\.so\.6|readline|gdbm)',d) for d in info['needed']),'forbidden ELF dependency')
    inventory=[{'name':n,'sha256':sha(b),'bytes':len(b),'mode':mode,'origin':origins[n]} for n,(b,mode) in sorted(files.items())]
    # Store only ordinary files and directories, with normalized metadata.
    with tarfile.open(OUT/'rootfs.tar','w',format=tarfile.PAX_FORMAT) as t:
        dirs=set(['tmp','input','output'])
        for n in files:dirs.update(str(p) for p in Path(n).parents if str(p)!='.')
        for n in sorted(dirs):
            i=tarfile.TarInfo(n);i.type=tarfile.DIRTYPE;i.mode=0o1777 if n=='tmp' else 0o755;t.addfile(i)
        for n,(b,mode) in sorted(files.items()):
            i=tarfile.TarInfo(n);i.size=len(b);i.mode=mode;t.addfile(i,io.BytesIO(b))
    (OUT/'expected-filesystem.json').write_text(json.dumps(inventory,indent=2));(OUT/'native-closure.json').write_text(json.dumps(native,indent=2));(OUT/'excluded-files.json').write_text(json.dumps(sorted(excluded),indent=2))
    print('Exact runtime selection and ELF closure:',len(files),'files,',len(native),'ELFs')
if __name__=='__main__':construct()
