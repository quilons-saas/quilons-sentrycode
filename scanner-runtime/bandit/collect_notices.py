"""Acquire exact upstream license evidence, never execute a package recipe."""
import hashlib,io,json,re,tarfile,urllib.request,urllib.parse,ssl
from pathlib import Path
BASE=Path(__file__).parent; OUT=Path('/evidence')
CPY_SHA='abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68'
# Values derive from the installed APK DB of the pinned administrative image.
PACKAGES=[('musl','1.2.5-r24','MIT','musl','fd05fc094264bce4fb76efc6c7f61ba4abfcb609','musl-1.2.5'),('libbz2','1.0.8-r6','bzip2-1.0.6','bzip2','33283848034c9885d984c8e8697c645c57324938','bzip2-1.0.8'),('libcrypto3','3.5.9-r0','Apache-2.0','openssl','adcf4978067013c3c0917e54542f3b762d7bfc48','openssl-3.5.9'),('zlib','1.3.2-r1','Zlib','zlib','b92621a82657b055485976b304462bddf9aa9183','zlib-1.3.2')]
HOSTS={'raw.githubusercontent.com','distfiles.alpinelinux.org','www.python.org'}
def fetch(url,limit):
    if urllib.parse.urlsplit(url).scheme!='https' or urllib.parse.urlsplit(url).hostname not in HOSTS:raise ValueError('unapproved source URL')
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'QUILONS qualification'}),timeout=120) as r:
        u=urllib.parse.urlsplit(r.geturl())
        if u.scheme!='https' or u.hostname not in HOSTS:raise ValueError('unexpected redirect')
        b=r.read(limit+1)
    if len(b)>limit:raise ValueError('source bound')
    return b

def records():
    rows={}
    for block in (BASE/'administrative-apk-installed.txt').read_text().split('\n\n'):
        d={}
        for line in block.splitlines():
            if len(line)>2 and line[1]==':' and line[0] in 'PVLoc':d[line[0]]=line[2:]
        if 'P'in d:rows[d['P']]=d
    return rows

def notices(raw,name):
    found=[]; seen=set();total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:*') as t:
        for m in t:
            if not m.isfile():continue
            p=m.name;parts=p.split('/');leaf=parts[-1]
            if p.startswith('/') or '..'in parts or '\\'in p or len(parts)<2:continue
            # Collect root licenses and bundled-component notices, not test fixture licenses.
            if any(x.lower() in {'test','tests','testdata','testing','examples','demo','demos'} for x in parts[1:-1]):continue
            if not re.match(r'^(?:licen[cs]e|copying|notice|copyright|authors)(?:[._-]|$)',leaf,re.I):continue
            if m.size>1024*1024:raise ValueError('notice bound')
            b=t.extractfile(m).read();total+=len(b)
            if len(found)>1500 or total>12*1024*1024:raise ValueError('notice aggregate bound')
            rel='/'.join(parts[1:]);dest=OUT/'runtime-notices'/name/rel
            if rel in seen:raise ValueError('duplicate notice')
            seen.add(rel);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b)
            found.append({'path':rel,'sha256':hashlib.sha256(b).hexdigest(),'bytes':len(b)})
    if not found:raise ValueError('no source notices')
    return sorted(found,key=lambda r:r['path'])

def collect():
    installed=records();result=[]
    for pkg,version,license,origin,commit,stem in PACKAGES:
        d=installed[pkg]
        if (d.get('V'),d.get('L'),d.get('o'),d.get('c'))!=(version,license,origin,commit):raise ValueError('installed package record mismatch: '+pkg)
        row={'package':pkg,'version':version,'licenseDeclaration':license,'origin':origin,'recipeCommit':commit,'status':'FAIL'}
        try:
            u=f'https://raw.githubusercontent.com/alpinelinux/aports/{commit}/main/{origin}/APKBUILD';recipe=fetch(u,1024*1024);(OUT/f'{origin}-APKBUILD.txt').write_bytes(recipe)
            candidates=[(h,n) for h,n in re.findall(r'(?m)^\s*(?:sha512sums="\s*)?([a-f0-9]{128})\s+([^\s"\']+)\s*"?\s*$',recipe.decode()) if n.startswith(stem+'.tar.') or n==stem+'.tgz']
            if len(candidates)!=1:raise ValueError('ambiguous or missing exact source checksum')
            h,n=candidates[0];attempts=[]
            for branch in ('v3.23','edge'):
                source_url='https://distfiles.alpinelinux.org/distfiles/'+branch+'/'+n
                try:
                    raw=fetch(source_url,100*1024*1024)
                    if hashlib.sha512(raw).hexdigest()!=h:raise ValueError('source checksum mismatch')
                    break
                except Exception as e:attempts.append(str(e))
            else:raise ValueError('exact source unavailable: '+ '; '.join(attempts))
            row.update(status='COLLECTED_REVIEW_REQUIRED',sourceUrl=source_url,sourceSha512=h,recipeUrl=u,recipeSha256=hashlib.sha256(recipe).hexdigest(),notices=notices(raw,origin))
        except Exception as e:row['error']=str(e)
        result.append(row);print(pkg,row['status'],flush=True)
    row={'package':'CPython','version':'3.13.18','status':'FAIL'}
    try:
        u='https://www.python.org/ftp/python/3.13.18/Python-3.13.18.tar.xz';raw=fetch(u,80*1024*1024)
        if hashlib.sha256(raw).hexdigest()!=CPY_SHA:raise ValueError('CPython source checksum mismatch')
        row.update(status='COLLECTED_REVIEW_REQUIRED',sourceUrl=u,sourceSha256=CPY_SHA,notices=notices(raw,'CPython'))
    except Exception as e:row['error']=str(e)
    result.append(row);print('CPython',row['status'],flush=True)
    (OUT/'runtime-notice-result.json').write_text(json.dumps(result,indent=2))
if __name__=='__main__':collect()
