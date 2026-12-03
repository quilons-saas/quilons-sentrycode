import hashlib,io,json,tarfile
from guard import require
from pathlib import Path, PurePosixPath
P=Path(__file__).resolve().parent
PREFIX="opt/clang/sysroot/include/"
def checked():
 m=json.loads((P/'exact-header-payload.json').read_text()); raw=(P/'candidate-headers.tar').read_bytes();require(hashlib.sha256(raw).hexdigest()==m['archiveSha256'],'header archive identity mismatch'); expected={r['path']:r for r in m['files']}; require(len(expected)==1895 and len(m['files'])==1895,'header inventory size mismatch')
 seen=set()
 with tarfile.open(fileobj=io.BytesIO(raw)) as t:
  for e in t:
   p=PurePosixPath(e.name);require(p.parts and str(p)==e.name and not p.is_absolute() and not any(x in ('.','..') for x in p.parts) and '\\' not in e.name and ':' not in e.name,'invalid header path')
   require(e.isfile() and e.name not in seen and e.name in expected and e.mode==0o444,'invalid header archive entry')
   r=expected[e.name]; b=t.extractfile(e).read();require(r['owner'] in ('musl-dev','libc++-dev') and r['bytes']==len(b) and r['sha256']==hashlib.sha256(b).hexdigest(),'header owner or content mismatch');seen.add(e.name);yield e.name,b,r
 require(seen==set(expected),'missing header records')
def prepare(root):
 root.mkdir(parents=True,exist_ok=False)
 for n,b,r in checked():
  p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
def add(rootfs,payload):
 with tarfile.open(rootfs,'a',format=tarfile.PAX_FORMAT) as t:
  def append(n,b):
   require(n not in payload,'payload collision'); e=tarfile.TarInfo(n);e.mode=0o444;e.uid=e.gid=0;e.mtime=0;e.size=len(b);t.addfile(e,io.BytesIO(b));payload[n]={'sha256':hashlib.sha256(b).hexdigest(),'bytes':len(b),'mode':0o444}
  for n,b,r in checked():append(PREFIX+n,b)
  for n in ('libcxx-LICENSE.TXT','musl-COPYRIGHT','musl-APKBUILD','llvm-runtimes-APKBUILD'):append('third-party/controlled-headers/'+n,(P/'header-notices'/n).read_bytes())
  for n in ('exact-header-payload.json','header-package-records.json','notice-collection.json'):append('third-party/controlled-headers/'+n,(P/n).read_bytes())
  append('third-party/controlled-headers/ATTRIBUTION.txt',b'musl-dev 1.2.6-r3: MIT (full musl COPYRIGHT included); libc++-dev 22.1.3-r0: Apache-2.0 with LLVM exceptions (full libc++ LICENSE included). Only the exact listed headers and support text files are included; no kernel, GNU runtime, fortify or package-manager files.\n')
if __name__=='__main__':prepare(Path('/tmp/qualified-headers/include'))
