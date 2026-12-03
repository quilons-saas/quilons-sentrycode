"""Build a scratch Docker/OCI archive from the exact SG04 binary and notices.
No external base, toolchain, downloads, or executable transformation.
"""
import argparse, gzip, hashlib, io, json, pathlib, tarfile, zipfile
P=pathlib.Path(__file__).resolve().parent
BINARY='b7c7e2ba822cd2590d0c2c9ec3657befec8061c224d47ff803fd23a9f65eebbf'
REPO='quilons-controlled-sonda'
TAG=REPO+':sg05-'+BINARY[:16]
ARGS=['scan','/input','--config','/sonda.toml','--format','json','--output','/output/sonda-report.json','--no-gate','--no-baseline','--jobs','2','--new-code','none','--sandbox','require']
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(obj):return (json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()
def compact(obj):return json.dumps(obj,separators=(',',':'),sort_keys=True).encode()
def add(t,n,b,mode=0o444):
 i=tarfile.TarInfo(n);i.size=len(b);i.mode=mode;i.uid=i.gid=0;i.mtime=0;t.addfile(i,io.BytesIO(b))
def tar_bytes(files):
 buf=io.BytesIO()
 with tarfile.open(fileobj=buf,mode='w',format=tarfile.USTAR_FORMAT) as t:
  dirs=set()
  for n in files:
   for p in pathlib.PurePosixPath(n).parents:
    if str(p)!='.':dirs.add(str(p))
  for n in sorted(dirs):
   i=tarfile.TarInfo(n);i.type=tarfile.DIRTYPE;i.mode=0o755;i.uid=i.gid=0;i.mtime=0;t.addfile(i)
  for n,(b,m) in sorted(files.items()):add(t,n,b,m)
 return buf.getvalue()
def payload(binary):
 if sha(binary)!=BINARY:raise RuntimeError('accepted SG04 binary identity mismatch')
 if binary[:4]!=b'\x7fELF' or binary[4:6]!=b'\x02\x01' or int.from_bytes(binary[18:20],'little')!=62:raise RuntimeError('not the accepted Linux amd64 executable')
 # Static executable: no PT_INTERP and no DT_NEEDED was previously qualified;
 # additionally reject an ELF interpreter before packaging.
 off=int.from_bytes(binary[32:40],'little');size=int.from_bytes(binary[54:56],'little');count=int.from_bytes(binary[56:58],'little')
 if not size or off+size*count>len(binary) or any(int.from_bytes(binary[off+i*size:off+i*size+4],'little')==3 for i in range(count)):raise RuntimeError('ELF interpreter or malformed program headers')
 f={'sonda':(binary,0o555),'sonda.toml':((P/'sonda.toml').read_bytes(),0o444)}
 with zipfile.ZipFile(P/'source/qualification-and-notices.zip') as z:
  manifest=json.loads(z.read('manifest-sha256.json'));assert z.testzip() is None;assert set(z.namelist())==set(manifest)|{'manifest-sha256.json'}
  for n,h in manifest.items():assert sha(z.read(n))==h,n
  a=json.loads(z.read('SG04-acceptance.json'));assert a['binarySHA256']==BINARY and a['status']=='ACCEPTED_FOR_SG05_INTEGRATION'
  for n in z.namelist():
   if n.startswith('distribution-notices/') or n in ('linked-component-inventory.json','SG04-acceptance.json'):
    q=pathlib.PurePosixPath(n);assert not q.is_absolute() and '..' not in q.parts and '\\' not in n;f['licenses/'+n]=(z.read(n),0o444)
 return f

def assemble(binary,out):
 f=payload(binary);layer=tar_bytes(f);diff=sha(layer)
 # Docker-save-compatible uncompressed layer. OCI layout is also supplied so
 # containerd-based stores can preserve the manifest descriptor.
 config=compact({'architecture':'amd64','os':'linux','config':{'User':'65532:65532','Entrypoint':['/sonda'],'WorkingDir':'/','Env':['HOME=/tmp'],'Labels':{'org.opencontainers.image.title':'QUILONS controlled Sonda','org.opencontainers.image.version':'0.4.1','com.quilons.sonda.binary-sha256':BINARY}},'rootfs':{'type':'layers','diff_ids':['sha256:'+diff]},'history':[{'created_by':'SG05 exact SG04 static binary and notices'}]});cfg=sha(config)
 manifest=compact({'schemaVersion':2,'mediaType':'application/vnd.oci.image.manifest.v1+json','config':{'mediaType':'application/vnd.oci.image.config.v1+json','digest':'sha256:'+cfg,'size':len(config)},'layers':[{'mediaType':'application/vnd.oci.image.layer.v1.tar','digest':'sha256:'+diff,'size':len(layer)}]});md=sha(manifest)
 index=compact({'schemaVersion':2,'manifests':[{'mediaType':'application/vnd.oci.image.manifest.v1+json','digest':'sha256:'+md,'size':len(manifest),'platform':{'architecture':'amd64','os':'linux'},'annotations':{'org.opencontainers.image.ref.name':TAG,'io.containerd.image.name':'docker.io/library/'+TAG}}]})
 with tarfile.open(out,'w',format=tarfile.USTAR_FORMAT) as t:
  add(t,'oci-layout',compact({'imageLayoutVersion':'1.0.0'}));add(t,'index.json',index);add(t,'blobs/sha256/'+cfg,config);add(t,'blobs/sha256/'+md,manifest);add(t,'blobs/sha256/'+diff,layer);add(t,'manifest.json',compact([{'Config':'blobs/sha256/'+cfg,'RepoTags':[TAG],'Layers':['blobs/sha256/'+diff]}]))
 # Inspect the exact produced archive, including all file modes and hashes.
 with tarfile.open(out,'r') as t:
  assert sha(t.extractfile('blobs/sha256/'+cfg).read())==cfg;assert sha(t.extractfile('blobs/sha256/'+md).read())==md
  with tarfile.open(fileobj=io.BytesIO(t.extractfile('blobs/sha256/'+diff).read()),mode='r:') as l:
   entries={m.name:(sha(l.extractfile(m).read()),m.mode) for m in l if m.isfile()};assert entries=={n:(sha(b),m) for n,(b,m) in f.items()}
 return {'tag':TAG,'binarySHA256':BINARY,'configDigest':cfg,'ociManifestDigest':md,'layerDiffID':diff,'archiveSHA256':sha(out.read_bytes()),'payload':{n:{'sha256':sha(b),'bytes':len(b),'mode':m} for n,(b,m) in sorted(f.items())},'noticeBundleSha256':sha((P/'source/qualification-and-notices.zip').read_bytes()),'configSHA256':sha(f['sonda.toml'][0]),'scanArgs':ARGS}

def main():
 p=argparse.ArgumentParser();p.add_argument('binary',type=pathlib.Path);p.add_argument('archive',type=pathlib.Path);p.add_argument('identity',type=pathlib.Path);a=p.parse_args();a.identity.write_bytes(enc(assemble(a.binary.read_bytes(),a.archive)))
if __name__=='__main__':main()
