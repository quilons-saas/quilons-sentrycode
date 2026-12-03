"""Reconstruct the exact accepted Sonda source outside the repository. No build/network."""
import argparse, hashlib, json, pathlib, subprocess, tarfile
P=pathlib.Path(__file__).resolve().parent/'source'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def manifest(root):return {p.relative_to(root).as_posix():sha(p) for p in root.rglob('*') if p.is_file()}
def main():
 parser=argparse.ArgumentParser();parser.add_argument('destination',type=pathlib.Path);a=parser.parse_args();d=a.destination.resolve();assert not d.exists(), 'destination must not exist';d.mkdir(parents=True)
 expected={x['path']:x['sha256'] for x in json.loads((P/'build-inputs/v0-source-file-manifest.json').read_text())};final=json.loads((P/'final-source-sha256.json').read_text());archive=next((P/'upstream').glob('*.tar.gz'));prov=json.loads((P/'build-inputs/source-provenance.json').read_text());assert sha(archive)==prov['sourceArchiveSHA256']
 with tarfile.open(archive,'r:gz') as t:
  seen=set()
  for m in t:
   if m.isdir():continue
   n=m.name.split('/',1)[1];assert m.isfile() and n in expected and n not in seen;seen.add(n);q=d/n;assert q.resolve().is_relative_to(d);q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(t.extractfile(m).read())
 assert manifest(d)==expected,'upstream file identity mismatch'
 for p in sorted((P/'patches').glob('*.patch')):
  subprocess.run(['git','-c','core.autocrlf=false','apply','--check',str(p)],cwd=d,check=True);subprocess.run(['git','-c','core.autocrlf=false','apply',str(p)],cwd=d,check=True)
 assert manifest(d)==final,'qualified source mismatch';assert sha(d/'Cargo.lock')==sha(P/'build-inputs/Cargo.lock');print('QUALIFIED SOURCE:',len(final),'files verified')
if __name__=='__main__':main()
