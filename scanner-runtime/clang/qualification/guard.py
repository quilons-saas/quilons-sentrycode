"""Read-only S03 baseline guard reused from S02 closure."""
import datetime, hashlib, json, os, plistlib, subprocess, sys, tempfile, traceback, zipfile
from pathlib import Path, PurePosixPath
P=Path(__file__).resolve().parent
ROOT=Path(r'C:\Sajith\GPTImplementation')
REPO=Path(r'C:\Sajith\Quilons AI\quilons-sentrycode')
ADMIN='sha256:a43786502bf30613156d39573d02551e496afcb6079717fac4910f041b7052ab'

def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def dump(p,data): p.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n',encoding='utf-8')
def call(args,check=True,timeout=120):
    r=subprocess.run([str(x) for x in args],capture_output=True,timeout=timeout)
    if check and r.returncode: raise RuntimeError(f'{args[0]} {args[1:3]} exit {r.returncode}: {r.stderr.decode(errors="replace")}')
    return r
def git(repo,*args): return call(['git','-C',repo,*args]).stdout
def paths(raw): return set(raw.decode('utf-8').split('\0'))-{''}
def safe(n):
    q=PurePosixPath(n)
    require(q.parts and str(q)==n and not q.is_absolute() and not any(x in ('.','..','.git') for x in q.parts) and '\\' not in n and ':' not in n,'unsafe path '+n)
    return Path(*q.parts)
def files_guard(repo,expected):
    require(paths(git(repo,'ls-files','-z','--cached','--others','--exclude-standard'))==set(expected),'tracked/untracked path set mismatch')
    for n,h in expected.items():
        f=repo/safe(n)
        require(f.is_file() and not f.is_symlink() and f.resolve().is_relative_to(repo.resolve()) and sha(f)==h,'accepted file changed: '+n)
