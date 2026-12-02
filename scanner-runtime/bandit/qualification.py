"""Administrative qualification only. No product files or customer sources mounted."""
import base64
import csv
import email.parser
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import urllib.parse
import urllib.request
import zipfile

BANDIT_VERSION = '1.9.4'
BANDIT_WHEEL = 'f89ffa663767f5a0585ea075f01020207e966a9c0f2b9ef56a57c7963a3f6f8e'
BANDIT_SDIST = 'b589e5de2afe70bd4d53fa0c1da6199f4085af666fde00e8a034f152a52cd628'
PYTHON_VERSION = (3, 13, 18)
WORK = pathlib.Path('/work')
EVIDENCE = pathlib.Path('/evidence')
HEX = re.compile(r'[a-f0-9]{64}\Z')
TOKEN = re.compile(r'[a-zA-Z0-9_.+-]+\Z')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def norm(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def fetch(url, limit, host):
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == 'https' and parsed.netloc == host and not parsed.fragment and not parsed.username, 'Unapproved acquisition URL')
    # Reject redirects outside the explicitly named origin before following them.
    class SameOrigin(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            target = urllib.parse.urlsplit(newurl)
            require(target.scheme == 'https' and target.netloc == host, 'Cross-origin redirect')
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), SameOrigin())
    with opener.open(url, timeout=60) as response:
        data = response.read(limit + 1)
    require(len(data) <= limit, 'Download size limit')
    return data


def release_file(record, release):
    name = record['metadata']['name']; version = record['metadata']['version']
    require(TOKEN.fullmatch(name) and TOKEN.fullmatch(version), 'Invalid package identity')
    require(norm(release['info']['name']) == norm(name) and release['info']['version'] == version, 'Release identity mismatch')
    info = record['download_info']; url = info['url']; digest = info['archive_info']['hashes']['sha256']
    require(HEX.fullmatch(digest), 'Missing SHA256')
    hits = [x for x in release['urls'] if x['url'] == url and x['digests']['sha256'] == digest and x['packagetype'] == 'bdist_wheel' and not x['yanked']]
    require(len(hits) == 1, 'Resolver artifact differs from non-yanked PyPI wheel')
    f = hits[0]; require(TOKEN.fullmatch(f['filename']) and f['filename'].endswith('.whl'), 'Invalid wheel filename')
    if norm(name) == 'bandit':
        require(version == BANDIT_VERSION and digest == BANDIT_WHEEL, 'Wrong Bandit artifact')
    return {'name': name, 'version': version, 'filename': f['filename'], 'url': url, 'sha256': digest, 'size': f['size']}


def wheel_inventory(raw, record):
    require(sha(raw) == record['sha256'] and len(raw) == record['size'], 'Wheel identity mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        members = z.infolist(); require(len(members) <= 30000 and sum(x.file_size for x in members) <= 200*1024*1024, 'Wheel expansion limit')
        names = set(); files = {}
        for item in members:
            name = item.filename; p = pathlib.PurePosixPath(name)
            require(name not in names and not p.is_absolute() and '..' not in p.parts and '\\' not in name and ':' not in name, 'Unsafe or duplicate wheel path')
            names.add(name)
            require(not stat.S_ISLNK(item.external_attr >> 16), 'Wheel symlink rejected')
            require(not name.lower().endswith('.pth'), 'Executable .pth file rejected')
            if not item.is_dir(): files[name] = z.read(item)
        metadata = [n for n in files if n.endswith('.dist-info/METADATA')]
        require(len(metadata) == 1, 'Ambiguous metadata')
        meta_path = metadata[0]; prefix = meta_path.rsplit('/',1)[0] + '/'
        meta = email.parser.BytesParser().parsebytes(files[meta_path])
        require(norm(meta['Name']) == norm(record['name']) and meta['Version'] == record['version'], 'Wheel metadata identity mismatch')
        rows = list(csv.reader(io.StringIO(files[prefix+'RECORD'].decode('utf-8'))))
        seen=set()
        for row in rows:
            require(len(row)==3 and row[0] in files and row[0] not in seen,'Invalid wheel RECORD row')
            n,digest,size=row;seen.add(n)
            if n==prefix+'RECORD':
                require(not digest and not size, 'Unexpected self hash');continue
            expected='sha256='+base64.urlsafe_b64encode(hashlib.sha256(files[n]).digest()).decode().rstrip('=')
            require(digest==expected and size==str(len(files[n])), 'Wheel RECORD mismatch: '+n)
        require(seen==set(files), 'Unrecorded wheel content')
        notices={n: b for n,b in files.items() if n.startswith(prefix) and (n.startswith(prefix+'licenses/') or re.search(r'(?:^|/)(?:licen[cs]e|copying|notice|copyright|authors)(?:[._-]|$)',n,re.I))}
        return {'name':meta['Name'],'version':meta['Version'],'licenseExpression':meta.get('License-Expression'),'license':meta.get('License'),'licenseFiles':meta.get_all('License-File',[]),'requiresDist':meta.get_all('Requires-Dist',[]),'notices':[{'path':n,'sha256':sha(b)} for n,b in sorted(notices.items())], 'missingNotices':not bool(notices),'nativeFiles':[{'path':n,'sha256':sha(b)} for n,b in sorted(files.items()) if b.startswith(b'\x7fELF') or n.lower().endswith(('.so','.dll','.dylib','.pyd'))], 'files':[{'path':n,'size':len(b),'sha256':sha(b)} for n,b in sorted(files.items())]}, notices, files[meta_path]


def run(args, label, timeout=600):
    with (EVIDENCE/(label+'.log')).open('wb') as log:
        r=subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, timeout=timeout, check=False, cwd=WORK)
    require(r.returncode==0, f'{label} exit {r.returncode}; see {label}.log')


def pip_args(python):
    return [str(python),'-I','-m','pip','--isolated','--disable-pip-version-check','--no-cache-dir']


def acquire():
    wheels=WORK/'wheels';wheels.mkdir();(EVIDENCE/'wheels').mkdir();(EVIDENCE/'licenses').mkdir()
    run(pip_args(sys.executable)+['install','--dry-run','--ignore-installed','--only-binary=:all:','--index-url','https://pypi.org/simple','--report',str(EVIDENCE/'resolver.json'),'bandit=='+BANDIT_VERSION], 'resolution')
    resolution=json.loads((EVIDENCE/'resolver.json').read_text());records=resolution['install'];require(1<=len(records)<=30,'Unexpected dependency count')
    lock=[];inventory=[];seen=set()
    for r in records:
        n=r['metadata']['name'];v=r['metadata']['version'];require(TOKEN.fullmatch(n) and TOKEN.fullmatch(v),'Invalid resolver identity');require(norm(n) not in seen,'Duplicate dependency');seen.add(norm(n))
        raw=fetch('https://pypi.org/pypi/'+n+'/'+v+'/json',8*1024*1024,'pypi.org');release=json.loads(raw);rec=release_file(r,release)
        # Persist compact authoritative release records rather than unbounded descriptions.
        write_json(EVIDENCE/('pypi-'+norm(n)+'.json'),{'name':n,'version':v,'files':release['urls'],'requires_dist':release['info'].get('requires_dist'),'license':release['info'].get('license'),'license_expression':release['info'].get('license_expression')})
        raw=fetch(rec['url'],50*1024*1024,'files.pythonhosted.org');info,notices,meta=wheel_inventory(raw,rec)
        (wheels/rec['filename']).write_bytes(raw);(EVIDENCE/'wheels'/rec['filename']).write_bytes(raw)
        d=EVIDENCE/'licenses'/norm(n);d.mkdir();(d/'METADATA.txt').write_bytes(meta)
        for name,data in notices.items():
            p=d/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        lock.append(rec);inventory.append(info);print(n,v,'wheel and RECORD verified',flush=True)
    require('bandit' in seen,'Bandit missing')
    source=next(x for x in json.loads((EVIDENCE/'pypi-bandit.json').read_text())['files'] if x['filename']=='bandit-1.9.4.tar.gz')
    require(source['digests']['sha256']==BANDIT_SDIST and not source['yanked'],'Bandit source release identity mismatch')
    raw=fetch(source['url'],10*1024*1024,'files.pythonhosted.org');require(sha(raw)==BANDIT_SDIST and len(raw)==source['size'],'Bandit source digest mismatch');(EVIDENCE/'bandit-1.9.4.tar.gz').write_bytes(raw)
    write_json(EVIDENCE/'wheel-lock.json',lock);write_json(EVIDENCE/'wheel-inventory.json',inventory)
    text=''.join(f"{r['name']}=={r['version']} --hash=sha256:{r['sha256']}\n" for r in sorted(lock,key=lambda r:norm(r['name'])))
    (WORK/'requirements.lock').write_text(text);(EVIDENCE/'requirements.lock').write_text(text)


FIXTURES={
 'vulnerable':{'main.py':'def parse(value):\n    return eval(value)\n'},
 'corrected':{'main.py':'def parse(value):\n    return value\n'},
 'suppressed':{'main.py':'def parse(value):\n    return eval(value)  # nosec B307\n','.bandit':'[bandit]\nskips: B307\n','pyproject.toml':'[tool.bandit]\nskips = ["B307"]\n'},
 'malformed':{'main.py':'def broken(:\n'},
 'mixed':{'safe.py':'x = 1\n','unsafe.py':'def parse(value):\n    return eval(value)\n','broken.py':'def broken(:\n'},
 'nested':{'src/deep/a.py':'def parse(value):\n    return eval(value)\n','safe.py':'x = 1\n'},
}


def evaluate(name, report, exit_code, inputs):
    require(isinstance(report,dict) and isinstance(report.get('results'),list) and isinstance(report.get('errors'),list) and isinstance(report.get('metrics'),dict),'Malformed Bandit report')
    paths=set(inputs);metrics=report['metrics'];errors=report['errors'];findings=report['results']
    analyzed={x for x in metrics if x!='_totals'};require(analyzed<=paths,'Foreign metrics path')
    failed=set()
    for e in errors:
        require(isinstance(e,dict) and e.get('filename') in paths and isinstance(e.get('reason'),str),'Foreign or malformed scan error');failed.add(e['filename'])
    for f in findings:
        require(isinstance(f,dict) and f.get('filename') in analyzed and f['filename'] not in failed,'Foreign finding')
        require(f.get('issue_severity') in {'LOW','MEDIUM','HIGH'} and f.get('issue_confidence') in {'LOW','MEDIUM','HIGH'} and re.fullmatch(r'B\d{3}',f.get('test_id','')) is not None and type(f.get('line_number')) is int and f['line_number']>0,'Invalid finding classification')
    for p in analyzed-failed:
        require(isinstance(metrics[p],dict) and type(metrics[p].get('loc')) is int and metrics[p]['loc']>0,'No positive analyzed file metrics')
    complete=not errors and analyzed==paths and bool(paths)
    require(exit_code in (0,1),'Unexpected Bandit process exit')
    require((exit_code==1)==bool(findings),'Finding exit mismatch')
    if name in {'vulnerable','suppressed','nested','mixed'}:require(any(f['test_id']=='B307' for f in findings),'Expected B307 not detected')
    if name=='corrected':require(complete and not findings,'Corrected fixture not clean')
    if name in {'vulnerable','suppressed','nested'}:require(complete,'Expected full fixture coverage')
    if name in {'malformed','mixed'}:
        require(not complete and bool(errors),'Malformed source silently accepted')
        require(analyzed-failed==paths-failed,'Valid fixture files omitted alongside errors')
    return {'name':name,'exitCode':exit_code,'coverageComplete':complete,'findings':len(findings),'errors':len(errors),'analyzedFiles':sorted(analyzed-failed),'failedFiles':sorted(failed)}


def offline():
    lock=json.loads((EVIDENCE/'wheel-lock.json').read_text());wheels=WORK/'wheels'
    for r in lock:require(sha((wheels/r['filename']).read_bytes())==r['sha256'],'Offline wheel changed')
    require((WORK/'requirements.lock').read_bytes()==(EVIDENCE/'requirements.lock').read_bytes(),'Lock changed')
    run([sys.executable,'-I','-m','venv',str(WORK/'venv')],'venv')
    py=WORK/'venv/bin/python';run(pip_args(py)+['install','--no-index','--find-links',str(wheels),'--require-hashes','--no-deps','--only-binary=:all:','-r',str(WORK/'requirements.lock')],'offline-install')
    run(pip_args(py)+['check'],'dependency-check');run(pip_args(py)+['list','--format=json'],'installed-packages')
    (WORK/'fixed.yaml').write_text('{}\n');(WORK/'fixed.ini').write_text('[bandit]\n')
    results=[]
    for name,fixture in FIXTURES.items():
        root=WORK/'fixtures'/name;root.mkdir(parents=True)
        for n,b in fixture.items():
            p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(b)
        inputs=sorted(str(root/n) for n in fixture if n.endswith('.py'))
        report=EVIDENCE/f'fixture-{name}.json';trace=EVIDENCE/f'trace-{name}.json'
        with (EVIDENCE/f'fixture-{name}.log').open('wb') as log:
            r=subprocess.run([str(py),'-I','-B','/package/scan.py',str(trace),'--ignore-nosec','--ini',str(WORK/'fixed.ini'),'-c',str(WORK/'fixed.yaml'),'-f','json','-o',str(report),*inputs],cwd=root,stdout=log,stderr=subprocess.STDOUT,timeout=120)
        require(trace.is_file(),'Missing runtime trace')
        case=evaluate(name,json.loads(report.read_text()),r.returncode,inputs);case['reportSha256']=sha(report.read_bytes());results.append(case);write_json(EVIDENCE/'fixtures.json',results);print('Fixture',name+': PASS',flush=True)
    # This is observed runtime evidence, NOT a proof of the complete distributable runtime closure.
    paths=set()
    for f in EVIDENCE.glob('trace-*.json'):
        t=json.loads(f.read_text());paths.update(t['moduleFiles']);paths.update(t['mappedFiles'])
    observed=[]
    for n in sorted(paths):
        p=pathlib.Path(n)
        if p.is_file():
            real=p.resolve();data=real.read_bytes();owner=subprocess.run(['apk','info','-W',str(real)],capture_output=True,text=True,timeout=15)
            observed.append({'path':n,'realPath':str(real),'sha256':sha(data),'bytes':len(data),'native':data.startswith(b'\x7fELF'),'apkOwner':owner.stdout.strip() if owner.returncode==0 else None})
    write_json(EVIDENCE/'observed-runtime.json',observed)
    run(['apk','info','-vv'],'administrative-apk-packages')
    db=pathlib.Path('/lib/apk/db/installed');require(db.is_file(),'Missing Alpine package metadata');shutil.copyfile(db,EVIDENCE/'administrative-apk-installed.txt')
    stdlib=pathlib.Path(sys.base_prefix)/'lib/python3.13';license_path=stdlib/'LICENSE.txt';require(license_path.is_file(),'Missing Python license');shutil.copyfile(license_path,EVIDENCE/'CPython-LICENSE.txt')
    write_json(EVIDENCE/'offline-result.json',{'status':'SOURCE_CANDIDATE_EVIDENCE_READY_REVIEW_REQUIRED','python':sys.version,'fixtures':results,'wheelCount':len(lock),'observedRuntimeFiles':len(observed),'distributionQualified':False})


if __name__=='__main__':
    require(sys.version_info[:3]==PYTHON_VERSION,'Unexpected Python version')
    require(len(sys.argv)==2 and sys.argv[1] in {'acquire','offline'},'Expected acquisition or offline stage')
    (acquire if sys.argv[1]=='acquire' else offline)()
