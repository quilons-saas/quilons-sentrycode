"""Fixed offline Bandit worker; only normalized findings leave private scratch."""
import contextlib, hashlib, io, json, os, re, stat, sys, tempfile
from pathlib import Path
VERSION='1.9.4'
MAX_FILES=10000
MAX_FILE=8*1024*1024
MAX_TOTAL=128*1024*1024
MAX_REPORT=32*1024*1024
class Silent(io.TextIOBase):
    name="<discarded>"
    def write(self, text): return len(text)

def selected(root):
    files={};total=0
    def walk_error(e): raise e
    for directory, dirs, names in os.walk(root,followlinks=False,onerror=walk_error):
        dirs.sort();names.sort()
        for name in dirs:
            if (Path(directory)/name).is_symlink(): raise ValueError('symlink directory')
        for name in names:
            p=Path(directory)/name
            if not name.endswith('.py'): continue
            rel=p.relative_to(root).as_posix()
            if p.is_symlink() or not stat.S_ISREG(p.stat().st_mode): raise ValueError('unsafe input')
            size=p.stat().st_size
            if size>MAX_FILE or total+size>MAX_TOTAL or len(files)>=MAX_FILES: raise ValueError('input bound')
            b=p.read_bytes();total+=len(b)
            if len(b)!=size:raise ValueError('input changed')
            files[str(p)]={'path':rel,'bytes':size,'sha256':hashlib.sha256(b).hexdigest(),'lines':max(1,len(b.splitlines()))}
    return files

def normalize(report, files, exit_code):
    if exit_code not in (0,1) or not isinstance(report,dict):raise ValueError('execution failure')
    metrics=report['metrics'];errors=report['errors'];results=report['results']
    if not isinstance(metrics,dict) or not isinstance(errors,list) or not isinstance(results,list):raise ValueError('malformed report')
    if set(metrics)-{'_totals'}-set(files):raise ValueError('foreign metrics')
    failed=set()
    for e in errors:
        p=e['filename']
        if p not in files:raise ValueError('foreign error')
        failed.add(p)
    analyzed=set()
    for p,m in metrics.items():
        if p=='_totals' or p in failed:continue
        if not isinstance(m,dict) or type(m.get('loc')) is not int or m['loc']<0 or type(m.get('SEVERITY.HIGH')) is not int or m.get('nosec')!=0 or m.get('skipped_tests')!=0:continue
        analyzed.add(p)
    findings=[]
    if len(results)>100000 or bool(results)!=(exit_code==1):raise ValueError('finding exit mismatch')
    for r in results:
        p=r['filename'];line=r['line_number'];sev=r['issue_severity'];conf=r['issue_confidence'];rule=r['test_id'];cwe=r.get('issue_cwe',{}).get('id')
        if p not in analyzed or not re.fullmatch(r'B\d{3}',rule) or sev not in ('LOW','MEDIUM','HIGH') or conf not in ('LOW','MEDIUM','HIGH') or type(line) is not int or not 1<=line<=files[p]['lines'] or (cwe is not None and (type(cwe) is not int or cwe<1)):raise ValueError('invalid finding')
        # Do not publish native code excerpts, messages or arbitrary strings.
        finding={'ruleId':rule,'path':files[p]['path'],'line':line,'severity':sev,'confidence':conf}
        if cwe is not None:finding['cwe']=cwe
        findings.append(finding)
    for p in analyzed:
        for field,key in (('SEVERITY','severity'),('CONFIDENCE','confidence')):
            for level in ('LOW','MEDIUM','HIGH'):
                expected=sum(f['path']==files[p]['path'] and f[key]==level for f in findings)
                if metrics[p].get(field+'.'+level)!=expected:raise ValueError('finding metrics mismatch')
    rows=[{k:v for k,v in f.items() if k!='lines'}|{'state':'failed' if p in failed else 'analyzed' if p in analyzed else 'unsupported'} for p,f in sorted(files.items())]
    return {'schemaVersion':1,'tool':'bandit','toolVersion':VERSION,'coverageState':'complete' if files and analyzed==set(files) and not failed else 'partial','files':rows,'findings':findings}

def execute(root,output, fixed_ini="/fixed.ini", fixed_yaml="/fixed.yaml"):
    from importlib.metadata import version
    if version('bandit')!=VERSION:raise ValueError('wrong tool')
    files=selected(root)
    if not files:report=normalize({'metrics':{},'errors':[],'results':[]},files,0)
    else:
        with tempfile.TemporaryDirectory(prefix='bandit-',dir='/tmp') as td:
            raw=Path(td)/'native.json'
            # Fixed files, explicit paths, no recursion/config discovery, no user imports.
            sys.argv=['bandit','--ignore-nosec','--ini',fixed_ini,'-c',fixed_yaml,'-f','json','-o',str(raw),*sorted(files)]
            with contextlib.redirect_stdout(Silent()),contextlib.redirect_stderr(Silent()):
                from bandit.cli.main import main
                try:main();code=0
                except SystemExit as exc:code=exc.code
            if not raw.is_file() or raw.stat().st_size>MAX_REPORT:raise ValueError('missing or oversized report')
            report=normalize(json.loads(raw.read_bytes()),files,code)
    if selected(root)!=files:raise ValueError('input changed')
    data=json.dumps(report,separators=(',',':')).encode()
    if len(data)>MAX_REPORT:raise ValueError('report bound')
    fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(data)
    return 23 if report['findings'] else 0

if __name__=='__main__':
    try:sys.exit(execute(Path('/input'),Path('/output/bandit-report.json')))
    except Exception:
        print('Bandit worker execution failed',file=sys.stderr);sys.exit(70)
