import json,sys,shutil,re
from pathlib import Path
text=Path(sys.argv[1]).read_text(); out=Path(sys.argv[2]); decoder=json.JSONDecoder(); i=0; go=Path('/usr/local/go/src'); deps=[]
while text[i:].strip():
 while text[i].isspace():i+=1
 p,j=decoder.raw_decode(text,i);i=j;deps.append(p)
for p in deps:
 if p.get('ImportPath')=='command-line-arguments':continue
 assert p.get('Standard') is True and not p.get('CgoFiles'), 'nonstandard bridge dependency '+str(p.get('ImportPath'))
 d=Path(p['Dir']);assert d.is_relative_to(go)
 if not d.is_relative_to(go/'vendor'):continue
 while d.is_relative_to(go/'vendor'):
  for f in d.iterdir():
   if f.is_file() and re.match(r'(?i)^(LICENSE|COPYING|NOTICE|PATENTS|AUTHORS)(?:\.|$)',f.name):
    target=out/f.relative_to(go);target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,target)
  if d==go/'vendor':break
  d=d.parent
print('Bridge standard-library dependency and attribution inventory verified:',len(deps))
