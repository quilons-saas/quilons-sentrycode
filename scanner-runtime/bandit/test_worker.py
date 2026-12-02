import json,unittest,hashlib,sys,io,zipfile,tempfile
from pathlib import Path
import worker,build_runtime
B=Path(__file__).parent
class Tests(unittest.TestCase):
 def test_replays(self):
  for case in json.loads((B/'fixtures.json').read_text()):
   with self.subTest(case=case['name']):
    raw=(B/f"prior-{case['name']}.json").read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),case['reportSha256']);r=json.loads(raw); files={p:{'path':p.split('/'+case['name']+'/',1)[1],'sha256':'a'*64,'bytes':100,'lines':100} for p in case['analyzedFiles']+case['failedFiles']}; result=worker.normalize(r,files,case['exitCode']);self.assertEqual(result['coverageState'],'complete' if case['coverageComplete'] else 'partial');self.assertEqual(len(result['findings']),case['findings'])
 def test_foreign(self):
  with self.assertRaises(ValueError):worker.normalize({'metrics':{'foreign':{}},'errors':[],'results':[]},{},0)
 def test_empty(self):self.assertEqual(worker.normalize({'metrics':{},'errors':[],'results':[]},{},0)['coverageState'],'partial')
 def test_omitted(self):self.assertEqual(worker.normalize({'metrics':{},'errors':[],'results':[]},{'/a':{'path':'a','bytes':0,'sha256':'a','lines':1}},0)['files'][0]['state'],'unsupported')
 def test_wheels(self):
  for rec in json.loads((B/'wheel-lock.json').read_text()):
   with self.subTest(wheel=rec['name']):
    files,excluded=build_runtime.wheel_files((B/rec['filename']).read_bytes(),rec);self.assertFalse(any(x.endswith('.so') for x in files));self.assertTrue(any('/LICENSE' in x for x in files));self.assertTrue(any(x.endswith('/RECORD') for x in files))
    if rec['name']=='PyYAML':self.assertTrue(any(x.startswith('yaml/_yaml.') for x in excluded))
 def test_symlink(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);(p/'a.py').symlink_to('/etc/passwd');self.assertRaises(ValueError,worker.selected,p)
 def test_file_bounds(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);(p/'a.py').write_bytes(b'x'*(worker.MAX_FILE+1));self.assertRaises(ValueError,worker.selected,p)
 def test_native_parser(self):
  b=Path(sys.executable).read_bytes();r=build_runtime.native_deps(b);self.assertTrue(r['interpreter']);self.assertTrue(r['needed'])
if __name__=='__main__':unittest.main()
