import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { lstat, readdir, readFile, writeFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url);
const { ESLint } = require('eslint'), security = require('eslint-plugin-security'), parser = require('@typescript-eslint/parser');
const expected = JSON.parse(await readFile(new URL('./candidate-profile.json', import.meta.url), 'utf8'));
const hash = b => createHash('sha256').update(b).digest('hex');
const decoder = new TextDecoder('utf-8', { fatal: true });
const MAX_FILE = 8*1024*1024, MAX_TOTAL = 128*1024*1024, MAX_REPORT = 32*1024*1024;
const selected = p => /\.(?:js|mjs|cjs|jsx|ts|tsx|mts|cts)$/.test(p);
const rules = Object.fromEntries(Object.keys(security.rules).sort().map(x => ['security/'+x,'warn']));
if (process.version !== 'v22.23.5' || ESLint.version !== expected.toolVersion || require('typescript').version !== expected.typescriptVersion || require('./node_modules/@typescript-eslint/parser/package.json').version !== expected.parserVersion || require('./node_modules/eslint-plugin-security/package.json').version !== expected.pluginVersion || JSON.stringify(rules) !== JSON.stringify(expected.rules)) throw Error('ESLint fixed runtime identity mismatch');
async function snapshot(root) {
  const files = []; let total=0;
  async function walk(dir) {
    for (const entry of (await readdir(dir,{withFileTypes:true})).sort((a,b)=>a.name.localeCompare(b.name))) {
      const p=join(dir,entry.name), rel=relative(root,p).replaceAll('\\','/');
      if (entry.isSymbolicLink() || (!entry.isDirectory()&&!entry.isFile())) throw Error('ESLint unsafe snapshot object');
      if (entry.isDirectory()) { await walk(p); continue; }
      if (!selected(rel)) continue;
      const st=await lstat(p); if (!st.isFile()||st.size>MAX_FILE||total+st.size>MAX_TOTAL||files.length>=10000) throw Error('ESLint input bound');
      const b=await readFile(p); if(b.length!==st.size)throw Error('ESLint input changed'); total+=b.length;
      files.push({path:rel,bytes:b.length,sha256:hash(b),content:b});
    }
  }
  await walk(root); return files.sort((a,b)=>a.path.localeCompare(b.path));
}
async function main() {
  const root='/input', output='/output/eslint-report.json';
  const files=await snapshot(root), rows=[], findings=[];
  // Match ER7 qualification settings. Never load a repository configuration or project.
  const lint=new ESLint({cwd:root,overrideConfigFile:true,allowInlineConfig:false,ignore:false,overrideConfig:[{files:['**/*.{js,mjs,cjs,jsx,ts,tsx,mts,cts}'],plugins:{security},rules,linterOptions:{noInlineConfig:true},languageOptions:{ecmaVersion:'latest',sourceType:'module',parserOptions:{ecmaFeatures:{jsx:true}}}},{files:['**/*.{ts,tsx,mts,cts}'],languageOptions:{parser,parserOptions:{project:false,projectService:false,tsconfigRootDir:root,ecmaFeatures:{jsx:true}}}},{files:['**/*.{cjs,cts}'],languageOptions:{sourceType:'commonjs'}}]});
  for(const f of files){
    const row={path:f.path,sha256:f.sha256,bytes:f.bytes,state:'analyzed'}; rows.push(row);
    let source;try{source=decoder.decode(f.content);}catch{row.state='unsupported';continue;}
    const results=await lint.lintText(source,{filePath:join(root,f.path)});
    if(results.length!==1||!Array.isArray(results[0].messages))throw Error('ESLint result accounting');
    const messages=results[0].messages;
    if(messages.some(m=>m.fatal===true)){row.state='failed';continue;}
    // Null-rule warnings may be emitted for intentionally disabled inline directives.
    // Other diagnostics (ignored paths, parser/config issues) fail coverage, not clean.
    if(messages.some(m=>m.ruleId==null&&!/has no effect because you have ['`"]?noInlineConfig/i.test(m.message))){row.state='unsupported';continue;}
    const lines=source.split(/\r\n|\r|\n|\u2028|\u2029/).length;
    for(const m of messages){
      if(m.ruleId==null)continue;
      if(!Object.hasOwn(rules,m.ruleId)||m.severity!==1||!Number.isSafeInteger(m.line)||m.line<1||m.line>lines||!Number.isSafeInteger(m.column)||m.column<1)throw Error('ESLint finding identity');
      findings.push({ruleId:m.ruleId,path:f.path,line:m.line,column:m.column,severity:'warning'});
      if(findings.length>100000)throw Error('ESLint finding bound');
    }
  }
  const after=await snapshot(root);
  const identities=x=>x.map(({path,sha256,bytes})=>[path,sha256,bytes]);
  if(JSON.stringify(identities(files))!==JSON.stringify(identities(after)))throw Error('ESLint snapshot changed');
  const report={schemaVersion:1,tool:'eslint',toolVersion:expected.toolVersion,coverageState:rows.length&&rows.every(f=>f.state==='analyzed')?'complete':'partial',files:rows,findings};
  const data=Buffer.from(JSON.stringify(report));if(data.length>MAX_REPORT)throw Error('ESLint report bound');
  await writeFile(output,data,{flag:'wx',mode:0o600});return findings.length?23:0;
}
try{process.exitCode=await main();}catch{console.error('ESLint controlled worker failed');process.exitCode=70;}
