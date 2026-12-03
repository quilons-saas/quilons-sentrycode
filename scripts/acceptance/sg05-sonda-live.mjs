// Real isolated SentryCode runner + exact Sonda worker; explicitly invoked, not a mock.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdir,mkdtemp,readFile,writeFile,rm,copyFile} from 'node:fs/promises';
import {resolve,join} from 'node:path';
import {RunnerServer} from '../../dist/execution/runner-server.js';
import {RunnerClient} from '../../dist/execution/runner-client.js';
import {SondaScanner} from '../../dist/scanners/managed/sonda.js';
import {DEFAULT_CONFIG} from '../../dist/config/defaults.js';
import {runScan} from '../../dist/core/engine.js';
const [rootArg,fixtureArg,crossArg,outArg]=process.argv.slice(2);assert(rootArg&&fixtureArg&&crossArg&&outArg,'required arguments: workspace fixtures cross-fixtures evidence');
const root=resolve(rootArg),out=resolve(outArg);await mkdir(root,{recursive:true});await mkdir(out,{recursive:true});
const profiles=join(root,'profiles');await mkdir(join(profiles,'sonda'),{recursive:true});await copyFile('scanner-runtime/sonda/profile.json',join(profiles,'sonda','profile.json'));
await mkdir(join(root,'runner'),{recursive:true});
const token=randomUUID()+randomUUID();const server=new RunnerServer({host:'127.0.0.1',port:0,token,tenant:'sg05-test',project:'sg05-test',installationId:'sg05-sonda-'+randomUUID(),workRoot:join(root,'runner'),profilesRoot:profiles,maxConcurrency:1});
const git=(cwd,...args)=>execFileSync('git',['-c','core.hooksPath='+join(root,'disabled-hooks'),'-C',cwd,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{...Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^GIT_/i.test(k))),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:process.platform==='win32'?'NUL':'/dev/null'}}).trim();
const rule=(lang,cat)=>`${lang}/${({sqli:'sql-injection',cmdi:'command-injection',pathtraver:'path-injection'})[cat]}`;
const rows=[];let client;let started=false;
async function scan(name,files){
 const repo=await mkdtemp(join(root,'fixture-'));try{git(repo,'init');git(repo,'config','user.name','SG05 fixture');git(repo,'config','user.email','fixture@example.invalid');git(repo,'config','commit.gpgsign','false');git(repo,'config','core.autocrlf','false');
 for(const [path,data] of Object.entries(files)){assert(!path.includes('..')&&!path.startsWith('/')&&!path.includes('\\'));await writeFile(join(repo,path),data);}
 git(repo,'add','.');git(repo,'commit','-m','SG05 fixture');const config=structuredClone(DEFAULT_CONFIG);Object.assign(config.execution.runner,{enabled:true,tenant:'sg05-test',project:'sg05-test',autoSelectGroupA:false,profiles:{sonda:'sonda'},timeoutMs:110000});config.policy.requiredScanners=['sonda'];config.policy.scannerFailureModes.sonda='ignore';config.incremental.scannerTimeoutMs=120000;
 const r=await runScan({repository:{root:repo,repository:'sg05-fixture',branch:'fixture',commitSha:git(repo,'rev-parse','HEAD'),isDirty:false},config,scanners:[new SondaScanner(client)]});const s=r.scanners[0];assert(s);await writeFile(join(out,name+'.json'),JSON.stringify(r,null,2));assert.equal(s.evidence.length,1,`${name} scanner did not return accounting: ${s.error}`);assert.equal(s.evidence[0].metadata.cleanupConfirmed,true);assert.equal(r.policy.effectivePolicy.scannerFailureModes.sonda,'fail');console.log(name,s.status,s.findings.length,'findings');return {s,r};
 }finally{await rm(repo,{recursive:true,force:true});}
}
function chain(n){const files={'Entry.java':'package audit.probe; import java.sql.*; import jakarta.servlet.http.HttpServletRequest; class Entry { void test(HttpServletRequest req, Statement st) throws Exception { String input = req.getParameter("value"); H1.run(input, st); } }\n'};for(let i=1;i<=n;i++){const body=i===n?'st.executeQuery("SELECT * FROM t WHERE a=" + x);':`H${i+1}.run(x, st);`;files[`H${i}.java`]=`package audit.probe; import java.sql.*; class H${i} { static void run(String x, Statement st) throws Exception { ${body} } }\n`;}return files;}
try{
 const addr=await server.listen();started=true;client=new RunnerClient({endpoint:`http://127.0.0.1:${addr.port}`,token,tenant:'sg05-test',project:'sg05-test',timeoutMs:110000});
 const fixtures=JSON.parse(await readFile(fixtureArg,'utf8'));assert.equal(fixtures.length,12);const simple=await scan('synthetic',Object.fromEntries(fixtures.map(x=>[x.file,x.source])));
 for(const f of fixtures){const native=rule(f.file.endsWith('.java')?'java':'cs',f.category);const hits=simple.s.findings.filter(x=>x.ruleId===native&&x.location?.path===f.file);const ok=f.vulnerable?hits.some(x=>x.metadata?.taintTraceSteps>0):hits.length===0;rows.push({id:f.file,pass:ok});console.log('FIXTURE',f.file,ok?'PASS':'FAIL');}
 assert.equal(simple.s.evidence[0].metadata.reportedSelectedFiles,12);assert.equal(simple.s.status,'success');assert.equal(simple.r.policy.decision,'FAIL');
 const cases=JSON.parse(await readFile(crossArg,'utf8'));assert.equal(cases.length,24);const cross=await scan('cross-file',Object.assign({},...cases.map(c=>c.files)));
 for(const c of cases){const native=rule(c.language,c.category);const hits=cross.s.findings.filter(x=>x.ruleId===native&&Object.hasOwn(c.files,x.location?.path));const ok=c.vulnerable?hits.some(x=>x.location?.path===c.sink&&Object.keys(c.files).every(p=>JSON.parse(x.metadata.taintTrace).some(t=>t.path===p))):hits.length===0;rows.push({id:c.id,pass:ok});console.log('CROSS_FILE',c.id,ok?'PASS':'FAIL');}
 assert.equal(cross.s.evidence[0].metadata.reportedSelectedFiles,48);assert.equal(cross.s.status,'success');
 const within=await scan('project-within-bound',chain(2));assert.equal(within.s.status,'success');
 const beyond=await scan('project-beyond-bound',chain(6));assert.equal(beyond.s.status,'failed');assert.equal(beyond.r.policy.decision,'FAIL');assert.match(beyond.s.evidence[0].metadata.analysisWarnings,/cross-file taint hop limit reached/);
 const clean=await scan('clean-control',{'Clean.java':'class Clean { int f() { return 1; } }\n'});assert.equal(clean.s.status,'success');assert.equal(clean.r.policy.decision,'PASS');
 const omitted=await scan('omitted-source',{'Clean.java':'class Clean { int f() { return 1; } }\n','Generated.java':'// @generated\nclass Generated {}\n'});assert.equal(omitted.s.status,'failed');assert.equal(omitted.r.policy.decision,'FAIL');assert(omitted.s.evidence[0].metadata.warningCount>0||omitted.s.evidence[0].metadata.unaccountedFiles>0);
 const malicious=await scan('untrusted-config',{'SqlBad.java':fixtures[0].source,'sonda.toml':'[rules]\ndisabled=["java/sql-injection"]\n'});assert(malicious.s.findings.some(x=>x.ruleId==='java/sql-injection'));assert.equal(malicious.s.status,'success');
 assert.equal(rows.length,36);assert(rows.every(r=>r.pass));await writeFile(join(out,'live-gates.json'),JSON.stringify({cases:rows,projectWithinBound:true,projectBeyondBoundFailClosed:true,cleanControl:true,omittedSourceFailClosed:true,untrustedConfigIgnored:true,authenticatedRunner:true,exactImageProfile:true},null,2));console.log('SG05 REAL GOVERNED RUNNER: 36/36 PASS; coverage controls PASS');
}finally{await writeFile(join(out,'live-case-results.json'),JSON.stringify(rows,null,2));if(started)await server.close();}
