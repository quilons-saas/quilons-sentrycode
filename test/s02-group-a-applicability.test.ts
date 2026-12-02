import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { DEFAULT_CONFIG } from '../src/config/defaults.js';
import { loadConfig } from '../src/config/load.js';
import { runScan } from '../src/core/engine.js';
import { captureGitleaksInput } from '../src/execution/gitleaks-input.js';
import { GROUP_A_IDS, planGroupA, type GroupAId } from '../src/execution/group-a-applicability.js';
import type { ScannerContext, ScannerPlugin } from '../src/core/types.js';
const now=()=>new Date('2026-12-02T00:00:00Z');
async function fixture(files:Record<string,string>, fn:(c:ScannerContext)=>Promise<void>){
  const root=await mkdtemp(join(tmpdir(),'sc-group-a-'));
  try{
    const git=(...args:string[])=>execFileSync('git',['-C',root,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
    git('init','-q');git('config','user.email','fixture@example.invalid');git('config','user.name','fixture');git('config','commit.gpgsign','false');
    for(const [path,value] of Object.entries(files)){await mkdir(dirname(join(root,path)),{recursive:true});await writeFile(join(root,path),value);}
    git('add','.');git('commit','--allow-empty','-qm','fixture');
    const config=structuredClone(DEFAULT_CONFIG);config.execution.runner.enabled=true;config.execution.runner.profiles={};config.policy.requiredScanners=[];config.policy.scannerFailureModes={};config.vulnerabilities.enabled=false;config.policy.opa.enabled=false;
    await fn({repository:{root,repository:'fixture',commitSha:git('rev-parse','HEAD'),branch:'main',isDirty:false},config,now});
  }finally{await rm(root,{recursive:true,force:true});}
}
const secretIds=['gitleaks','gitleaks-history'];
const selected=(ids:readonly string[])=>[...ids].sort();
async function expectPlan(c:ScannerContext,ids:string[]){const p=await planGroupA(c);assert(p);assert(!p.error);assert.deepEqual(selected(p.required),selected(ids));assert.equal(p.inputDigest,(await captureGitleaksInput(c,false)).input.digest);assert.deepEqual(selected(Object.keys(p.config.execution.runner.profiles).filter(k=>p.config.execution.runner.profiles[k])),selected(ids));return p;}
function stubs(fn?:(id:GroupAId,c:ScannerContext)=>Promise<void>):ScannerPlugin[]{return GROUP_A_IDS.map(id=>({id,version:'test',async scan(c){if(!c.config.execution.runner.profiles[id])return {scanner:id,findings:[],evidence:[],durationMs:0,status:'skipped'};assert(c.groupAInputDigest);await captureGitleaksInput(c,false);await fn?.(id,c);return {scanner:id,findings:[],evidence:[],durationMs:0,status:'success'};}}));}
test('Group A default managed config automatically selects; legacy explicit maps keep manual semantics',()=>fixture({'app.py':'pass\n'},async c=>{
  const path=join(c.repository.root,'test-config.json');
  for(const [runner,expected] of [[{enabled:true},true],[{enabled:true,profiles:{bandit:'bandit'}},false],[{enabled:true,profiles:{},autoSelectGroupA:true},true],[{enabled:true,autoSelectGroupA:false},false]] as const){await writeFile(path,JSON.stringify({execution:{runner}}));assert.equal((await loadConfig(c.repository.root,path)).execution.runner.autoSelectGroupA,expected);}
  await writeFile(path,JSON.stringify({execution:{runner:{autoSelectGroupA:'true'}}}));await assert.rejects(loadConfig(c.repository.root,path),/must be a boolean/);
}));
test('Group A Python-only selects secrets and Bandit, not absent languages; original config unchanged',()=>fixture({'src/app.py':'pass\n','README.txt':'text\n'},async c=>{await expectPlan(c,[...secretIds,'bandit']);assert.deepEqual(c.config.execution.runner.profiles,{});}));
test('Group A mixed/nested extension selection matches qualified worker input selectors',()=>fixture({'a/app.py':'pass','b/main.go':'package b','b/go.mod':'module b','c/src/index.mts':'export {}','c/x.jsx':'export {}','c/z.cts':'export {}','infra/Containerfile.dev':'FROM scratch','infra/file.tf.json':'{}','infra/K8S.YAML':'{}'},async c=>{const p=await expectPlan(c,GROUP_A_IDS);assert.equal(p.goModuleCount,1);assert.equal(p.goFilesWithoutModule,0);assert.equal(p.decisions.find(x=>x.scanner==='trivy')?.applicableFiles,3);assert.equal(p.decisions.find(x=>x.scanner==='eslint')?.applicableFiles,3);}));
test('Group A Go source without a selected ancestor module is required, not skipped',()=>fixture({'a/go.mod':'module a','a/main.go':'package a','b/main.go':'package b'},async c=>{const p=await expectPlan(c,[...secretIds,'gosec']);assert.equal(p.goModuleCount,1);assert.equal(p.goFilesWithoutModule,1);}));
test('Group A Go manifests alone do not claim Go source analysis; secrets remain applicable',()=>fixture({'go.mod':'module a','go.sum':'checksum'},async c=>{await expectPlan(c,secretIds);}));
test('Group A exclusions and incremental hints cannot narrow the full selected snapshot',()=>fixture({'app.py':'pass','excluded/bad.go':'package b','excluded/bad.ts':'bad','excluded/bad.yaml':'bad'},async c=>{c.config.scan.exclude.push('excluded/**');c.execution={mode:'incremental',changedFiles:['excluded/bad.go']};await expectPlan(c,[...secretIds,'bandit']);}));
test('Group A explicitly configured history disable and forced profiles are honored without disabling applicable snapshot',()=>fixture({'app.py':'pass'},async c=>{c.config.execution.runner.profiles={'gitleaks-history':'',gitleaks:'',gosec:'gosec'};await expectPlan(c,['gitleaks','bandit','gosec']);}));
test('Group A runner disabled or explicit manual mode leaves legacy selections unchanged',()=>fixture({'app.py':'pass'},async c=>{c.config.execution.runner.autoSelectGroupA=false;assert.equal(await planGroupA(c),undefined);c.config.execution.runner.enabled=false;c.config.execution.runner.autoSelectGroupA=true;assert.equal(await planGroupA(c),undefined);}));
test('Group A discovered profiles form policy floor even with warn/ignore overrides',()=>fixture({'app.py':'pass'},async c=>{c.config.policy.scannerFailureModes.bandit='warn';c.config.policy.scannerFailureModes.gitleaks='ignore';const report=await runScan({repository:c.repository,config:c.config,scanners:stubs(async id=>{if(id==='bandit'||id==='gitleaks')throw Error('test failure');}),now});assert.equal(report.policy.decision,'FAIL');assert.match(report.policy.reasons.join('\n'),/bandit failed closed/);assert.match(report.policy.reasons.join('\n'),/gitleaks failed closed/);const e=report.evidence.at(-1)!;assert.equal(e.metadata.groupAApplicabilityStable,true);assert.match(String(e.metadata.requiredScannerFloor),/bandit/);}));
test('Group A absent adapter or explicitly required inapplicable scanner cannot become PASS',()=>fixture({'app.py':'pass'},async c=>{c.config.policy.requiredScanners=['gosec'];const report=await runScan({repository:c.repository,config:c.config,scanners:stubs().filter(s=>s.id!=='bandit'),now});assert.equal(report.policy.decision,'FAIL');assert.match(report.policy.reasons.join('\n'),/bandit/);assert.match(report.policy.reasons.join('\n'),/gosec/);}));
test('Group A omitted oversize file fails inventory instead of silently omitting a profile',()=>fixture({'app.py':'pass','large.go':'x'.repeat(100)},async c=>{c.config.scan.maxFileBytes=20;let launches=0;const report=await runScan({repository:c.repository,config:c.config,scanners:stubs(async()=>{launches++;}),now});assert.equal(launches,0);assert.equal(report.policy.decision,'FAIL');assert.equal(report.evidence.at(-1)?.metadata.groupAApplicabilityStable,false);assert.equal(report.scanners.find(s=>s.scanner==='gosec')?.status,'failed');}));
test('Group A selected nonregular file fails inventory', {skip:process.platform==='win32'},()=>fixture({'app.py':'pass'},async c=>{await symlink('app.py',join(c.repository.root,'app.go'));assert((await planGroupA(c))?.error);}));
test('Group A binds worker capture to plan and refuses a newly introduced source language during a scan',()=>fixture({'app.py':'pass'},async c=>{let changed=false;const report=await runScan({repository:c.repository,config:c.config,scanners:stubs(async id=>{if(id==='bandit'&&!changed){changed=true;await writeFile(join(c.repository.root,'main.go'),'package main');}}),now});assert(changed);assert.equal(report.policy.decision,'FAIL');assert.equal(report.evidence.at(-1)?.metadata.groupAApplicabilityStable,false);assert.equal(report.scanners.find(s=>s.scanner==='bandit')?.status,'failed');}));
test('Group A empty snapshot still requires secrets rather than representing empty coverage as clean',()=>fixture({},async c=>{const p=await expectPlan(c,secretIds);assert.equal(p.decisions.find(x=>x.scanner==='gitleaks')?.applicableFiles,0);}));
