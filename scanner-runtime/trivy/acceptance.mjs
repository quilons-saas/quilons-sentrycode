// Real governed runner acceptance with fixed isolated volumes, following the accepted ESLint procedure.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdir,mkdtemp,readFile,writeFile,rm,copyFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {RunnerServer} from '../../dist/execution/runner-server.js';
import {DEFAULT_CONFIG} from '../../dist/config/defaults.js';
import {TrivyScanner,TRIVY_WORKER as w} from '../../dist/scanners/managed/trivy.js';
import {TRIVY_RULE_SEVERITIES} from '../../dist/execution/trivy-worker.js';
import {runScan} from '../../dist/core/engine.js';
const workVolume=process.env.S02_TEST_WORK_VOLUME, profileVolume=process.env.S02_TEST_PROFILE_VOLUME, installationId=process.env.S02_TEST_INSTALLATION;
assert(installationId?.startsWith('s02-trivy-test-'));
assert(Boolean(workVolume)===Boolean(profileVolume));
const temp=await mkdtemp(join(tmpdir(),'s02-trivy-acceptance-'));
const workRoot=workVolume?'/runner-work':join(temp,'work'),profilesRoot=profileVolume?'/runner-profiles':join(temp,'profiles');
const git=(root,...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
const docker=(...args)=>execFileSync('docker',args,{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
assert.doesNotThrow(()=>docker('image','inspect',w.imageRef));
await mkdir(join(profilesRoot,'trivy'),{recursive:true});await copyFile('scanner-runtime/trivy/profile.json',join(profilesRoot,'trivy','profile.json'));
const token=randomUUID();process.env.S02_TRIVY_TEST_TOKEN=token;
const server=new RunnerServer({host:'127.0.0.1',port:0,token,tenant:'s02-test-tenant',project:'s02-test-project',installationId,workRoot,profilesRoot,...(workVolume?{workVolumeName:workVolume,profileVolumeName:profileVolume}:{}),maxConcurrency:1});
const fixtures=JSON.parse(await readFile('scanner-runtime/trivy/fixtures.json','utf8'));
let listening=false;const results=[];
try {
 const address=await server.listen();listening=true;
 async function scenario(id,files,expect){
  const root=await mkdtemp(join(tmpdir(),'s02-trivy-e2e-'));
  try{
   git(root,'init');git(root,'config','user.name','Synthetic fixture');git(root,'config','user.email','fixture@example.invalid');git(root,'config','commit.gpgsign','false');git(root,'config','core.autocrlf','false');
   for(const [name,bytes] of Object.entries(files)){const p=join(root,name);await mkdir(dirname(p),{recursive:true});await writeFile(p,bytes);}
   git(root,'add','.');git(root,'commit','-m','synthetic fixture');
   const config=structuredClone(DEFAULT_CONFIG);config.execution.runner={enabled:true,endpoint:`http://127.0.0.1:${address.port}`,tenant:'s02-test-tenant',project:'s02-test-project',tokenEnv:'S02_TRIVY_TEST_TOKEN',timeoutMs:220000,profiles:{trivy:'trivy'}};config.incremental.scannerTimeoutMs=240000;config.policy.requiredScanners=['trivy'];config.policy.scannerFailureModes.trivy='ignore';config.vulnerabilities.enabled=false;
   const repository={root,repository:'synthetic-trivy',commitSha:git(root,'rev-parse','HEAD'),branch:'fixture',isDirty:false};
   const report=await runScan({repository,config,scanners:[new TrivyScanner()]});const r=report.scanners[0];
   assert.equal(r.status,expect.status,JSON.stringify({error:r.error,failure:r.failure,evidence:r.evidence}));
   if(expect.policy)assert.equal(report.policy.decision,expect.policy);
   const e=r.evidence[0]?.metadata;assert(e,'missing governed evidence');
   for(const k of ['imageDigest','imageConfigDigest','profileDigest','rulesIdentity','binarySha256','bridgeSha256','noticeBundleSha256','ruleSeveritySha256'])assert.equal(e[k],w[k]);
   assert.equal(e.cleanupConfirmed,true);assert.equal(e.analyzedFiles,expect.analyzed);assert.equal(e.failedFiles,expect.failed);assert.equal(e.unsupportedFiles,expect.unsupported);assert.equal(e.unaccountedFiles,expect.unaccounted);assert.equal(e.coverageComplete,expect.coverage);assert.equal(e.assessmentComplete,expect.status==='success');assert.equal(e.unknownSeverityFindings,expect.unknown??0);
   if(expect.findings!==undefined)assert.equal(r.findings.length,expect.findings);
   if(expect.rules)for(const rule of expect.rules)assert(r.findings.some(f=>f.ruleId===rule),rule);
   for(const f of r.findings){if(f.ruleId==='QUILONS-TF-OPEN-SSH-001'){assert.equal(f.metadata.nativeSeverity,'unknown');assert.equal(f.location.line,undefined);}else{assert.equal(f.severity,TRIVY_RULE_SEVERITIES[f.ruleId]);assert.equal(f.metadata.severityKnown,true);}}
   assert.equal(docker('ps','-aq','--filter',`label=com.quilons.sentrycode.installation=${installationId}`),'');
   results.push({id,status:'PASS',scannerStatus:r.status,policy:report.policy.decision,findings:r.findings.map(x=>({ruleId:x.ruleId,path:x.location?.path,line:x.location?.line,severity:x.severity,nativeSeverity:x.metadata.nativeSeverity})),evidence:e});
   console.log(`REAL_RUNNER ${id}: PASS`);
  }finally{await rm(root,{recursive:true,force:true});}
 }
 await scenario('clean-configurations',{...fixtures['clean-docker'],...fixtures['clean-k8s'],...fixtures['clean-tf']},{status:'success',policy:'PASS',analyzed:3,failed:0,unsupported:0,unaccounted:0,coverage:true,findings:0});
 const builtin={...fixtures.historical};delete builtin['main.tf'];
 await scenario('known-native-severities',builtin,{status:'success',analyzed:2,failed:0,unsupported:0,unaccounted:0,coverage:true,rules:['docker-least-privilege-user','kubernetes-containers-not-run-as-root']});
 await scenario('historical-custom-severity-unknown',fixtures.historical,{status:'failed',policy:'FAIL',analyzed:3,failed:0,unsupported:0,unaccounted:0,coverage:true,unknown:1,rules:['QUILONS-TF-OPEN-SSH-001','docker-least-privilege-user']});
 await scenario('partial-fail-closed',fixtures.mixed,{status:'failed',policy:'FAIL',analyzed:1,failed:1,unsupported:1,unaccounted:0,coverage:false,findings:0});
 await scenario('unexpected-discovery',fixtures['unaccounted-discovery'],{status:'failed',policy:'FAIL',analyzed:0,failed:0,unsupported:0,unaccounted:1,coverage:false,findings:0});
 await scenario('empty-fail-closed',fixtures.empty,{status:'failed',policy:'FAIL',analyzed:0,failed:0,unsupported:0,unaccounted:0,coverage:false,findings:0});
 console.log(JSON.stringify({status:'PASS',imageDigest:w.imageDigest,results}));
} finally {if(listening)await server.close();await rm(temp,{recursive:true,force:true});}
