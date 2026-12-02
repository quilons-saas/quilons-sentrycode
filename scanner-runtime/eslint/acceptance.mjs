// Real managed runner acceptance. Run only in the isolated S02 administrative test container.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdir,mkdtemp,readFile,writeFile,rm,copyFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {RunnerServer} from '../../dist/execution/runner-server.js';
import {DEFAULT_CONFIG} from '../../dist/config/defaults.js';
import {EslintScanner,ESLINT_WORKER as w} from '../../dist/scanners/managed/eslint.js';
import {runScan} from '../../dist/core/engine.js';
const workVolume=process.env.S02_TEST_WORK_VOLUME, profileVolume=process.env.S02_TEST_PROFILE_VOLUME, installationId=process.env.S02_TEST_INSTALLATION;
assert(workVolume&&profileVolume&&installationId&&installationId.startsWith('s02-eslint-test-'));
const git=(root,...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
const docker=(...args)=>execFileSync('docker',args,{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
assert.equal(docker('image','inspect','--format','{{.Id}}',w.imageRef),`sha256:${w.imageDigest}`);
await mkdir('/runner-profiles/eslint',{recursive:true});await copyFile('scanner-runtime/eslint/profile.json','/runner-profiles/eslint/profile.json');
const token=randomUUID();process.env.S02_ESLINT_TEST_TOKEN=token;
const server=new RunnerServer({host:'127.0.0.1',port:0,token,tenant:'s02-test-tenant',project:'s02-test-project',installationId,workRoot:'/runner-work',profilesRoot:'/runner-profiles',workVolumeName:workVolume,profileVolumeName:profileVolume,maxConcurrency:1});
const fixtures=JSON.parse(await readFile('scanner-runtime/eslint/fixtures.json','utf8'));
let listening=false;
const results=[];
try {
 const address=await server.listen();listening=true;
 async function scenario(id,files,expect){
   const root=await mkdtemp(join(tmpdir(),'s02-eslint-e2e-'));
   try{
     git(root,'init');git(root,'config','user.name','Synthetic fixture');git(root,'config','user.email','fixture@example.invalid');git(root,'config','commit.gpgsign','false');git(root,'config','core.autocrlf','false');
     for(const [name,bytes] of Object.entries(files)){const p=join(root,name);await mkdir(dirname(p),{recursive:true});await writeFile(p,bytes);}
     git(root,'add','.');git(root,'commit','-m','synthetic fixture');
     const config=structuredClone(DEFAULT_CONFIG);config.execution.runner={enabled:true,endpoint:`http://127.0.0.1:${address.port}`,tenant:'s02-test-tenant',project:'s02-test-project',tokenEnv:'S02_ESLINT_TEST_TOKEN',timeoutMs:220000,profiles:{eslint:'eslint'}};config.incremental.scannerTimeoutMs=240000;config.policy.requiredScanners=[];config.policy.scannerFailureModes.eslint='ignore';config.vulnerabilities.enabled=false;
     const repository={root,repository:'synthetic-eslint',commitSha:git(root,'rev-parse','HEAD'),branch:'fixture',isDirty:false};
     const report=await runScan({repository,config,scanners:[new EslintScanner()]});
     const r=report.scanners[0];assert.equal(r.status,expect.status,JSON.stringify({error:r.error,failure:r.failure,evidence:r.evidence}));assert.equal(report.policy.decision,expect.policy);
     const e=r.evidence[0]?.metadata;assert(e,'missing governed evidence');assert.equal(e.imageDigest,w.imageDigest);assert.equal(e.imageConfigDigest,w.imageConfigDigest);assert.equal(e.profileDigest,w.profileDigest);assert.equal(e.rulesIdentity,w.rulesIdentity);assert.equal(e.runtimeTarSha256,w.runtimeTarSha256);assert.equal(e.noticeBundleSha256,w.noticeBundleSha256);assert.equal(e.cleanupConfirmed,true);assert.equal(e.analyzedFiles,expect.analyzed);assert.equal(e.failedFiles,expect.failed);assert.equal(e.unsupportedFiles,expect.unsupported);assert.equal(e.coverageComplete,expect.status==='success');
     for(const f of expect.fixtures??[]){const matches=r.findings.filter(x=>x.location?.path===f.path);if(f.clean)assert.equal(matches.length,0,f.id);if(f.rule)assert(matches.some(x=>x.ruleId===f.rule),f.id);}
     assert.equal(docker('ps','-aq','--filter',`label=com.quilons.sentrycode.installation=${installationId}`),'');
     results.push({id,status:'PASS',scannerStatus:r.status,policy:report.policy.decision,findings:r.findings.map(x=>({ruleId:x.ruleId,path:x.location?.path,line:x.location?.line,column:x.location?.column,severity:x.severity})),evidence:e});
     console.log(`REAL_RUNNER ${id}: PASS`);
   } finally {await rm(root,{recursive:true,force:true});}
 }
 // Distinct file paths (two corrected/vulnerable fixtures share directory names, but not paths).
 const valid=fixtures.filter(f=>!f.fatal).map(f=>({...f,path:`fixtures/${f.id}/${f.path}`}));
 const full=Object.fromEntries(valid.map(f=>[f.path,f.text]));full['eslint.config.cjs']="require('node:fs').writeFileSync('/output/CONFIG_EXECUTED','bad');throw Error('must never execute');\n";full['tsconfig.json']='{ invalid json';
 await scenario('qualified-js-ts-full-snapshot',full,{status:'success',policy:'WARN',analyzed:valid.length+1,failed:0,unsupported:0,fixtures:valid});
 const partial={'valid.ts':fixtures.find(f=>f.id==='ts-vulnerable').text,'malformed.js':fixtures.find(f=>f.id==='malformed-js').text,'malformed.ts':fixtures.find(f=>f.id==='malformed-ts').text,'invalid-utf8.js':Buffer.from([255,254])};
 await scenario('partial-coverage-fail-closed',partial,{status:'failed',policy:'FAIL',analyzed:1,failed:2,unsupported:1,fixtures:[{path:'valid.ts',rule:'security/detect-eval-with-expression'}]});
 await scenario('empty-selection-fail-closed',{'README.txt':'no JS or TS source'},{status:'failed',policy:'FAIL',analyzed:0,failed:0,unsupported:0});
 console.log(JSON.stringify({status:'PASS',imageDigest:w.imageDigest,results}));
} finally {if(listening)await server.close();}
