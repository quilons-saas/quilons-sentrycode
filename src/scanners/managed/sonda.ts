import {randomUUID} from 'node:crypto';
import {SCHEMA_VERSION,type Finding,type ScannerContext,type ScannerPlugin,type ScannerResult,type Severity} from '../../core/types.js';
import {captureGitleaksInput} from '../../execution/gitleaks-input.js';
import {RunnerClient} from '../../execution/runner-client.js';
import {sha256,type RunnerInputPayload} from '../../execution/contracts.js';
import {stableId} from '../../utils/hash.js';
import {SONDA_WORKER} from '../../execution/sonda-worker.js';
export {SONDA_WORKER};
export const sondaInputKind=(path:string):'java'|'csharp'|undefined=>/\.java$/i.test(path)?'java':/\.cs$/i.test(path)?'csharp':undefined;
const MAX=16*1024*1024;
const severityMap:Record<string,Severity>={blocker:'critical',critical:'high',major:'medium',minor:'low',info:'info'};
type Runner=Pick<RunnerClient,'runCapturedProfile'>;
function obj(x:unknown):Record<string,unknown>{if(!x||typeof x!=='object'||Array.isArray(x))throw Error('sonda invalid report object');return x as Record<string,unknown>;}
function text(x:unknown,max=2048):string{if(typeof x!=='string'||!x.length||x.length>max||/[\x00-\x1f\x7f]/.test(x))throw Error('sonda invalid report text');return x;}
function arr(x:unknown,max:number):unknown[]{if(!Array.isArray(x)||x.length>max)throw Error('sonda invalid report array');return x;}
function pos(x:unknown):number{if(typeof x!=='number'||!Number.isSafeInteger(x)||x<1||x>16_777_216)throw Error('sonda invalid location');return x;}
export function reconcileSondaReport(raw:unknown,input:RunnerInputPayload){
 const r=obj(raw);if(r.tool!=='sonda'||r.version!==SONDA_WORKER.toolVersion||r.report_version!==1)throw Error('sonda native report identity mismatch');
 const all=new Map(input.files.map(f=>[f.path,f]));if(all.size!==input.files.length)throw Error('sonda duplicate input');
 const selected=input.files.filter(f=>sondaInputKind(f.path));const reported=new Set<string>();
 for(const row of arr(r.files,10000)){const f=obj(row),path=text(f.path,4096),original=all.get(path);if(!original||reported.has(path)||f.sha256!==original.sha256)throw Error('sonda input accounting mismatch');const kind=sondaInputKind(path);if(kind&&f.language!==kind)throw Error('sonda file language mismatch');reported.add(path);}
 const warnings=arr(r.warnings,10000).map(w=>text(w,8192));
 const activeRules=arr(r.active_rules,10000).map(x=>text(x,256));if(!activeRules.length||new Set(activeRules).size!==activeRules.length||sha256(JSON.stringify([...activeRules].sort()))!==SONDA_WORKER.activeRulesSha256)throw Error('sonda invalid active rules');
 const rules=obj(r.rule_settings);if(arr(rules.disabled,10000).length||arr(rules.enabled,10000).length||Object.keys(obj(rules.severity)).length)throw Error('sonda non-default rule settings');
 const ruleSet=new Set(activeRules);
 const locations=new Map<string,string[]>();
 function loc(path:string,v:Record<string,unknown>){const f=all.get(path);if(!f)throw Error('sonda foreign location');let lines=locations.get(path);if(!lines){lines=Buffer.from(f.contentBase64,'base64').toString('utf8').split('\n');locations.set(path,lines);}const line=pos(v.line),column=pos(v.column),endLine=pos(v.end_line),endColumn=pos(v.end_column);if(line>lines.length||endLine>lines.length||endLine<line||(endLine===line&&endColumn<column)||column>Buffer.byteLength(lines[line-1]!)+1||endColumn>Buffer.byteLength(lines[endLine-1]!)+1)throw Error('sonda location outside submitted input');return {path,line,column,endLine,endColumn};}
 const issues=[];let otherIssues=0;const native=arr(r.issues,100000);
 for(const row of native){const f=obj(row),path=text(f.path,4096),rule=text(f.rule,256),category=text(f.category,32),nativeSeverity=text(f.severity,32);if(!reported.has(path)||!ruleSet.has(rule)||!['bug','vulnerability','code_smell'].includes(category)||!Object.hasOwn(severityMap,nativeSeverity))throw Error('sonda invalid native issue');
  if(category!=='vulnerability'||!sondaInputKind(path)){otherIssues++;continue;}
  const location=loc(path,f),message=text(f.message),nativeFingerprint=text(f.fingerprint,64);if(!/^[a-f0-9]{32}$/.test(nativeFingerprint))throw Error('sonda invalid native fingerprint');
  const flow=(f.flow===undefined?[]:arr(f.flow,256)).map(x=>{const s=obj(x);return {...loc(s.path===undefined?path:text(s.path,4096),s),message:text(s.message)};});
  issues.push({rule,nativeSeverity,severity:severityMap[nativeSeverity]!,message,nativeFingerprint,location,flow});
 }
 const missing=selected.filter(f=>!reported.has(f.path)).map(f=>f.path);
 // Hash presence is not proof of completion; every warning is conservatively incomplete.
 const complete=selected.length>0&&missing.length===0&&warnings.length===0;
 return {issues,otherIssues,complete,warnings,missing,selected:selected.length,reportedSelected:selected.length-missing.length,nativeIssues:native.length,activeRuleCount:activeRules.length};
}
const knownProjectWarnings=new Set(["project analysis incomplete: C# ancestor traversal limit reached", "project analysis incomplete: C# interface traversal limit reached", "project analysis incomplete: C++ ancestor traversal limit reached (64)", "project analysis incomplete: Java execution-context script byte limit reached", "project analysis incomplete: Java execution-context script count limit reached", "project analysis incomplete: Java script alternative target limit reached (16)", "project analysis incomplete: Java script model input size or encoding unsupported", "project analysis incomplete: Java script model interpreter unsupported", "project analysis incomplete: Java script model line limit reached (512)", "project analysis incomplete: Java script model statement or control flow unsupported", "project analysis incomplete: Java script resolved target limit reached (32)", "project analysis incomplete: Java script source missing or ambiguous for resolved target", "project analysis incomplete: Java script target helper unresolved or ambiguous", "project analysis incomplete: Java script target resolution depth or output limit reached", "project analysis incomplete: Java subtype traversal limit reached (16)", "project analysis incomplete: Java superclass traversal limit reached (16)", "project analysis incomplete: PHP lineage limit reached (16)", "project analysis incomplete: cross-file taint fact could not be decoded", "project analysis incomplete: cross-file taint hop limit reached (4)"]);
function safeWarning(w:string,input:RunnerInputPayload):string{if(knownProjectWarnings.has(w))return w;const path=input.files.find(f=>w.startsWith(f.path+':'));const reason=w.includes('per-file timeout')?'per-file timeout':w.includes('skipped')?'file skipped':w.includes('incomplete')?'analysis incomplete':'scanner warning (details omitted)';return path?`${path.path}: ${reason}`:reason;}
export class SondaScanner implements ScannerPlugin{
 readonly id='sonda';readonly version='1.0.0';constructor(private readonly injectedRunner?:Runner){}
 async scan(context:ScannerContext):Promise<ScannerResult>{
  const start=performance.now(),settings=context.config.execution.runner,profileId=settings.profiles.sonda;
  if(!settings.enabled||!profileId)return {scanner:this.id,findings:[],evidence:[],durationMs:0,status:'skipped',error:'controlled sonda profile not enabled'};
  if(profileId!==SONDA_WORKER.profileId||!settings.tenant||!settings.project)throw Error('sonda requires exact qualified profile and explicit tenant/project scope');
  const runner=this.injectedRunner??(()=>{const token=process.env[settings.tokenEnv];if(!token)throw Error('sonda runner credential unavailable');return new RunnerClient({endpoint:settings.endpoint,token,tenant:settings.tenant,project:settings.project,timeoutMs:settings.timeoutMs});})();
  const {input}=await captureGitleaksInput(context,false),runId=`sonda-${randomUUID()}`;
  const response=await runner.runCapturedProfile({runId,profileId,input,...(context.signal?{signal:context.signal}:{})});
  if(response.schemaVersion!==1||response.runId!==runId||response.profileId!==profileId||response.scope?.tenant!==settings.tenant||response.scope?.project!==settings.project||response.inputDigest!==input.digest||response.profileVersion!==SONDA_WORKER.profileVersion||response.profileDigest!==SONDA_WORKER.profileDigest||response.rulesIdentity!==SONDA_WORKER.rulesIdentity||response.outcome!=='completed'||response.cleanupConfirmed!==true||response.steps.length!==1||response.artifacts.length!==1)throw Error('sonda runner scope, profile, input or cleanup mismatch');
  const step=response.steps[0]!,artifact=response.artifacts[0]!;
  if(step.stepId!=='sonda'||step.imageRef!==SONDA_WORKER.imageRef||step.imageDigest!==SONDA_WORKER.imageDigest||step.outcome!=='completed'||step.exitCode!==0||artifact.name!==SONDA_WORKER.output||typeof artifact.contentBase64!=='string'||artifact.contentBase64.length>Math.ceil(MAX/3)*4||artifact.contentBase64.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64))throw Error('sonda step or artifact identity mismatch');
  const bytes=Buffer.from(artifact.contentBase64,'base64');if(bytes.length<2||bytes.length>MAX||bytes.length!==artifact.bytes||sha256(bytes)!==artifact.sha256)throw Error('sonda artifact integrity mismatch');
  const parsed=reconcileSondaReport(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)),input);
  context.signal?.throwIfAborted();if((await captureGitleaksInput(context,false)).input.digest!==input.digest)throw Error('sonda input changed during execution');
  const at=context.now().toISOString(),occurrences=new Map<string,number>();
  const findings:Finding[]=parsed.issues.map(f=>{const key=JSON.stringify([f.rule,f.location.path,f.nativeFingerprint]);const n=(occurrences.get(key)??0)+1;occurrences.set(key,n);const fingerprint=stableId('fp',JSON.stringify([this.id,key,n]));return {schemaVersion:SCHEMA_VERSION,id:stableId('finding',`${fingerprint}|${at}`),type:'sast',scanner:this.id,ruleId:f.rule,title:`Sonda: ${f.rule}`,description:'Security finding reported by the controlled Sonda analyzer.',severity:f.severity,location:{path:f.location.path,line:f.location.line,column:f.location.column},fingerprint,detectedAt:at,metadata:{nativeSeverity:f.nativeSeverity,nativeCategory:'vulnerability',nativeFingerprint:f.nativeFingerprint,toolVersion:SONDA_WORKER.toolVersion,severityMapping:'sonda-native-ordinal-v1',taintTrace:JSON.stringify(f.flow.map(({message:_,...location},index)=>({...location,message:index===0?'Source':index===f.flow.length-1?'Sink':'Propagation'}))),taintTraceSteps:f.flow.length,endLine:f.location.endLine,endColumn:f.location.endColumn}};});
  const failure='sonda selected Java/C# coverage incomplete or empty';
  return {scanner:this.id,findings,durationMs:Math.round(performance.now()-start),status:parsed.complete?'success':'failed',...(!parsed.complete?{error:failure,failure:{category:'coverage' as const,message:failure}}:{}),evidence:[{schemaVersion:SCHEMA_VERSION,id:stableId('evidence',`${this.id}|${runId}|${artifact.sha256}`),type:'sast.scan',scanner:this.id,repository:context.repository.repository,commitSha:context.repository.commitSha,branch:context.repository.branch,generatedAt:at,findingIds:findings.map(f=>f.id),metadata:{tool:'sonda',toolVersion:SONDA_WORKER.toolVersion,binarySha256:SONDA_WORKER.binarySha256,profileId,profileVersion:SONDA_WORKER.profileVersion,profileDigest:SONDA_WORKER.profileDigest,rulesIdentity:SONDA_WORKER.rulesIdentity,imageRef:SONDA_WORKER.imageRef,imageDigest:SONDA_WORKER.imageDigest,imageConfigDigest:SONDA_WORKER.imageConfigDigest,activeRulesSha256:SONDA_WORKER.activeRulesSha256,noticeBundleSha256:SONDA_WORKER.noticeBundleSha256,inputDigest:input.digest,resultDigest:artifact.sha256,runId,cleanupConfirmed:true,coverageScope:'selected-java-csharp-security-full-snapshot-static-offline',coverageComplete:parsed.complete,selectedFiles:parsed.selected,reportedSelectedFiles:parsed.reportedSelected,unaccountedFiles:parsed.missing.length,missingPaths:JSON.stringify(parsed.missing),analysisWarnings:JSON.stringify(parsed.warnings.map(w=>safeWarning(w,input))),warningCount:parsed.warnings.length,nativeIssueCount:parsed.nativeIssues,issuesOutsideQualifiedScope:parsed.otherIssues,activeRuleCount:parsed.activeRuleCount}}]};
 }
}
