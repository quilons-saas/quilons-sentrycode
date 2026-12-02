import { randomUUID } from 'node:crypto';
import { SCHEMA_VERSION, type Finding, type ScannerContext, type ScannerPlugin, type ScannerResult, type Severity } from '../../core/types.js';
import { captureGitleaksInput } from '../../execution/gitleaks-input.js';
import { RunnerClient } from '../../execution/runner-client.js';
import { sha256, type RunnerJobResponseV1, type RunnerInputPayload } from '../../execution/contracts.js';
import { stableId } from '../../utils/hash.js';
import { BANDIT_WORKER } from '../../execution/bandit-worker.js';
export { BANDIT_WORKER };
type Runner = Pick<RunnerClient,'runCapturedProfile'>;
const MAX_REPORT = 32*1024*1024;
const utf8 = new TextDecoder('utf-8',{fatal:true});
function strict(value:unknown,keys:string[],label:string):Record<string,unknown>{
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!keys.includes(k)))throw new Error(`bandit invalid ${label} schema`);
  return value as Record<string,unknown>;
}
function positive(v:unknown):v is number{return typeof v==='number'&&Number.isSafeInteger(v)&&v>0;}
const levels=['LOW','MEDIUM','HIGH'];
// Python bytes.splitlines() splits CR, LF and CRLF, and excludes a terminal empty line.
function sourceLineCount(content:Buffer):number {
  const lines=content.toString('latin1').split(/\r\n|\r|\n/);
  return Math.max(1,lines.length-(lines.at(-1)===''?1:0));
}
export function reconcileBanditReport(raw:unknown,input:RunnerInputPayload,exitCode:number){
  const r=strict(raw,['schemaVersion','tool','toolVersion','coverageState','files','findings'],'report');
  const selected=new Map(input.files.filter(f=>f.path.endsWith('.py')).map(f=>[f.path,f]));
  if(r.schemaVersion!==1||r.tool!=='bandit'||r.toolVersion!==BANDIT_WORKER.toolVersion||!['complete','partial'].includes(String(r.coverageState))||!Array.isArray(r.files)||!Array.isArray(r.findings)||r.files.length!==selected.size||r.findings.length>100_000||![0,23].includes(exitCode)||(exitCode===23)!==(r.findings.length>0))throw new Error('bandit report identity, coverage or exit mismatch');
  const states=new Map<string,string>();let analyzed=0,failed=0,unsupported=0;
  for(const entry of r.files){
    const f=strict(entry,['path','sha256','bytes','state'],'file');
    const expected=typeof f.path==='string'?selected.get(f.path):undefined;
    if(!expected||states.has(expected.path)||f.sha256!==expected.sha256||f.bytes!==expected.size)throw new Error('bandit file accounting mismatch');
    if(f.state==='analyzed')analyzed++;else if(f.state==='failed')failed++;else if(f.state==='unsupported')unsupported++;else throw new Error('bandit file coverage state invalid');
    states.set(expected.path,String(f.state));
  }
  const complete=r.coverageState==='complete';
  if(complete!==Boolean(analyzed&&analyzed===selected.size&&!failed&&!unsupported))throw new Error('bandit contradictory coverage state');
  const findings:{ruleId:string;path:string;line:number;severity:Severity;confidence:string;cwe?:number}[]=[];
  for(const entry of r.findings){
    const f=strict(entry,['ruleId','path','line','severity','confidence','cwe'],'finding');
    if(typeof f.ruleId!=='string'||!/^B[0-9]{3}$/.test(f.ruleId)||typeof f.path!=='string'||!positive(f.line)||typeof f.severity!=='string'||!levels.includes(f.severity)||typeof f.confidence!=='string'||!levels.includes(f.confidence)||(f.cwe!==undefined&&(!positive(f.cwe)||f.cwe>999999)))throw new Error('bandit finding identity invalid');
    const expected=selected.get(f.path);
    if(!expected||states.get(f.path)!=='analyzed')throw new Error('bandit finding outside accounted inputs');
    if(f.line>sourceLineCount(Buffer.from(expected.contentBase64,'base64')))throw new Error('bandit finding line outside input');
    findings.push({ruleId:f.ruleId,path:f.path,line:f.line,severity:f.severity.toLowerCase() as Severity,confidence:f.confidence,...(f.cwe===undefined?{}:{cwe:f.cwe as number})});
  }
  return {complete,analyzed,failed,unsupported,findings};
}
/** Opt-in exact worker via the existing managed runner. */
export class BanditScanner implements ScannerPlugin {
  readonly id='bandit';readonly version='1.0.0';
  constructor(private readonly injectedRunner?:Runner){}
  async scan(context:ScannerContext):Promise<ScannerResult>{
    const start=performance.now(),settings=context.config.execution.runner,profileId=settings.profiles[this.id];
    if(!settings.enabled||!profileId)return {scanner:this.id,findings:[],evidence:[],durationMs:Math.round(performance.now()-start),status:'skipped',error:'controlled bandit profile not enabled'};
    if(profileId!==BANDIT_WORKER.profileId||!settings.tenant||!settings.project)throw new Error('bandit requires exact qualified profile and explicit tenant/project scope');
    const runner=this.injectedRunner??(()=>{const token=process.env[settings.tokenEnv];if(!token)throw new Error('bandit runner credential unavailable');return new RunnerClient({endpoint:settings.endpoint,token,tenant:settings.tenant,project:settings.project,timeoutMs:settings.timeoutMs});})();
    // Reuse the already accepted revision-bound regular-file snapshot capture, without history.
    const {input}=await captureGitleaksInput(context,false),runId=`bandit-${randomUUID()}`;
    const selected=input.files.filter(f=>f.path.endsWith('.py'));
    if(selected.some(f=>f.size>8*1024*1024)||selected.reduce((n,f)=>n+f.size,0)>128*1024*1024)throw new Error('bandit selected input exceeds worker limits');
    let response:RunnerJobResponseV1;try{response=await runner.runCapturedProfile({runId,profileId,input:input,...(context.signal?{signal:context.signal}:{})});}catch{throw new Error('bandit governed runner execution failed');}
    if(response.schemaVersion!==1||response.runId!==runId||response.profileId!==profileId||response.scope?.tenant!==settings.tenant||response.scope?.project!==settings.project||response.inputDigest!==input.digest||response.profileVersion!==BANDIT_WORKER.profileVersion||response.profileDigest!==BANDIT_WORKER.profileDigest||response.rulesIdentity!==BANDIT_WORKER.rulesIdentity||response.outcome!=='completed'||response.cleanupConfirmed!==true||response.steps.length!==1||response.artifacts.length!==1)throw new Error('bandit runner scope, profile, input or cleanup mismatch');
    const step=response.steps[0]!,artifact=response.artifacts[0]!;
    if(step.stepId!=='bandit'||step.imageRef!==BANDIT_WORKER.imageRef||step.imageDigest!==BANDIT_WORKER.imageDigest||step.outcome!=='completed'||(step.exitCode!==0&&step.exitCode!==23)||artifact.name!==BANDIT_WORKER.output||typeof artifact.contentBase64!=='string'||artifact.contentBase64.length>Math.ceil(MAX_REPORT/3)*4||artifact.contentBase64.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64))throw new Error('bandit step or artifact identity mismatch');
    const bytes=Buffer.from(artifact.contentBase64,'base64');
    if(bytes.length<2||bytes.length>MAX_REPORT||bytes.length!==artifact.bytes||sha256(bytes)!==artifact.sha256)throw new Error('bandit artifact integrity mismatch');
    let raw:unknown;try{raw=JSON.parse(utf8.decode(bytes));}catch{throw new Error('bandit malformed sanitized JSON');}
    const parsed=reconcileBanditReport(raw,input,step.exitCode);
    context.signal?.throwIfAborted();
    const after=await captureGitleaksInput(context,false);
    if(after.input.digest!==input.digest)throw new Error('bandit input changed during execution');
    const at=context.now().toISOString();
    const findings=[...new Map(parsed.findings.map(f=>{const fingerprint=stableId('fp',JSON.stringify([this.id,f.ruleId,f.path,f.line,f.severity,f.confidence,f.cwe??null]));const finding:Finding={schemaVersion:SCHEMA_VERSION,id:stableId('finding',`${fingerprint}|${at}`),type:'sast',scanner:this.id,ruleId:f.ruleId,title:`bandit: ${f.ruleId}`,description:'Potential Python security issue reported by the controlled bandit ruleset.',severity:f.severity,location:{path:f.path,line:f.line},fingerprint,detectedAt:at,metadata:{nativeSeverity:f.severity.toUpperCase(),nativeConfidence:f.confidence,...(f.cwe===undefined?{}:{cwe:String(f.cwe)}),toolVersion:BANDIT_WORKER.toolVersion}};return [fingerprint,finding] as const;})).values()];
    const failure='bandit selected Python input coverage incomplete or empty';
    return {scanner:this.id,findings,durationMs:Math.round(performance.now()-start),status:parsed.complete?'success':'failed',...(!parsed.complete?{error:failure,failure:{category:'coverage' as const,message:failure}}:{}),evidence:[{schemaVersion:SCHEMA_VERSION,id:stableId('evidence',`${this.id}|${runId}|${artifact.sha256}`),type:'sast.scan',scanner:this.id,repository:context.repository.repository,commitSha:context.repository.commitSha,branch:context.repository.branch,generatedAt:at,findingIds:findings.map(f=>f.id),metadata:{tool:'bandit',toolVersion:BANDIT_WORKER.toolVersion,pythonVersion:BANDIT_WORKER.pythonVersion,wheelLockSha256:BANDIT_WORKER.wheelLockSha256,inventorySha256:BANDIT_WORKER.inventorySha256,bridgeSha256:BANDIT_WORKER.bridgeSha256,profileId,profileVersion:BANDIT_WORKER.profileVersion,profileDigest:BANDIT_WORKER.profileDigest,rulesIdentity:BANDIT_WORKER.rulesIdentity,imageRef:BANDIT_WORKER.imageRef,imageDigest:BANDIT_WORKER.imageDigest,inputDigest:input.digest,resultDigest:artifact.sha256,runId,nativeExitCode:step.exitCode,cleanupConfirmed:true,coverageScope:'selected-py-full-snapshot-linux-amd64-offline',coverageComplete:parsed.complete,analyzedFiles:parsed.analyzed,failedFiles:parsed.failed,unsupportedFiles:parsed.unsupported}}]};
  }
}
