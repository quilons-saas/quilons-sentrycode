import { randomUUID } from 'node:crypto';
import { SCHEMA_VERSION, type Finding, type ScannerContext, type ScannerPlugin, type ScannerResult, type Severity } from '../../core/types.js';
import { captureGitleaksInput } from '../../execution/gitleaks-input.js';
import { RunnerClient } from '../../execution/runner-client.js';
import { sha256, type RunnerJobResponseV1, type RunnerInputPayload } from '../../execution/contracts.js';
import { stableId } from '../../utils/hash.js';
import { GOSEC_WORKER } from '../../execution/gosec-worker.js';
export { GOSEC_WORKER };
type Runner = Pick<RunnerClient,'runCapturedProfile'>;
const MAX_REPORT = 16*1024*1024;
const utf8 = new TextDecoder('utf-8',{fatal:true});
function strict(value:unknown,keys:string[],label:string):Record<string,unknown>{
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!keys.includes(k)))throw new Error(`gosec invalid ${label} schema`);
  return value as Record<string,unknown>;
}
function positive(v:unknown):v is number{return typeof v==='number'&&Number.isSafeInteger(v)&&v>0;}
const levels=['LOW','MEDIUM','HIGH'];
export function reconcileGosecReport(raw:unknown,input:RunnerInputPayload,exitCode:number){
  const r=strict(raw,['schemaVersion','tool','toolVersion','binarySha256','coverageState','files','findings','modules'],'report');
  const selected=new Map(input.files.filter(f=>f.path.endsWith('.go')).map(f=>[f.path,f]));
  const modulePaths=input.files.filter(f=>f.path==='go.mod'||f.path.endsWith('/go.mod')).map(f=>f.path);
  const modules=modulePaths.length;
  // Match the exact worker's ancestor-directory module lookup, not just a global module count.
  const hasModule=(path:string)=>modulePaths.some(m=>m==='go.mod'||path.startsWith(m.slice(0,-'go.mod'.length)));
  if(r.schemaVersion!==1||r.tool!=='gosec'||r.toolVersion!==GOSEC_WORKER.toolVersion||r.binarySha256!==GOSEC_WORKER.binarySha256||r.modules!==modules||modules>64||!['complete','partial'].includes(String(r.coverageState))||!Array.isArray(r.files)||!Array.isArray(r.findings)||r.files.length!==selected.size||r.findings.length>10_000||![0,23].includes(exitCode)||(exitCode===23)!==(r.findings.length>0))throw new Error('gosec report identity, module accounting, coverage or exit mismatch');
  const states=new Map<string,string>();let analyzed=0,failed=0,unsupported=0;
  for(const entry of r.files){
    const f=strict(entry,['path','sha256','bytes','state','reason'],'file');
    const expected=typeof f.path==='string'?selected.get(f.path):undefined;
    if(!expected||states.has(expected.path)||f.sha256!==expected.sha256||f.bytes!==expected.size)throw new Error('gosec file accounting mismatch');
    const inModule=hasModule(expected.path);
    if(!inModule&&(f.state!=='unsupported'||f.reason!=='no Go module context'))throw new Error('gosec contradictory coverage state: input has no Go module context');
    if(f.state==='analyzed'&&f.reason===undefined)analyzed++;
    else if(f.state==='failed'&&f.reason==='native analysis incomplete')failed++;
    else if(f.state==='unsupported'&&((inModule&&f.reason==='not selected by fixed Go build context')||(!inModule&&f.reason==='no Go module context')))unsupported++;
    else throw new Error('gosec file coverage state invalid');
    states.set(expected.path,String(f.state));
  }
  // Native analysis may report partial even if every traced file was credited (e.g. module diagnostics).
  const complete=r.coverageState==='complete';
  if(complete&&(!analyzed||!modules||failed||unsupported))throw new Error('gosec contradictory coverage state');
  const findings:{ruleId:string;path:string;line:number;endLine:number;column:number;severity:Severity;confidence:string;cwe:string}[]=[];
  for(const entry of r.findings){
    const f=strict(entry,['ruleId','path','line','endLine','column','severity','confidence','cwe'],'finding');
    if(typeof f.ruleId!=='string'||!/^G[0-9]{3,5}$/.test(f.ruleId)||typeof f.path!=='string'||!positive(f.line)||!positive(f.endLine)||f.endLine<f.line||typeof f.column!=='number'||!Number.isSafeInteger(f.column)||f.column<0||typeof f.severity!=='string'||!levels.includes(f.severity)||typeof f.confidence!=='string'||!levels.includes(f.confidence)||typeof f.cwe!=='string'||!(/^(?:[0-9]{1,6})?$/).test(f.cwe))throw new Error('gosec finding identity invalid');
    const expected=selected.get(f.path);
    if(!expected||!['analyzed','failed'].includes(states.get(f.path)??''))throw new Error('gosec finding outside accounted inputs');
    const content=Buffer.from(expected.contentBase64,'base64');
    if(f.endLine>content.reduce((n,b)=>n+(b===10?1:0),1))throw new Error('gosec finding line outside input');
    findings.push({ruleId:f.ruleId,path:f.path,line:f.line,endLine:f.endLine,column:f.column,severity:f.severity.toLowerCase() as Severity,confidence:f.confidence,cwe:f.cwe});
  }
  return {complete,analyzed,failed,unsupported,modules,findings};
}
/** Opt-in exact worker via the existing managed runner. */
export class GosecScanner implements ScannerPlugin {
  readonly id='gosec';readonly version='1.0.0';
  constructor(private readonly injectedRunner?:Runner){}
  async scan(context:ScannerContext):Promise<ScannerResult>{
    const start=performance.now(),settings=context.config.execution.runner,profileId=settings.profiles[this.id];
    if(!settings.enabled||!profileId)return {scanner:this.id,findings:[],evidence:[],durationMs:Math.round(performance.now()-start),status:'skipped',error:'controlled gosec profile not enabled'};
    if(profileId!==GOSEC_WORKER.profileId||!settings.tenant||!settings.project)throw new Error('gosec requires exact qualified profile and explicit tenant/project scope');
    const runner=this.injectedRunner??(()=>{const token=process.env[settings.tokenEnv];if(!token)throw new Error('gosec runner credential unavailable');return new RunnerClient({endpoint:settings.endpoint,token,tenant:settings.tenant,project:settings.project,timeoutMs:settings.timeoutMs});})();
    // Reuse the already accepted revision-bound regular-file snapshot capture, without history.
    const {input}=await captureGitleaksInput(context,false),runId=`gosec-${randomUUID()}`;
    let response:RunnerJobResponseV1;try{response=await runner.runCapturedProfile({runId,profileId,input:input,...(context.signal?{signal:context.signal}:{})});}catch{throw new Error('gosec governed runner execution failed');}
    if(response.schemaVersion!==1||response.runId!==runId||response.profileId!==profileId||response.scope?.tenant!==settings.tenant||response.scope?.project!==settings.project||response.inputDigest!==input.digest||response.profileVersion!==GOSEC_WORKER.profileVersion||response.profileDigest!==GOSEC_WORKER.profileDigest||response.rulesIdentity!==GOSEC_WORKER.rulesIdentity||response.outcome!=='completed'||response.cleanupConfirmed!==true||response.steps.length!==1||response.artifacts.length!==1)throw new Error('gosec runner scope, profile, input or cleanup mismatch');
    const step=response.steps[0]!,artifact=response.artifacts[0]!;
    if(step.stepId!=='gosec'||step.imageRef!==GOSEC_WORKER.imageRef||step.imageDigest!==GOSEC_WORKER.imageDigest||step.outcome!=='completed'||(step.exitCode!==0&&step.exitCode!==23)||artifact.name!==GOSEC_WORKER.output||typeof artifact.contentBase64!=='string'||artifact.contentBase64.length>Math.ceil(MAX_REPORT/3)*4||artifact.contentBase64.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64))throw new Error('gosec step or artifact identity mismatch');
    const bytes=Buffer.from(artifact.contentBase64,'base64');
    if(bytes.length<2||bytes.length>MAX_REPORT||bytes.length!==artifact.bytes||sha256(bytes)!==artifact.sha256)throw new Error('gosec artifact integrity mismatch');
    let raw:unknown;try{raw=JSON.parse(utf8.decode(bytes));}catch{throw new Error('gosec malformed sanitized JSON');}
    const parsed=reconcileGosecReport(raw,input,step.exitCode);
    context.signal?.throwIfAborted();
    const after=await captureGitleaksInput(context,false);
    if(after.input.digest!==input.digest)throw new Error('gosec input changed during execution');
    const at=context.now().toISOString();
    const findings=[...new Map(parsed.findings.map(f=>{const fingerprint=stableId('fp',JSON.stringify([this.id,f.ruleId,f.path,f.line,f.endLine,f.column]));const finding:Finding={schemaVersion:SCHEMA_VERSION,id:stableId('finding',`${fingerprint}|${at}`),type:'sast',scanner:this.id,ruleId:f.ruleId,title:`gosec: ${f.ruleId}`,description:'Potential Go security issue reported by the controlled gosec ruleset.',severity:f.severity,location:{path:f.path,line:f.line,column:f.column},fingerprint,detectedAt:at,metadata:{endLine:f.endLine,nativeSeverity:f.severity.toUpperCase(),nativeConfidence:f.confidence,cwe:f.cwe,toolVersion:GOSEC_WORKER.toolVersion}};return [fingerprint,finding] as const;})).values()];
    const failure='gosec selected Go input coverage incomplete or empty';
    return {scanner:this.id,findings,durationMs:Math.round(performance.now()-start),status:parsed.complete?'success':'failed',...(!parsed.complete?{error:failure,failure:{category:'coverage' as const,message:failure}}:{}),evidence:[{schemaVersion:SCHEMA_VERSION,id:stableId('evidence',`${this.id}|${runId}|${artifact.sha256}`),type:'sast.scan',scanner:this.id,repository:context.repository.repository,commitSha:context.repository.commitSha,branch:context.repository.branch,generatedAt:at,findingIds:findings.map(f=>f.id),metadata:{tool:'gosec',toolVersion:GOSEC_WORKER.toolVersion,binarySha256:GOSEC_WORKER.binarySha256,bridgeSha256:GOSEC_WORKER.bridgeSha256,profileId,profileVersion:GOSEC_WORKER.profileVersion,profileDigest:GOSEC_WORKER.profileDigest,rulesIdentity:GOSEC_WORKER.rulesIdentity,imageRef:GOSEC_WORKER.imageRef,imageDigest:GOSEC_WORKER.imageDigest,inputDigest:input.digest,resultDigest:artifact.sha256,runId,nativeExitCode:step.exitCode,cleanupConfirmed:true,coverageScope:'selected-full-snapshot-linux-amd64-cgo-disabled-offline',coverageComplete:parsed.complete,analyzedFiles:parsed.analyzed,failedFiles:parsed.failed,unsupportedFiles:parsed.unsupported,modules:parsed.modules}}]};
  }
}
