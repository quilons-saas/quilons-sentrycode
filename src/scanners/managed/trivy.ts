import { randomUUID } from 'node:crypto';
import { trivyInputWithoutClangDatabases } from '../../execution/clang-input.js';
import { SCHEMA_VERSION, type Finding, type ScannerContext, type ScannerPlugin, type ScannerResult, type Severity } from '../../core/types.js';
import { captureGitleaksInput } from '../../execution/gitleaks-input.js';
import { RunnerClient } from '../../execution/runner-client.js';
import { sha256, type RunnerJobResponseV1, type RunnerInputPayload } from '../../execution/contracts.js';
import { stableId } from '../../utils/hash.js';
import { TRIVY_WORKER, TRIVY_RULE_SEVERITIES } from '../../execution/trivy-worker.js';
export { TRIVY_WORKER };
const MAX_REPORT = 16 * 1024 * 1024;
const utf8 = new TextDecoder('utf-8', { fatal: true });
type Runner = Pick<RunnerClient,'runCapturedProfile'>;
type Kind = 'Dockerfile'|'Kubernetes'|'Terraform';
type State = 'analyzed'|'failed'|'unsupported'|'unaccounted';
const kinds = new Set<string>(['Dockerfile','Kubernetes','Terraform']);
const states = new Set<string>(['analyzed','failed','unsupported','unaccounted']);
const rulePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$/;
const key = (scanner:string,path:string) => `${scanner}\0${path}`;
export function trivyInputKind(path:string):Kind|undefined {
  const base=path.split('/').at(-1)!.toLowerCase();
  if(base.endsWith('.tf')||base.endsWith('.tf.json'))return 'Terraform';
  if(/^(?:dockerfile|containerfile)(?:\.|$)/.test(base)||/\.(?:dockerfile|containerfile)$/.test(base))return 'Dockerfile';
  if(/\.(?:yaml|yml|json)$/.test(base))return 'Kubernetes';
  return undefined;
}
function strict(value:unknown,keys:string[],label:string):Record<string,unknown>{
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length!==keys.length||Object.keys(value).some(k=>!keys.includes(k)))throw new Error(`trivy invalid ${label} schema`);
  return value as Record<string,unknown>;
}
function integer(x:unknown,max=100000):x is number{return typeof x==='number'&&Number.isSafeInteger(x)&&x>=0&&x<=max;}
type Accounting={path:string;sha256:string;bytes:number;scanner:Kind;state:State;parsedObjects:number;evaluatedObjects:number};
type NativeFinding={ruleId:string;path:string;scanner:Kind;startLine:number;endLine:number;ruleVersion:string;severity:Severity;severityKnown:boolean};
/** The native scanner's own accounting is necessary, but never substitutes for the submitted input inventory. */
export function reconcileTrivyReport(raw:unknown,input:RunnerInputPayload,exitCode:number){
  const r=strict(raw,['schemaVersion','tool','toolVersion','binarySha256','complete','files','findings'],'report');
  if(r.schemaVersion!==1||r.tool!=='trivy'||r.toolVersion!==TRIVY_WORKER.toolVersion||r.binarySha256!==TRIVY_WORKER.binarySha256||typeof r.complete!=='boolean'||!Array.isArray(r.files)||!Array.isArray(r.findings)||r.files.length>30000||r.findings.length>10000||![0,23].includes(exitCode)||(exitCode===23)!==(r.findings.length>0))throw new Error('trivy report identity or exit mismatch');
  const all=new Map(input.files.map(f=>[f.path,f]));
  const selected=new Set(input.files.flatMap(f=>{const s=trivyInputKind(f.path);return s?[key(s,f.path)]:[];}));
  const accounting=new Map<string,Accounting>();
  for(const entry of r.files){
    const f=strict(entry,['path','sha256','bytes','scanner','state','parsedObjects','evaluatedObjects'],'input');
    const expected=typeof f.path==='string'?all.get(f.path):undefined;
    if(!expected||typeof f.scanner!=='string'||!kinds.has(f.scanner)||typeof f.state!=='string'||!states.has(f.state)||f.sha256!==expected.sha256||f.bytes!==expected.size||!integer(f.parsedObjects)||!integer(f.evaluatedObjects)||f.evaluatedObjects>f.parsedObjects)throw new Error('trivy input identity or accounting mismatch');
    const k=key(f.scanner,expected.path);
    if(accounting.has(k)||(!selected.has(k)&&f.state!=='unaccounted'))throw new Error('trivy duplicate or unexpected input accounting');
    if(f.state==='analyzed'&&(!f.parsedObjects||f.evaluatedObjects!==f.parsedObjects))throw new Error('trivy analyzed input has incomplete evaluation');
    if(f.state==='analyzed'){try{utf8.decode(Buffer.from(expected.contentBase64,'base64'));}catch{throw new Error('trivy invalid UTF-8 reported as analyzed');}}
    accounting.set(k,{path:expected.path,sha256:expected.sha256,bytes:expected.size,scanner:f.scanner as Kind,state:f.state as State,parsedObjects:f.parsedObjects,evaluatedObjects:f.evaluatedObjects});
  }
  if([...selected].some(k=>!accounting.has(k)))throw new Error('trivy omitted selected input');
  const files=[...accounting.values()];
  // Count each actual file only once even if another scanner also discovered it.
  const rank:Record<State,number>={analyzed:0,unsupported:1,unaccounted:2,failed:3};
  const fileStates=new Map<string,State>();
  for(const f of files){const previous=fileStates.get(f.path);if(!previous||rank[f.state]>rank[previous])fileStates.set(f.path,f.state);}
  const count=(s:State)=>[...fileStates.values()].filter(x=>x===s).length;
  const analyzed=count('analyzed'),failed=count('failed'),unsupported=count('unsupported'),unaccounted=count('unaccounted');
  const complete=Boolean(analyzed&&analyzed===fileStates.size);
  if(r.complete!==complete)throw new Error('trivy contradictory coverage state');
  const findings:NativeFinding[]=[];
  for(const entry of r.findings){
    const f=strict(entry,['ruleId','path','scanner','startLine','endLine','ruleVersion'],'finding');
    if(typeof f.ruleId!=='string'||!rulePattern.test(f.ruleId)||typeof f.path!=='string'||typeof f.scanner!=='string'||!kinds.has(f.scanner)||!integer(f.startLine,16000000)||!integer(f.endLine,16000000)||(!f.startLine)!==(!f.endLine)||f.endLine<f.startLine||typeof f.ruleVersion!=='string')throw new Error('trivy invalid finding identity');
    const state=accounting.get(key(f.scanner,f.path));const source=all.get(f.path);
    if(!state||!source)throw new Error('trivy finding outside accounted inputs');
    if(f.endLine>Buffer.from(source.contentBase64,'base64').reduce((n,b)=>n+(b===10?1:0),1))throw new Error('trivy finding line outside input');
    if(f.scanner==='Terraform'?(f.ruleId!=='QUILONS-TF-OPEN-SSH-001'||f.ruleVersion!=='1.0.0'):f.ruleVersion!=='')throw new Error('trivy unexpected native rule version');
    // Exact embedded native metadata is exported by the original registry. Unknown is never claimed to be a native informational severity.
    const native= f.scanner==='Terraform'?undefined:TRIVY_RULE_SEVERITIES[f.ruleId];
    findings.push({ruleId:f.ruleId,path:f.path,scanner:f.scanner as Kind,startLine:f.startLine,endLine:f.endLine,ruleVersion:f.ruleVersion,severity:native??'info',severityKnown:native!==undefined});
  }
  return {complete,analyzed,failed,unsupported,unaccounted,files,findings,unknownSeverity:findings.filter(f=>!f.severityKnown).length};
}
/** Opt-in controlled configuration inspection through the existing authenticated managed runner. */
export class TrivyScanner implements ScannerPlugin {
  readonly id='trivy';readonly version='1.0.0';
  constructor(private readonly injectedRunner?:Runner){}
  async scan(context:ScannerContext):Promise<ScannerResult>{
    const start=performance.now(),settings=context.config.execution.runner,profileId=settings.profiles[this.id];
    if(!settings.enabled||!profileId)return {scanner:this.id,findings:[],evidence:[],durationMs:Math.round(performance.now()-start),status:'skipped',error:'controlled trivy profile not enabled'};
    if(profileId!==TRIVY_WORKER.profileId||!settings.tenant||!settings.project)throw new Error('trivy requires exact qualified profile and explicit tenant/project scope');
    const runner=this.injectedRunner??(()=>{const token=process.env[settings.tokenEnv];if(!token)throw new Error('trivy runner credential unavailable');return new RunnerClient({endpoint:settings.endpoint,token,tenant:settings.tenant,project:settings.project,timeoutMs:settings.timeoutMs});})();
    const {input:snapshot}=await captureGitleaksInput(context,false),runId=`trivy-${randomUUID()}`;
    const {input,excluded}=trivyInputWithoutClangDatabases(snapshot,Boolean(settings.profiles.clang));
    let response:RunnerJobResponseV1;try{response=await runner.runCapturedProfile({runId,profileId,input,...(context.signal?{signal:context.signal}:{})});}catch{throw new Error('trivy governed runner execution failed');}
    if(response.schemaVersion!==1||response.runId!==runId||response.profileId!==profileId||response.scope?.tenant!==settings.tenant||response.scope?.project!==settings.project||response.inputDigest!==input.digest||response.profileVersion!==TRIVY_WORKER.profileVersion||response.profileDigest!==TRIVY_WORKER.profileDigest||response.rulesIdentity!==TRIVY_WORKER.rulesIdentity||response.outcome!=='completed'||response.cleanupConfirmed!==true||response.steps.length!==1||response.artifacts.length!==1)throw new Error('trivy runner scope, profile, input or cleanup mismatch');
    const step=response.steps[0]!,artifact=response.artifacts[0]!;
    if(step.stepId!=='trivy'||step.imageRef!==TRIVY_WORKER.imageRef||step.imageDigest!==TRIVY_WORKER.imageDigest||step.outcome!=='completed'||(step.exitCode!==0&&step.exitCode!==23)||artifact.name!==TRIVY_WORKER.output||typeof artifact.contentBase64!=='string'||artifact.contentBase64.length>Math.ceil(MAX_REPORT/3)*4||artifact.contentBase64.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64))throw new Error('trivy step or artifact identity mismatch');
    const bytes=Buffer.from(artifact.contentBase64,'base64');
    if(bytes.length<2||bytes.length>MAX_REPORT||bytes.length!==artifact.bytes||sha256(bytes)!==artifact.sha256)throw new Error('trivy artifact integrity mismatch');
    let raw:unknown;try{raw=JSON.parse(utf8.decode(bytes));}catch{throw new Error('trivy malformed sanitized JSON');}
    const parsed=reconcileTrivyReport(raw,input,step.exitCode);
    context.signal?.throwIfAborted();if((await captureGitleaksInput(context,false)).input.digest!==snapshot.digest)throw new Error('trivy input changed during execution');
    const at=context.now().toISOString();
    const occurrences=new Map<string,number>();
    const findings=parsed.findings.map(f=>{
      const origin=JSON.stringify([this.id,f.scanner,f.ruleId,f.path,f.startLine,f.endLine]);
      const occurrence=(occurrences.get(origin)??0)+1;occurrences.set(origin,occurrence);
      const fingerprint=stableId('fp',JSON.stringify([origin,occurrence]));
      const finding:Finding={schemaVersion:SCHEMA_VERSION,id:stableId('finding',`${fingerprint}|${at}`),type:'sast',scanner:this.id,ruleId:f.ruleId,title:`Trivy: ${f.ruleId}${f.severityKnown?'':' (severity unknown)'}`,description:'Configuration security finding reported by the controlled Trivy ruleset.',severity:f.severity,location:{path:f.path,...(f.startLine?{line:f.startLine}:{})},fingerprint,detectedAt:at,metadata:{nativeScanner:f.scanner,nativeSeverity:f.severityKnown?f.severity.toUpperCase():'unknown',severityKnown:f.severityKnown,severityMapping:'trivy-embedded-registry-v1',ruleVersion:f.ruleVersion,nativeOccurrence:occurrence,endLine:f.endLine||null,toolVersion:TRIVY_WORKER.toolVersion}};
      return finding;
    });
    const success=parsed.complete&&!parsed.unknownSeverity;
    const failure=parsed.unknownSeverity?'trivy coverage incomplete or finding severity unresolved':'trivy selected configuration input coverage incomplete or empty';
    return {scanner:this.id,findings,durationMs:Math.round(performance.now()-start),status:success?'success':'failed',...(!success?{error:failure,failure:{category:'coverage' as const,message:failure}}:{}),evidence:[{schemaVersion:SCHEMA_VERSION,id:stableId('evidence',`${this.id}|${runId}|${artifact.sha256}`),type:'sast.scan',scanner:this.id,repository:context.repository.repository,commitSha:context.repository.commitSha,branch:context.repository.branch,generatedAt:at,findingIds:findings.map(f=>f.id),metadata:{tool:'trivy',toolVersion:TRIVY_WORKER.toolVersion,binarySha256:TRIVY_WORKER.binarySha256,bridgeSha256:TRIVY_WORKER.bridgeSha256,ruleSeveritySha256:TRIVY_WORKER.ruleSeveritySha256,noticeBundleSha256:TRIVY_WORKER.noticeBundleSha256,profileId,profileVersion:TRIVY_WORKER.profileVersion,profileDigest:TRIVY_WORKER.profileDigest,rulesIdentity:TRIVY_WORKER.rulesIdentity,imageRef:TRIVY_WORKER.imageRef,imageDigest:TRIVY_WORKER.imageDigest,imageConfigDigest:TRIVY_WORKER.imageConfigDigest,inputDigest:input.digest,...(excluded.length?{snapshotDigest:snapshot.digest,nonApplicableCompilationDatabases:JSON.stringify(excluded)}:{}),resultDigest:artifact.sha256,runId,nativeExitCode:step.exitCode,cleanupConfirmed:true,coverageScope:'selected-configuration-full-snapshot-static-offline',coverageComplete:parsed.complete,assessmentComplete:success,analyzedFiles:parsed.analyzed,failedFiles:parsed.failed,unsupportedFiles:parsed.unsupported,unaccountedFiles:parsed.unaccounted,unknownSeverityFindings:parsed.unknownSeverity,inputAccounting:JSON.stringify(parsed.files)}}]};
  }
}
