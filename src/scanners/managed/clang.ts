import { randomUUID } from 'node:crypto';
import { SCHEMA_VERSION, type Finding, type ScannerContext, type ScannerPlugin, type ScannerResult } from '../../core/types.js';
import { captureGitleaksInput } from '../../execution/gitleaks-input.js';
import { RunnerClient } from '../../execution/runner-client.js';
import { sha256, type RunnerJobResponseV1, type RunnerInputPayload } from '../../execution/contracts.js';
import { stableId } from '../../utils/hash.js';
import { CLANG_WORKER } from '../../execution/clang-worker.js';
import { clangInputKind } from '../../execution/clang-input.js';
export { CLANG_WORKER, clangInputKind };
const MAX_REPORT=16*1024*1024;
const utf8=new TextDecoder('utf-8',{fatal:true});
type Runner=Pick<RunnerClient,'runCapturedProfile'>;
function strict(v:unknown,keys:string[],optional:string[]=[]):Record<string,unknown>{
 if(!v||typeof v!=='object'||Array.isArray(v)||keys.some(k=>!Object.hasOwn(v,k))||Object.keys(v).some(k=>!keys.includes(k)&&!optional.includes(k)))throw Error('clang invalid report schema');
 return v as Record<string,unknown>;
}
function integer(x:unknown,max=16000000):x is number{return typeof x==='number'&&Number.isSafeInteger(x)&&x>=0&&x<=max;}
type State='analyzed'|'included'|'failed'|'unsupported';
type Accounting={path:string;sha256:string;bytes:number;state:State;contexts:number;reason?:string};
type NativeFinding={ruleId:string;path:string;line:number;column:number;translationUnit:string;diagnosticType:string};
const severityMapping = new Map<string,{severity:Finding['severity'];cwe:string;category:string}>([
 [JSON.stringify(["core.NullDereference","null-dereference"]),{"severity": "medium", "cwe": "CWE-476", "category": "Logic error"}],
 [JSON.stringify(["core.DivideZero","divide-by-zero"]),{"severity": "medium", "cwe": "CWE-369", "category": "Logic error"}],
 [JSON.stringify(["unix.Malloc","use-after-free"]),{"severity": "high", "cwe": "CWE-416", "category": "Memory error"}],
 [JSON.stringify(["unix.Malloc","double-free"]),{"severity": "high", "cwe": "CWE-415", "category": "Memory error"}],
 [JSON.stringify(["unix.Malloc","memory-leak"]),{"severity": "medium", "cwe": "CWE-401", "category": "Memory error"}],
 [JSON.stringify(["cplusplus.NewDelete","use-after-free"]),{"severity": "high", "cwe": "CWE-416", "category": "Memory error"}],
 [JSON.stringify(["cplusplus.NewDelete","double-free"]),{"severity": "high", "cwe": "CWE-415", "category": "Memory error"}],
 [JSON.stringify(["core.StackAddressEscape","stack-address-escape"]),{"severity": "high", "cwe": "CWE-562", "category": "Logic error"}],
 [JSON.stringify(["core.uninitialized.Branch","uninitialized-branch"]),{"severity": "medium", "cwe": "CWE-457", "category": "Logic error"}],
 [JSON.stringify(["security.insecureAPI.gets","unbounded-input"]),{"severity": "critical", "cwe": "CWE-120", "category": "Security"}],
 [JSON.stringify(["security.insecureAPI.strcpy","unbounded-string-copy"]),{"severity": "high", "cwe": "CWE-120", "category": "Security"}],
 [JSON.stringify(["security.insecureAPI.DeprecatedOrUnsafeBufferHandling","unbounded-formatted-output"]),{"severity": "high", "cwe": "CWE-120", "category": "Security"}],
]);

export function reconcileClangReport(raw:unknown,input:RunnerInputPayload,exitCode:number){
 const r=strict(raw,['schemaVersion','tool','toolVersion','binarySha256','complete','files','findings','contextIssues']);
 const selected=new Map(input.files.filter(f=>clangInputKind(f.path)).map(f=>[f.path,f]));
 if(r.schemaVersion!==1||r.tool!=='clang'||r.toolVersion!==CLANG_WORKER.toolVersion||r.binarySha256!==CLANG_WORKER.binarySha256||typeof r.complete!=='boolean'||!Array.isArray(r.files)||r.files.length!==selected.size||r.files.length>10000||!Array.isArray(r.findings)||r.findings.length>10000||!Array.isArray(r.contextIssues)||r.contextIssues.length>10000||r.contextIssues.some(x=>typeof x!=='string'||!['missing or oversized compilation database','invalid compilation database','unmapped compilation database entry','compilation entry outside applicable snapshot'].includes(x))||![0,23].includes(exitCode)||(exitCode===23)!==(r.findings.length>0))throw Error('clang identity, inventory or exit mismatch');
 const files=new Map<string,Accounting>();
 for(const row of r.files){
  const f=strict(row,['path','sha256','bytes','state','contexts'],['reason']);
  const expected=typeof f.path==='string'?selected.get(f.path):undefined;
  if(!expected||files.has(expected.path)||f.sha256!==expected.sha256||f.bytes!==expected.size||!integer(f.contexts,100000)||typeof f.state!=='string'||!['analyzed','included','failed','unsupported'].includes(f.state))throw Error('clang input accounting mismatch');
  const state=f.state as State,kind=clangInputKind(expected.path);
  if(state==='analyzed'||state==='included'){
   if(!f.contexts||(state==='analyzed')!==(kind==='tu')||f.reason!==undefined)throw Error('clang invalid complete input accounting');
  }else if(typeof f.reason!=='string'||!['missing supported compilation context','unsupported compilation context','native analyzer or context failed'].includes(f.reason))throw Error('clang invalid incomplete input accounting');
  files.set(expected.path,{path:expected.path,sha256:expected.sha256,bytes:expected.size,state,contexts:f.contexts,...(typeof f.reason==='string'?{reason:f.reason}:{})});
 }
 const rows=[...files.values()],count=(s:State)=>rows.filter(f=>f.state===s).length;
 const analyzed=count('analyzed'),included=count('included'),failed=count('failed'),unsupported=count('unsupported');
 const complete=rows.length>0&&analyzed>0&&analyzed+included===rows.length&&r.contextIssues.length===0;
 if(complete!==r.complete)throw Error('clang contradictory coverage');
 const findings:NativeFinding[]=[];
 for(const row of r.findings){
  const f=strict(row,['ruleId','path','line','column','translationUnit'],['diagnosticType']);
  if(f.diagnosticType!==undefined&&(typeof f.diagnosticType!=='string'||!/^[a-z][a-z-]{0,63}$/.test(f.diagnosticType)))throw Error('clang invalid diagnostic subtype');
  const source=typeof f.path==='string'?selected.get(f.path):undefined;
  const tu=typeof f.translationUnit==='string'?files.get(f.translationUnit):undefined;
  if(!source||!tu||clangInputKind(tu.path)!=='tu'||typeof f.ruleId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$/.test(f.ruleId)||!integer(f.line)||!f.line||!integer(f.column)||!f.column)throw Error('clang finding identity mismatch');
  const lines=Buffer.from(source.contentBase64,'base64').toString('utf8').split('\n');
  if(f.line>lines.length||f.column>Buffer.byteLength(lines[f.line-1]!)+1)throw Error('clang finding outside submitted input');
  findings.push({ruleId:f.ruleId,path:source.path,line:f.line,column:f.column,translationUnit:tu.path,diagnosticType:typeof f.diagnosticType==='string'?f.diagnosticType:'unknown'});
 }
 return {complete,analyzed,included,failed,unsupported,files:rows,findings,contextIssues:r.contextIssues as string[]};
}
/** Opt-in controlled C/C++ inspection through the existing authenticated managed runner. */
export class ClangScanner implements ScannerPlugin {
  readonly id='clang';readonly version='1.0.0';
  constructor(private readonly injectedRunner?:Runner){}
  async scan(context:ScannerContext):Promise<ScannerResult>{
    const start=performance.now(),settings=context.config.execution.runner,profileId=settings.profiles[this.id];
    if(!settings.enabled||!profileId)return {scanner:this.id,findings:[],evidence:[],durationMs:Math.round(performance.now()-start),status:'skipped',error:'controlled clang profile not enabled'};
    if(profileId!==CLANG_WORKER.profileId||!settings.tenant||!settings.project)throw new Error('clang requires exact qualified profile and explicit tenant/project scope');
    const runner=this.injectedRunner??(()=>{const token=process.env[settings.tokenEnv];if(!token)throw new Error('clang runner credential unavailable');return new RunnerClient({endpoint:settings.endpoint,token,tenant:settings.tenant,project:settings.project,timeoutMs:settings.timeoutMs});})();
    const {input}=await captureGitleaksInput(context,false),runId=`clang-${randomUUID()}`;
    let response:RunnerJobResponseV1;try{response=await runner.runCapturedProfile({runId,profileId,input,...(context.signal?{signal:context.signal}:{})});}catch{throw new Error('clang governed runner execution failed');}
    if(response.schemaVersion!==1||response.runId!==runId||response.profileId!==profileId||response.scope?.tenant!==settings.tenant||response.scope?.project!==settings.project||response.inputDigest!==input.digest||response.profileVersion!==CLANG_WORKER.profileVersion||response.profileDigest!==CLANG_WORKER.profileDigest||response.rulesIdentity!==CLANG_WORKER.rulesIdentity||response.outcome!=='completed'||response.cleanupConfirmed!==true||response.steps.length!==1||response.artifacts.length!==1)throw new Error('clang runner scope, profile, input or cleanup mismatch');
    const step=response.steps[0]!,artifact=response.artifacts[0]!;
    if(step.stepId!=='clang'||step.imageRef!==CLANG_WORKER.imageRef||step.imageDigest!==CLANG_WORKER.imageDigest||step.outcome!=='completed'||(step.exitCode!==0&&step.exitCode!==23)||artifact.name!==CLANG_WORKER.output||typeof artifact.contentBase64!=='string'||artifact.contentBase64.length>Math.ceil(MAX_REPORT/3)*4||artifact.contentBase64.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64))throw new Error('clang step or artifact identity mismatch');
    const bytes=Buffer.from(artifact.contentBase64,'base64');
    if(bytes.length<2||bytes.length>MAX_REPORT||bytes.length!==artifact.bytes||sha256(bytes)!==artifact.sha256)throw new Error('clang artifact integrity mismatch');
    let raw:unknown;try{raw=JSON.parse(utf8.decode(bytes));}catch{throw new Error('clang malformed sanitized JSON');}
    const parsed=reconcileClangReport(raw,input,step.exitCode);
    context.signal?.throwIfAborted();if((await captureGitleaksInput(context,false)).input.digest!==input.digest)throw new Error('clang input changed during execution');
    const at=context.now().toISOString();
    const occurrences=new Map<string,number>();
    const findings=parsed.findings.map(f=>{
      const mapped=severityMapping.get(JSON.stringify([f.ruleId,f.diagnosticType]));
      const origin=JSON.stringify([this.id,f.ruleId,f.path,f.line,f.column,f.translationUnit]);
      const occurrence=(occurrences.get(origin)??0)+1;occurrences.set(origin,occurrence);
      const fingerprint=stableId('fp',JSON.stringify([origin,occurrence]));
      const finding:Finding={schemaVersion:SCHEMA_VERSION,id:stableId('finding',`${fingerprint}|${at}`),type:'sast',scanner:this.id,ruleId:f.ruleId,title:`Clang: ${f.ruleId}${mapped?' ('+f.diagnosticType+')':' (severity unknown)'}`,description:'Finding reported by the controlled Clang Static Analyzer; severity is a QUILONS diagnostic mapping, not native severity or proof of exploitability.',severity:mapped?.severity??'info',location:{path:f.path,line:f.line,column:f.column},fingerprint,detectedAt:at,metadata:{nativeSeverity:'unknown',severityKnown:!!mapped,severityMapping:'quilons-clang-diagnostic-v1',diagnosticType:mapped?f.diagnosticType:'unknown',...(mapped?{cwe:mapped.cwe,nativeCategory:mapped.category}:{}),translationUnit:f.translationUnit,nativeOccurrence:occurrence,toolVersion:CLANG_WORKER.toolVersion}};
      return finding;
    });
    const unknownSeverity=findings.filter(f=>f.metadata?.severityKnown!==true).length;
    const success=parsed.complete&&unknownSeverity===0;
    const failure=!parsed.complete?'clang selected C/C++ inspection coverage incomplete or empty':'clang native finding severity unresolved';
    return {scanner:this.id,findings,durationMs:Math.round(performance.now()-start),status:success?'success':'failed',...(!success?{error:failure,failure:{category:'coverage' as const,message:failure}}:{}),evidence:[{schemaVersion:SCHEMA_VERSION,id:stableId('evidence',`${this.id}|${runId}|${artifact.sha256}`),type:'sast.scan',scanner:this.id,repository:context.repository.repository,commitSha:context.repository.commitSha,branch:context.repository.branch,generatedAt:at,findingIds:findings.map(f=>f.id),metadata:{tool:'clang',toolVersion:CLANG_WORKER.toolVersion,binarySha256:CLANG_WORKER.binarySha256,bridgeSha256:CLANG_WORKER.bridgeSha256,profileId,profileVersion:CLANG_WORKER.profileVersion,profileDigest:CLANG_WORKER.profileDigest,rulesIdentity:CLANG_WORKER.rulesIdentity,imageRef:CLANG_WORKER.imageRef,imageDigest:CLANG_WORKER.imageDigest,imageConfigDigest:CLANG_WORKER.imageConfigDigest,inputDigest:input.digest,resultDigest:artifact.sha256,runId,nativeExitCode:step.exitCode,cleanupConfirmed:true,coverageScope:'selected-c-cpp-full-snapshot-static-offline',coverageComplete:parsed.complete,assessmentComplete:success,analyzedFiles:parsed.analyzed,includedHeaderFiles:parsed.included,failedFiles:parsed.failed,unsupportedFiles:parsed.unsupported,unaccountedFiles:0,unknownSeverityFindings:unknownSeverity,inputAccounting:JSON.stringify(parsed.files),contextIssues:JSON.stringify(parsed.contextIssues)}}]};
  }
}
