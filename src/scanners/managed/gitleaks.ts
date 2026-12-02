import { randomUUID } from 'node:crypto';
import { SCHEMA_VERSION, type Finding, type ScannerContext, type ScannerPlugin, type ScannerResult } from '../../core/types.js';
import { captureGitleaksInput, HISTORY_PREFIX, type GitleaksInput } from '../../execution/gitleaks-input.js';
import { RunnerClient } from '../../execution/runner-client.js';
import { sha256, type RunnerJobResponseV1 } from '../../execution/contracts.js';
import { stableId } from '../../utils/hash.js';

// Exact S02 FIX2 image under controlled integration qualification, not a release authorization.
export const GITLEAKS_WORKER = Object.freeze({
  imageDigest: 'f03f8e2b72e94789882f8b79bc78911078a2a7cdaf90615597fe15418d157501',
  imageRef: 'quilons-controlled-gitleaks@sha256:f03f8e2b72e94789882f8b79bc78911078a2a7cdaf90615597fe15418d157501',
  profileId: 'gitleaks',
  profileVersion: 's02-controlled-gitleaks-8.29.0-go-manifest-r1',
  profileDigest: '5838fefd6453eb1cb4898c9d64e921fb39dedd1d59aa6508b080425dd9345e27',
  binarySha256: 'be676942e19ad6a411f6f555c23ab9017762ccb6c690af5f58f2c0fce12f1827',
  rulesSha256: '24e00d862e9ea2c60e76fe30a77920bfaabab25a82da9512181b9f0a7d8f9a6a',
  bridgeSha256: '500191a2351ab4bb794a4bc895f7b0bcf50a3b9dd7ce9709d5c497fa2ab3b826',
  toolVersion: 'v8.29.0-quilons-a15-fix5',
  rulesIdentity: 'sha256:24e00d862e9ea2c60e76fe30a77920bfaabab25a82da9512181b9f0a7d8f9a6a',
  output: 'gitleaks-report.json'
});
type Runner = Pick<RunnerClient,'runCapturedProfile'>;
const MAX_REPORT = 16*1024*1024;
const utf8 = new TextDecoder('utf-8',{fatal:true});
function strict(value:unknown,keys:string[],label:string):Record<string,unknown>{
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!keys.includes(k)))throw new Error(`Gitleaks invalid ${label} schema`);
  return value as Record<string,unknown>;
}
function positive(v:unknown):v is number{return typeof v==='number'&&Number.isSafeInteger(v)&&v>0;}
export function reconcileGitleaksReport(raw:unknown,capture:GitleaksInput,exitCode:number){
  const r=strict(raw,['schemaVersion','tool','toolVersion','binarySha256','rulesSha256','coverageState','files','findings'],'report');
  if(r.schemaVersion!==1||r.tool!=='gitleaks'||r.toolVersion!==GITLEAKS_WORKER.toolVersion||r.binarySha256!==GITLEAKS_WORKER.binarySha256||r.rulesSha256!==GITLEAKS_WORKER.rulesSha256||!['complete','partial'].includes(String(r.coverageState))||!Array.isArray(r.files)||!Array.isArray(r.findings)||r.files.length!==capture.input.files.length||r.findings.length>10_000||![0,23].includes(exitCode)||(exitCode===23)!==(r.findings.length>0))throw new Error('Gitleaks report identity, coverage or exit mismatch');
  const input=new Map(capture.input.files.map(f=>[f.path,f]));
  const states=new Map<string,string>();let analyzed=0,partial=0,unsupported=0;
  const incompleteInputs:{path:string;sha256:string;bytes:number;state:string;reason:string}[]=[];
  for(const entry of r.files){
    const f=strict(entry,['path','sha256','bytes','state','reason'],'file');
    const expected=typeof f.path==='string'?input.get(f.path):undefined;
    if(!expected||states.has(expected.path)||f.sha256!==expected.sha256||f.bytes!==expected.size)throw new Error('Gitleaks file accounting mismatch');
    if(f.state==='analyzed'&&f.reason===undefined)analyzed++;
    else if(f.state==='partial'&&f.reason==='native-byte-coverage-incomplete')partial++;
    else if(f.state==='unsupported'&&['non-utf8-or-binary','line-size-bound'].includes(String(f.reason)))unsupported++;
    else throw new Error('Gitleaks file coverage state invalid');
    states.set(expected.path,String(f.state));
    if(f.state!=='analyzed')incompleteInputs.push({path:expected.path,sha256:expected.sha256,bytes:expected.size,state:String(f.state),reason:String(f.reason)});
  }
  const complete=analyzed>0&&partial===0&&unsupported===0;
  if((r.coverageState==='complete')!==complete)throw new Error('Gitleaks contradictory coverage state');
  const findings: {ruleId:string;path:string;startLine:number;endLine:number;commit?:string}[]=[];
  for(const entry of r.findings){
    const f=strict(entry,['ruleId','path','startLine','endLine','commit'],'finding');
    if(typeof f.ruleId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(f.ruleId)||typeof f.path!=='string'||!positive(f.startLine)||!positive(f.endLine)||f.endLine<f.startLine||(f.commit!==undefined&&(typeof f.commit!=='string'||!(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/).test(f.commit))))throw new Error('Gitleaks finding identity invalid');
    const bound=f.commit?`${HISTORY_PREFIX}${f.commit}/${f.path}`:f.path;
    const expected=input.get(bound);
    if(!expected||(!f.commit&&bound.startsWith(HISTORY_PREFIX))||!['analyzed','partial'].includes(states.get(bound)??''))throw new Error('Gitleaks finding is outside accounted inputs');
    const content=Buffer.from(expected.contentBase64,'base64');
    if(f.endLine>content.reduce((n,b)=>n+(b===10?1:0),1))throw new Error('Gitleaks finding line outside input');
    findings.push({ruleId:f.ruleId,path:f.path,startLine:f.startLine,endLine:f.endLine,...(typeof f.commit==='string'?{commit:f.commit}:{})});
  }
  return {complete,analyzed,partial,unsupported,findings,incompleteInputs};
}

/** Opt-in profiles use the existing runner config map; no new config schema or host executable. */
export class GitleaksScanner implements ScannerPlugin {
  readonly id: 'gitleaks'|'gitleaks-history';
  readonly version='1.0.0';
  constructor(private readonly history=false,private readonly injectedRunner?:Runner){this.id=history?'gitleaks-history':'gitleaks';}
  async scan(context:ScannerContext):Promise<ScannerResult>{
    const start=performance.now(),settings=context.config.execution.runner,profileId=settings.profiles[this.id];
    if(!settings.enabled||!profileId)return {scanner:this.id,findings:[],evidence:[],durationMs:Math.round(performance.now()-start),status:'skipped',error:'controlled Gitleaks profile not enabled'};
    if(profileId!==GITLEAKS_WORKER.profileId||!settings.tenant||!settings.project)throw new Error('Gitleaks requires the exact qualified profile and explicit tenant/project scope');
    const runner=this.injectedRunner??(()=>{const token=process.env[settings.tokenEnv];if(!token)throw new Error('Gitleaks runner credential unavailable');return new RunnerClient({endpoint:settings.endpoint,token,tenant:settings.tenant,project:settings.project,timeoutMs:settings.timeoutMs});})();
    const capture=await captureGitleaksInput(context,this.history),runId=`${this.id}-${randomUUID()}`;
    let response:RunnerJobResponseV1;try{response=await runner.runCapturedProfile({runId,profileId,input:capture.input,...(context.signal?{signal:context.signal}:{})});}catch{throw new Error('Gitleaks governed runner execution failed');}
    if(response.schemaVersion!==1||response.runId!==runId||response.profileId!==profileId||response.scope?.tenant!==settings.tenant||response.scope?.project!==settings.project||response.inputDigest!==capture.input.digest||response.profileVersion!==GITLEAKS_WORKER.profileVersion||response.profileDigest!==GITLEAKS_WORKER.profileDigest||response.rulesIdentity!==GITLEAKS_WORKER.rulesIdentity||response.outcome!=='completed'||response.cleanupConfirmed!==true||response.steps.length!==1||response.artifacts.length!==1)throw new Error('Gitleaks runner scope, profile, input or cleanup mismatch');
    const step=response.steps[0]!,artifact=response.artifacts[0]!;
    if(step.stepId!=='gitleaks'||step.imageRef!==GITLEAKS_WORKER.imageRef||step.imageDigest!==GITLEAKS_WORKER.imageDigest||step.outcome!=='completed'||(step.exitCode!==0&&step.exitCode!==23)||artifact.name!==GITLEAKS_WORKER.output||typeof artifact.contentBase64!=='string'||artifact.contentBase64.length>Math.ceil(MAX_REPORT/3)*4||artifact.contentBase64.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64))throw new Error('Gitleaks step or artifact identity mismatch');
    const bytes=Buffer.from(artifact.contentBase64,'base64');
    if(bytes.length<2||bytes.length>MAX_REPORT||bytes.length!==artifact.bytes||sha256(bytes)!==artifact.sha256)throw new Error('Gitleaks artifact integrity mismatch');
    let raw:unknown;try{raw=JSON.parse(utf8.decode(bytes));}catch{throw new Error('Gitleaks malformed sanitized JSON');}
    const parsed=reconcileGitleaksReport(raw,capture,step.exitCode);
    context.signal?.throwIfAborted();
    const after=await captureGitleaksInput(context,this.history);
    if(after.input.digest!==capture.input.digest||after.historyCommits!==capture.historyCommits||after.historyMoreAvailable!==capture.historyMoreAvailable)throw new Error('Gitleaks input changed during execution');
    const at=context.now().toISOString();
    const findings=[...new Map(parsed.findings.map(f=>{const fingerprint=stableId('fp',JSON.stringify([this.id,f.ruleId,f.path,f.startLine,f.endLine,f.commit??'snapshot']));const finding:Finding={schemaVersion:SCHEMA_VERSION,id:stableId('finding',`${fingerprint}|${at}`),type:'secret',scanner:this.id,ruleId:f.ruleId,title:`Gitleaks: ${f.ruleId}`,description:'Potential credential identified by the controlled Gitleaks ruleset. Secret values are not retained.',severity:'high',location:{path:f.path,line:f.startLine},fingerprint,remediation:'Remove the credential, rotate or revoke it if real, and use an approved secret store.',detectedAt:at,metadata:{endLine:f.endLine,historyCommit:f.commit??null,redacted:true,toolVersion:GITLEAKS_WORKER.toolVersion}};return [fingerprint,finding] as const;})).values()];
    const failure='Gitleaks selected input coverage incomplete or empty';
    return {scanner:this.id,findings,durationMs:Math.round(performance.now()-start),...(!parsed.complete?{status:'failed' as const,error:failure,failure:{category:'coverage' as const,message:failure}}:{}),evidence:[{schemaVersion:SCHEMA_VERSION,id:stableId('evidence',`${this.id}|${runId}|${artifact.sha256}`),type:'secret.scan',scanner:this.id,repository:context.repository.repository,commitSha:context.repository.commitSha,branch:context.repository.branch,generatedAt:at,findingIds:findings.map(f=>f.id),metadata:{tool:'gitleaks',toolVersion:GITLEAKS_WORKER.toolVersion,binarySha256:GITLEAKS_WORKER.binarySha256,rulesSha256:GITLEAKS_WORKER.rulesSha256,rulesIdentity:GITLEAKS_WORKER.rulesIdentity,bridgeSha256:GITLEAKS_WORKER.bridgeSha256,profileId,profileVersion:GITLEAKS_WORKER.profileVersion,profileDigest:GITLEAKS_WORKER.profileDigest,imageRef:GITLEAKS_WORKER.imageRef,imageDigest:GITLEAKS_WORKER.imageDigest,inputDigest:capture.input.digest,resultDigest:artifact.sha256,runId,nativeExitCode:step.exitCode,cleanupConfirmed:true,coverageScope:this.history?'selected-snapshot-and-configured-history':'selected-regular-working-tree',coverageComplete:parsed.complete,analyzedFiles:parsed.analyzed,partialFiles:parsed.partial,unsupportedFiles:parsed.unsupported,incompleteInputAccounting:JSON.stringify(parsed.incompleteInputs),historyCommitLimit:this.history?context.config.secrets.historyMaxCommits:0,historicalFiles:capture.input.files.filter(f=>f.path.startsWith(HISTORY_PREFIX)).length,historyCommits:capture.historyCommits,historyMoreAvailable:capture.historyMoreAvailable,findingsCount:findings.length,qualification:'controlled-integration-only'}}]};
  }
}
