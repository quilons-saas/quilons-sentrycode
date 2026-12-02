import { randomUUID } from 'node:crypto';
import { SCHEMA_VERSION, type Finding, type ScannerContext, type ScannerPlugin, type ScannerResult } from '../../core/types.js';
import { captureGitleaksInput } from '../../execution/gitleaks-input.js';
import { RunnerClient } from '../../execution/runner-client.js';
import { sha256, type RunnerJobResponseV1, type RunnerInputPayload } from '../../execution/contracts.js';
import { stableId } from '../../utils/hash.js';
import { ESLINT_WORKER } from '../../execution/eslint-worker.js';
export { ESLINT_WORKER };
const MAX_REPORT = 32 * 1024 * 1024;
const utf8 = new TextDecoder('utf-8', { fatal: true });
const rules = new Set<string>(ESLINT_WORKER.rules);
const selectedPath = (path: string) => /\.(?:js|mjs|cjs|jsx|ts|tsx|mts|cts)$/.test(path);
type Runner = Pick<RunnerClient, 'runCapturedProfile'>;
type NormalizedFinding = { ruleId: string; path: string; line: number; column: number; severity: 'warning' };
function strict(value: unknown, keys: string[], label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== keys.length || Object.keys(value).some(k => !keys.includes(k))) throw new Error(`eslint invalid ${label} schema`);
  return value as Record<string, unknown>;
}
function positive(v: unknown): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v > 0; }
/** Independently reconcile each selected regular file and normalized finding against the submitted input. */
export function reconcileEslintReport(raw: unknown, input: RunnerInputPayload, exitCode: number) {
  const r = strict(raw, ['schemaVersion', 'tool', 'toolVersion', 'coverageState', 'files', 'findings'], 'report');
  const selected = new Map(input.files.filter(f => selectedPath(f.path)).map(f => [f.path, f]));
  if (r.schemaVersion !== 1 || r.tool !== 'eslint' || r.toolVersion !== ESLINT_WORKER.toolVersion || !['complete','partial'].includes(String(r.coverageState)) || !Array.isArray(r.files) || !Array.isArray(r.findings) || r.files.length !== selected.size || r.findings.length > 100000 || ![0,23].includes(exitCode) || (exitCode === 23) !== (r.findings.length > 0)) throw new Error('eslint report identity, coverage or exit mismatch');
  const states = new Map<string,string>();
  const lines = new Map<string,string[]>();
  let analyzed=0, failed=0, unsupported=0;
  for (const entry of r.files) {
    const f = strict(entry, ['path','sha256','bytes','state'], 'file');
    const expected = typeof f.path === 'string' ? selected.get(f.path) : undefined;
    if (!expected || states.has(expected.path) || f.sha256 !== expected.sha256 || f.bytes !== expected.size) throw new Error('eslint file accounting mismatch');
    if (f.state === 'analyzed') {
      let text: string;
      try { text = utf8.decode(Buffer.from(expected.contentBase64,'base64')); } catch { throw new Error('eslint invalid UTF-8 reported as analyzed'); }
      lines.set(expected.path, text.split(/\r\n|\r|\n|\u2028|\u2029/));
      analyzed++;
    } else if (f.state === 'failed') failed++;
    else if (f.state === 'unsupported') unsupported++;
    else throw new Error('eslint invalid file coverage state');
    states.set(expected.path, String(f.state));
  }
  const complete = r.coverageState === 'complete';
  if (complete !== Boolean(analyzed && analyzed === selected.size && !failed && !unsupported)) throw new Error('eslint contradictory coverage state');
  const findings: NormalizedFinding[] = [];
  for (const entry of r.findings) {
    const f = strict(entry, ['ruleId','path','line','column','severity'], 'finding');
    if (typeof f.ruleId !== 'string' || !rules.has(f.ruleId) || typeof f.path !== 'string' || !positive(f.line) || !positive(f.column) || f.severity !== 'warning') throw new Error('eslint finding identity invalid');
    const sourceLines = lines.get(f.path);
    if (!sourceLines || states.get(f.path) !== 'analyzed') throw new Error('eslint finding outside accounted inputs');
    if (f.line > sourceLines.length || f.column > (sourceLines[f.line-1]?.length ?? -1) + 1) throw new Error('eslint finding location outside input');
    findings.push({ruleId:f.ruleId,path:f.path,line:f.line,column:f.column,severity:'warning'});
  }
  return { complete, analyzed, failed, unsupported, findings };
}
/** Optional controlled JS/TS security analysis through the existing authenticated managed runner. */
export class EslintScanner implements ScannerPlugin {
  readonly id = 'eslint'; readonly version = '1.0.0';
  constructor(private readonly injectedRunner?: Runner) {}
  async scan(context: ScannerContext): Promise<ScannerResult> {
    const start = performance.now(), settings = context.config.execution.runner, profileId = settings.profiles[this.id];
    if (!settings.enabled || !profileId) return { scanner:this.id,findings:[],evidence:[],durationMs:Math.round(performance.now()-start),status:'skipped',error:'controlled eslint profile not enabled' };
    if (profileId !== ESLINT_WORKER.profileId || !settings.tenant || !settings.project) throw new Error('eslint requires exact qualified profile and explicit tenant/project scope');
    const runner = this.injectedRunner ?? (() => { const token = process.env[settings.tokenEnv]; if (!token) throw new Error('eslint runner credential unavailable'); return new RunnerClient({endpoint:settings.endpoint,token,tenant:settings.tenant,project:settings.project,timeoutMs:settings.timeoutMs}); })();
    const {input} = await captureGitleaksInput(context,false), runId=`eslint-${randomUUID()}`;
    const selected = input.files.filter(f=>selectedPath(f.path));
    if (selected.some(f=>f.size>8*1024*1024) || selected.reduce((n,f)=>n+f.size,0)>128*1024*1024) throw new Error('eslint selected input exceeds worker limits');
    let response: RunnerJobResponseV1;
    try { response = await runner.runCapturedProfile({runId,profileId,input,...(context.signal?{signal:context.signal}:{})}); } catch { throw new Error('eslint governed runner execution failed'); }
    if (response.schemaVersion!==1 || response.runId!==runId || response.profileId!==profileId || response.scope?.tenant!==settings.tenant || response.scope?.project!==settings.project || response.inputDigest!==input.digest || response.profileVersion!==ESLINT_WORKER.profileVersion || response.profileDigest!==ESLINT_WORKER.profileDigest || response.rulesIdentity!==ESLINT_WORKER.rulesIdentity || response.outcome!=='completed' || response.cleanupConfirmed!==true || response.steps.length!==1 || response.artifacts.length!==1) throw new Error('eslint runner scope, profile, input or cleanup mismatch');
    const step=response.steps[0]!, artifact=response.artifacts[0]!;
    if(step.stepId!=='eslint'||step.imageRef!==ESLINT_WORKER.imageRef||step.imageDigest!==ESLINT_WORKER.imageDigest||step.outcome!=='completed'||(step.exitCode!==0&&step.exitCode!==23)||artifact.name!==ESLINT_WORKER.output||typeof artifact.contentBase64!=='string'||artifact.contentBase64.length>Math.ceil(MAX_REPORT/3)*4||artifact.contentBase64.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64))throw new Error('eslint step or artifact identity mismatch');
    const bytes=Buffer.from(artifact.contentBase64,'base64');
    if(bytes.length<2||bytes.length>MAX_REPORT||bytes.length!==artifact.bytes||sha256(bytes)!==artifact.sha256)throw new Error('eslint artifact integrity mismatch');
    let raw: unknown; try{raw=JSON.parse(utf8.decode(bytes));}catch{throw new Error('eslint malformed sanitized JSON');}
    const parsed=reconcileEslintReport(raw,input,step.exitCode);
    context.signal?.throwIfAborted();
    const after=await captureGitleaksInput(context,false);
    if(after.input.digest!==input.digest)throw new Error('eslint input changed during execution');
    const at=context.now().toISOString();
    const findings=[...new Map(parsed.findings.map(f=>{
      const fingerprint=stableId('fp',JSON.stringify([this.id,f.ruleId,f.path,f.line,f.column]));
      const finding:Finding={schemaVersion:SCHEMA_VERSION,id:stableId('finding',`${fingerprint}|${at}`),type:'sast',scanner:this.id,ruleId:f.ruleId,title:`eslint: ${f.ruleId}`,description:'Potential JavaScript or TypeScript security issue reported by the controlled ESLint security ruleset.',severity:'medium',location:{path:f.path,line:f.line,column:f.column},fingerprint,detectedAt:at,metadata:{nativeSeverity:'warning',toolVersion:ESLINT_WORKER.toolVersion}};
      return [fingerprint,finding] as const;
    })).values()];
    const failure='eslint selected JS/TS input coverage incomplete or empty';
    return {scanner:this.id,findings,durationMs:Math.round(performance.now()-start),status:parsed.complete?'success':'failed',...(!parsed.complete?{error:failure,failure:{category:'coverage' as const,message:failure}}:{}),evidence:[{schemaVersion:SCHEMA_VERSION,id:stableId('evidence',`${this.id}|${runId}|${artifact.sha256}`),type:'sast.scan',scanner:this.id,repository:context.repository.repository,commitSha:context.repository.commitSha,branch:context.repository.branch,generatedAt:at,findingIds:findings.map(f=>f.id),metadata:{tool:'eslint',toolVersion:ESLINT_WORKER.toolVersion,nodeVersion:ESLINT_WORKER.nodeVersion,pluginVersion:ESLINT_WORKER.pluginVersion,parserVersion:ESLINT_WORKER.parserVersion,typescriptVersion:ESLINT_WORKER.typescriptVersion,runtimeTarSha256:ESLINT_WORKER.runtimeTarSha256,bridgeSha256:ESLINT_WORKER.bridgeSha256,noticeBundleSha256:ESLINT_WORKER.noticeBundleSha256,profileId,profileVersion:ESLINT_WORKER.profileVersion,profileDigest:ESLINT_WORKER.profileDigest,rulesIdentity:ESLINT_WORKER.rulesIdentity,imageRef:ESLINT_WORKER.imageRef,imageDigest:ESLINT_WORKER.imageDigest,imageConfigDigest:ESLINT_WORKER.imageConfigDigest,inputDigest:input.digest,resultDigest:artifact.sha256,runId,nativeExitCode:step.exitCode,cleanupConfirmed:true,coverageScope:'selected-js-ts-full-snapshot-syntax-only-offline',coverageComplete:parsed.complete,analyzedFiles:parsed.analyzed,failedFiles:parsed.failed,unsupportedFiles:parsed.unsupported}}]};
  }
}
