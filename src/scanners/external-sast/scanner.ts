import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { lstat, mkdtemp, open, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { SCHEMA_VERSION, type Finding, type ScannerContext, type ScannerPlugin, type ScannerResult, type Severity } from '../../core/types.js';
import { sha256 } from '../../execution/contracts.js';
import { snapshotRepository } from '../../execution/snapshot.js';
import { stableId } from '../../utils/hash.js';

const MAX_REPORT_BYTES = 32 * 1024 * 1024;
const MAX_PROCESS_OUTPUT_BYTES = 4 * 1024 * 1024;
const OUTPUT_TOKEN = '{sarifFile}';

function severity(level: unknown, score: unknown): Severity {
  if (!['error', 'warning', 'note', 'none'].includes(String(level))) throw new Error('External SAST SARIF unsupported or missing severity');
  if (score !== undefined) {
    const value = typeof score === 'number' || (typeof score === 'string' && score.trim()) ? Number(score) : NaN;
    if (!Number.isFinite(value) || value < 0 || value > 10) throw new Error('External SAST SARIF invalid securitySeverity');
    return value >= 9 ? 'critical' : value >= 7 ? 'high' : value >= 4 ? 'medium' : value > 0 ? 'low' : 'info';
  }
  if (level === 'error') return 'high';
  if (level === 'warning') return 'medium';
  if (level === 'note') return 'low';
  if (level === 'none') return 'info';
  throw new Error('External SAST SARIF unsupported or missing severity');
}

function record(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`External SAST SARIF invalid ${label}`);
  return value as Record<string, unknown>;
}

function relativeLocation(value: unknown): string {
  if (typeof value !== 'string' || !value) throw new Error('External SAST SARIF missing location URI');
  const path = decodeURIComponent(value);
  if (/[\\:\x00-\x1f\x7f?#%]/.test(path) || path.startsWith('/') || path.split('/').some(part => !part || part === '.' || part === '..')) {
    throw new Error('External SAST SARIF unsafe location URI');
  }
  return path;
}

async function runCommand(root: string, command: string, args: string[], timeoutMs: number, signal?: AbortSignal): Promise<void> {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2_147_483_647) throw new Error('External SAST invalid timeout');
  signal?.throwIfAborted();
  await new Promise<void>((done, reject) => {
    const child = spawn(command, args, { cwd: root, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], shell: false, detached: process.platform !== 'win32' });
    let totalOutput = 0;
    let failure: Error | undefined;
    let settled = false;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    let termination: Promise<void> | undefined;
    function finish(error?: Error): void {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      signal?.removeEventListener('abort', abort);
      if (error) reject(error); else done();
    }
    function terminate(): Promise<void> {
      const pid = child.pid;
      if (!pid) return Promise.resolve();
      if (process.platform !== 'win32') {
        try { process.kill(-pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch { /* failure remains visible */ } }
        return Promise.resolve();
      }
      return new Promise<void>(resolveKill => {
        // Use the OS process-tree termination facility, not a shell command.
        const executable = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'taskkill.exe');
        const killer = spawn(executable, ['/PID', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore', shell: false });
        let completed = false;
        const complete = () => {
          if (completed) return;
          completed = true;
          clearTimeout(killerTimer);
          try { child.kill('SIGKILL'); } catch { /* failure remains visible */ }
          resolveKill();
        };
        const killerTimer = setTimeout(() => { try { killer.kill(); } catch { /* best effort */ } complete(); }, 5000);
        killer.once('error', complete);
        killer.once('close', complete);
      });
    }
    function stop(error: Error): void {
      if (settled || failure) return;
      failure = error;
      termination = terminate();
      // Do not wait indefinitely for inherited child pipes after a cancellation.
      killTimer = setTimeout(() => {
        child.stdout.destroy(); child.stderr.destroy(); child.unref();
        void termination?.then(() => finish(error));
      }, 6000);
    }
    function abort(): void { stop(new Error('External SAST command cancelled')); }
    function drain(chunk: Buffer): void {
      totalOutput += chunk.length;
      if (totalOutput > MAX_PROCESS_OUTPUT_BYTES) stop(new Error('External SAST command exceeded output limit'));
    }
    const timer = setTimeout(() => stop(new Error(`External SAST command timed out after ${timeoutMs}ms`)), timeoutMs);
    child.stdout.on('data', drain);
    child.stderr.on('data', drain);
    child.once('error', error => finish(failure ?? new Error(`External SAST command failed to start: ${error.message}`)));
    child.once('close', code => {
      if (failure) { void termination?.then(() => finish(failure)); return; }
      // The generic legacy command has no qualified per-engine nonzero-exit contract.
      // Never infer that exit 1 or 2 means findings. Managed profiles own that mapping.
      if (code !== 0) finish(new Error(`External SAST command failed with exit code ${code ?? 'none'}`));
      else finish();
    });
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) abort();
  });
}

async function readFreshReport(path: string): Promise<Buffer> {
  const stat = await lstat(path);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.size <= 0 || stat.size > MAX_REPORT_BYTES ||
      await realpath(path) !== path) throw new Error('External SAST report is unsafe, empty or oversized');
  const handle = await open(path, 'r');
  try {
    const opened = await handle.stat();
    if (!opened.isFile() || opened.ino !== stat.ino || opened.dev !== stat.dev || opened.size !== stat.size) throw new Error('External SAST report changed before reading');
    const bytes = Buffer.alloc(opened.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const read = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (!read.bytesRead) break;
      offset += read.bytesRead;
    }
    const after = await handle.stat();
    if (offset !== opened.size || after.size !== opened.size || after.mtimeMs !== opened.mtimeMs) throw new Error('External SAST report changed while reading');
    return bytes.subarray(0, offset);
  } finally { await handle.close(); }
}

export function findingsFromSarif(raw: unknown, detectedAt: string): { findings: Finding[]; toolNames: string[] } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('External SAST SARIF must be an object');
  const doc = raw as Record<string, unknown>;
  if (doc.version !== '2.1.0' || !Array.isArray(doc.runs) || doc.runs.length === 0) throw new Error('External SAST input must be SARIF 2.1.0');
  const findings: Finding[] = [];
  const toolNames: string[] = [];
  for (const [runIndex, runValue] of doc.runs.entries()) {
    const run = record(runValue, 'run');
    const driver = record(record(run.tool, 'tool').driver, 'driver');
    if (typeof driver.name !== 'string' || !driver.name.trim()) throw new Error('External SAST SARIF missing tool identity');
    const tool = driver.name;
    toolNames.push(tool);
    if (!Array.isArray(run.results)) throw new Error('External SAST SARIF missing results array');
    const results = run.results;
    if (run.invocations !== undefined && !Array.isArray(run.invocations)) throw new Error('External SAST SARIF invalid invocations');
    if (Array.isArray(run.invocations) && run.invocations.some(value => record(value, 'invocation').executionSuccessful === false)) throw new Error('External SAST SARIF reports unsuccessful invocation');
    for (const [index, resultValue] of results.entries()) {
      const result = record(resultValue, `result ${index}`);
      if (typeof result.ruleId !== 'string' || !result.ruleId.trim()) throw new Error('External SAST SARIF missing rule identity');
      const ruleId = result.ruleId;
      const messageObj = record(result.message, 'message');
      if (typeof messageObj.text !== 'string' || !messageObj.text.trim()) throw new Error('External SAST SARIF missing finding message');
      const message = messageObj.text;
      if (result.locations !== undefined && !Array.isArray(result.locations)) throw new Error('External SAST SARIF invalid locations');
      const locations = (result.locations ?? []) as unknown[];
      if (locations.length > 1) throw new Error('External SAST SARIF multi-location mapping is not qualified');
      const location = locations.length ? record(locations[0], 'location') : undefined;
      const physical = location ? record(location.physicalLocation, 'physical location') : undefined;
      const artifact = physical ? record(physical.artifactLocation, 'artifact location') : undefined;
      const region = physical?.region === undefined ? undefined : record(physical.region, 'region');
      const path = artifact ? relativeLocation(artifact.uri) : undefined;
      const line = region?.startLine;
      const column = region?.startColumn;
      for (const value of [line, column]) if (value !== undefined && (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1)) throw new Error('External SAST SARIF invalid source position');
      const props = result.properties === undefined ? {} : record(result.properties, 'result properties');
      const fp = stableId('fp', `external-sast|${tool}|${ruleId}|${path ?? ''}|${line ?? 0}|${message}`);
      findings.push({
        schemaVersion: SCHEMA_VERSION,
        id: stableId('finding', `${fp}|${detectedAt}`),
        type: 'sast', scanner: 'external-sast', ruleId,
        title: `${tool}: ${ruleId}`, description: message, severity: severity(result.level, props.securitySeverity), fingerprint: fp, detectedAt,
        ...(path ? { location: { path, ...(typeof line === 'number' ? { line } : {}), ...(typeof column === 'number' ? { column } : {}) } } : {}),
        remediation: 'Review the external analyzer guidance and remediate or create an approved, time-bounded waiver.',
        metadata: { tool, sarifRun: runIndex, nativeSeverity: String(result.level), severityMapping: 'legacy-sarif-v1', ...(props.securitySeverity !== undefined ? { nativeSecuritySeverity: String(props.securitySeverity) } : {}), ...(typeof props.confidence === 'string' ? { nativeConfidence: props.confidence } : {}), ...(typeof driver.version === 'string' ? { toolVersion: driver.version } : {}) }
      });
    }
  }
  return { findings: [...new Map(findings.map((item) => [item.fingerprint, item])).values()], toolNames: [...new Set(toolNames)] };
}

export class ExternalSastScanner implements ScannerPlugin {
  readonly id = 'external-sast';
  readonly version = '0.1.0';
  async scan(context: ScannerContext): Promise<ScannerResult> {
    const started = performance.now();
    const at = context.now().toISOString();
    const cfg = context.config.sast.external;
    if (!cfg.enabled) return { scanner: this.id, findings: [], evidence: [], durationMs: Math.round(performance.now() - started), status: 'skipped', error: 'external SAST disabled by configuration' };
    if (!cfg.command) throw new Error('External SAST report-only import lacks qualified subject provenance; it cannot represent a current scan');
    const outputArguments = cfg.args.filter(arg => arg.includes(OUTPUT_TOKEN) || arg === cfg.sarifFile);
    if (outputArguments.length !== 1) throw new Error('External SAST requires exactly one {sarifFile} output argument or exact configured SARIF path argument');
    const runId = randomUUID();
    const temporary = await realpath(await mkdtemp(join(tmpdir(), 'sentrycode-external-')));
    const path = join(temporary, 'result.sarif');
    try {
      context.signal?.throwIfAborted();
      const before = await snapshotRepository(context.repository.root, context.config);
      const args = cfg.args.map(arg => arg === cfg.sarifFile ? path : arg.replaceAll(OUTPUT_TOKEN, path));
      await runCommand(context.repository.root, cfg.command, args, cfg.timeoutMs, context.signal);
      context.signal?.throwIfAborted();
      const bytes = await readFreshReport(path);
      const parsed = findingsFromSarif(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown, at);
      const after = await snapshotRepository(context.repository.root, context.config);
      context.signal?.throwIfAborted();
      if (before.digest !== after.digest) throw new Error('External SAST repository snapshot changed during execution');
      // A host command has not yet established exact analyzed inputs, engine/rule identity
      // or measured coverage. Preserve its observations without declaring a complete scan.
      return {
        scanner: this.id,
        findings: parsed.findings,
        status: 'failed',
        error: 'External SAST coverage and tool provenance are not qualified',
        failure: { category: 'coverage', message: 'Legacy host-command evidence is supplemental; exact input and tool coverage are not established' },
        evidence: [{ schemaVersion: SCHEMA_VERSION, id: stableId('evidence', `${context.repository.commitSha}|external-sast|${runId}|${sha256(bytes)}`), type: 'sast.scan', scanner: this.id, repository: context.repository.repository, commitSha: context.repository.commitSha, branch: context.repository.branch, generatedAt: at, findingIds: parsed.findings.map(item => item.id), metadata: { scannerVersion: this.version, toolCount: parsed.toolNames.length, tools: parsed.toolNames.join(','), findingCount: parsed.findings.length, sarifFile: basename(path), runId, observedSnapshotDigest: before.digest, resultDigest: sha256(bytes), commandConfigDigest: sha256(JSON.stringify({ command: cfg.command, args: cfg.args })), nativeExitCode: 0, coverageState: 'unverified', provenance: 'legacy-host-command-supplemental' } }],
        durationMs: Math.round(performance.now() - started)
      };
    } finally { await rm(temporary, { recursive: true, force: true }); }
  }
}
