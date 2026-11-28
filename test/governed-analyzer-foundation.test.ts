import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DEFAULT_CONFIG } from '../src/config/defaults.js';
import { runScan } from '../src/core/engine.js';
import type { ScannerContext, ScannerPlugin } from '../src/core/types.js';
import type { RunnerJobResponseV1 } from '../src/execution/contracts.js';
import { snapshotRepository } from '../src/execution/snapshot.js';
import { sha256 } from '../src/execution/contracts.js';
import { GovernedAnalyzerScanner, type GovernedAnalyzerRunner } from '../src/scanners/managed/adapter.js';
import { validateGovernedAnalyzerDescriptor } from '../src/scanners/managed/contracts.js';
import { managedFindingsFromSarif } from '../src/scanners/managed/sarif.js';

const digest = 'a'.repeat(64);
const imageRef = `registry.example/scanner@sha256:${digest}`;
const descriptor = {
  id: 'bandit', version: '1.0.0', stepId: 'bandit', imageRef,
  output: 'bandit.sarif.json', toolName: 'Bandit', acceptedExitCodes: [0, 1], applicableFileGlobs: ['**/*.py']
};
const at = '2026-10-20T07:00:00Z';
let fixtureRoot: string;
let fixtureDigest: string;
before(async () => {
  fixtureRoot = await mkdtemp(join(tmpdir(), 'sc-managed-coverage-'));
  await mkdir(join(fixtureRoot, 'code'));
  await writeFile(join(fixtureRoot, 'code/example.py'), 'print(1)');
  await writeFile(join(fixtureRoot, 'code/other.py'), 'print(2)');
  await writeFile(join(fixtureRoot, 'README.md'), 'fixture');
  fixtureDigest = (await snapshotRepository(fixtureRoot, config())).digest;
});
after(async () => { if (fixtureRoot) await rm(fixtureRoot, { recursive: true, force: true }); });

function config() {
  const value = structuredClone(DEFAULT_CONFIG);
  value.execution.runner = {
    enabled: true, endpoint: 'http://localhost:10100', tokenEnv: 'UNUSED_TOKEN', tenant: 'tenant1', project: 'project1',
    timeoutMs: 1000, profiles: { bandit: 'bandit-governed' }
  };
  return value;
}
function context(): ScannerContext {
  return { repository: { root: fixtureRoot, repository: 'demo', commitSha: 'abc123', branch: 'main', isDirty: false }, config: config(), now: () => new Date(at) };
}
function sarif(runId: string, findings = true): object {
  return { version: '2.1.0', runs: [{
    tool: { driver: { name: 'Bandit' } }, properties: { sentrycodeRunId: runId, commitSha: 'abc123', coverageState: 'complete', analyzedFiles: 2, analyzedProjects: 1, excludedFiles: 1, coverageContract: 'sentrycode.file-coverage.v1', coverageFiles: [{path:'code/example.py',state:'analyzed'},{path:'code/other.py',state:'analyzed'},{path:'README.md',state:'excluded',reason:'non-Python documentation'}] },
    results: findings ? [{ ruleId: 'B602', level: 'error', message: { text: 'Possible shell injection' },
      locations: [{ physicalLocation: { artifactLocation: { uri: 'code/example.py' }, region: { startLine: 8 } } }],
      properties: { cwe: 'CWE-78', securitySeverity: 9.2, confidence: 'HIGH' }
    }] : []
  }] };
}
function response(runId: string, mutations: Partial<RunnerJobResponseV1> = {}, payload?: unknown): RunnerJobResponseV1 {
  const text = JSON.stringify(payload ?? sarif(runId));
  const bytes = Buffer.from(text);
  return {
    schemaVersion: 1, runId, profileId: 'bandit-governed', scope: { tenant: 'tenant1', project: 'project1' },
    outcome: 'completed', cleanupConfirmed: true, profileVersion: 'bandit-profile@1',
    inputDigest: fixtureDigest, profileDigest: 'c'.repeat(64), rulesIdentity: 'bandit-rules:v1',
    steps: [{ stepId: 'bandit', imageRef, imageDigest: digest, exitCode: 1, outcome: 'completed' }],
    artifacts: [{ name: 'bandit.sarif.json', sha256: sha256(bytes), bytes: bytes.length, contentBase64: bytes.toString('base64') }],
    events: [], ...mutations
  };
}
function runner(mutate?: (r: RunnerJobResponseV1, runId: string) => RunnerJobResponseV1): GovernedAnalyzerRunner {
  return { async runRepositoryProfile({ runId }) {
    const result = response(runId);
    return mutate ? mutate(result, runId) : result;
  } };
}

test('governed scanner maps native critical severity and preserves provenance from a bound managed runner', async () => {
  const result = await new GovernedAnalyzerScanner(descriptor, runner()).scan(context());
  assert.equal(result.status, undefined);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0]?.severity, 'critical');
  assert.equal(result.findings[0]?.location?.path, 'code/example.py');
  assert.equal(result.findings[0]?.metadata?.nativeSecuritySeverity, '9.2');
  assert.equal(result.findings[0]?.metadata?.cwe, 'CWE-78');
  assert.equal(result.evidence[0]?.metadata.imageDigest, digest);
  assert.equal(result.evidence[0]?.metadata.coverageState, 'complete');
});

test('explicitly permitted findings exit does not become an execution failure', async () => {
  const result = await new GovernedAnalyzerScanner(descriptor, runner()).scan(context());
  assert.equal(result.findings.length, 1);
  assert.equal(result.evidence[0]?.metadata.nativeExitCode, 1);
});

test('non-permitted engine exit always fails closed', async () => {
  await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, runner((r) => ({ ...r, steps: [{ ...r.steps[0]!, exitCode: 2 }] }))).scan(context()), /exit identity mismatch/);
});

test('stale or forged SARIF run/revision cannot become clean coverage', async () => {
  await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, runner((r, runId) => response(runId, {}, sarif('old-run')))).scan(context()), /run\/revision binding mismatch/);
  const altered = sarif('new-run') as any;
  altered.runs[0].properties.commitSha = 'different';
  assert.throws(() => managedFindingsFromSarif({ raw: altered, scannerId: 'bandit', toolName: 'Bandit', runId: 'new-run', commitSha: 'abc123', detectedAt: at }), /run\/revision binding mismatch/);
});

test('wrong scoped response, stale profile, unpinned image and missing cleanup fail closed', async () => {
  const failures: Array<[string, (r: RunnerJobResponseV1) => RunnerJobResponseV1, RegExp]> = [
    ['wrong scope', r => ({ ...r, scope: { ...r.scope, tenant: 'another' } }), /identity\/scope mismatch/],
    ['bad profile', r => ({ ...r, profileId: 'unrelated' }), /identity\/scope mismatch/],
    ['unpinned image', r => ({ ...r, steps: [{ ...r.steps[0]!, imageRef: 'scanner:latest' }] }), /image\/step\/exit identity mismatch/],
    ['missing cleanup', r => ({ ...r, cleanupConfirmed: false }), /execution incomplete/],
    ['stale status', r => ({ ...r, outcome: 'failed' }), /execution incomplete/],
    ['bad profile digest', r => ({ ...r, profileDigest: 'bad' }), /profile digest/],
    ['missing output', r => ({ ...r, artifacts: [] }), /output artifact identity mismatch/],
    ['corrupt output digest', r => ({ ...r, artifacts: [{ ...r.artifacts[0]!, sha256: 'f'.repeat(64) }] }), /artifact integrity failure/],
    ['extra step', r => ({ ...r, steps: [...r.steps, { ...r.steps[0]!, stepId: 'evil' }] }), /step identity mismatch/]
  ];
  for (const [name, mutation, error] of failures) {
    await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, runner(r => mutation(r))).scan(context()), error, name);
  }
});

test('managed SARIF rejects unsafe paths, missing results, unknown severity and wrong tool', () => {
  const check = (raw: any, expected: RegExp) => assert.throws(() => managedFindingsFromSarif({ raw, scannerId: 'bandit', toolName: 'Bandit', runId: 'ok', commitSha: 'abc123', detectedAt: at }), expected);
  const badPath = sarif('ok') as any;
  badPath.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri = '%2e%2e/secrets';
  check(badPath, /unsafe/);
  const badLevel = sarif('ok') as any;
  badLevel.runs[0].results[0].level = 'unknown';
  check(badLevel, /unsupported native severity/);
  const missingResults = sarif('ok') as any;
  delete missingResults.runs[0].results;
  check(missingResults, /missing results/);
  const wrongTool = sarif('ok') as any;
  wrongTool.runs[0].tool.driver.name = 'SomeOtherTool';
  check(wrongTool, /scanner identity mismatch/);
});

test('zero-file and partial analysis never become clean coverage', async () => {
  for (const coverage of [
    { coverageState: 'partial', analyzedFiles: 2, analyzedProjects: 1 },
    { coverageState: 'complete', analyzedFiles: 2, analyzedProjects: 0 }
  ]) {
    const scanRunner = runner((_, runId) => {
      const document = sarif(runId, false) as any;
      Object.assign(document.runs[0].properties, coverage);
      return response(runId, {}, document);
    });
    const result = await new GovernedAnalyzerScanner(descriptor, scanRunner).scan(context());
    assert.equal(result.status, 'failed');
    assert.match(result.error ?? '', /coverage incomplete or zero analyzed inputs/);
  }
});

test('legacy scanner framework is left unchanged and handles managed failure using existing policy', async () => {
  const root = await mkdtemp(join(tmpdir(), 'sc-foundation-'));
  try {
    const validConfig = config();
    const scanner = new GovernedAnalyzerScanner(descriptor, runner(r => ({ ...r, outcome: 'failed' })));
    const mock: ScannerPlugin = { id: 'secrets', version: 'fixture', async scan() { return { scanner: 'secrets', findings: [], evidence: [], durationMs: 0 }; } };
    const report = await runScan({
      repository: { ...context().repository, root }, config: validConfig,
      scanners: [mock, scanner], now: () => new Date(at)
    });
    assert.equal(report.scanners.find(v => v.scanner === 'bandit')?.status, 'failed');
    assert.equal(report.policy.decision, 'FAIL');
    assert.match(report.policy.reasons.join('\n'), /bandit.*failed closed/i);
    assert.equal(report.scanners.find(v => v.scanner === 'secrets')?.status, 'success');
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('descriptor enforces immutable image, safe artifact and explicit engine-specific exit policy', () => {
  assert.throws(() => validateGovernedAnalyzerDescriptor({ ...descriptor, imageRef: 'tool:latest' }), /immutable/);
  assert.throws(() => validateGovernedAnalyzerDescriptor({ ...descriptor, output: '../bad.sarif.json' }), /safe relative/);
  assert.throws(() => validateGovernedAnalyzerDescriptor({ ...descriptor, acceptedExitCodes: [] }), /exit codes/);
  assert.throws(() => validateGovernedAnalyzerDescriptor({ ...descriptor, acceptedExitCodes: [0, 0] }), /exit codes/);
  const value = validateGovernedAnalyzerDescriptor(descriptor);
  assert.equal(value.id, 'bandit');
  assert.ok(Object.isFrozen(value));
});

test('unconfigured managed scanner returns skipped without changing legacy behavior', async () => {
  const ctx = context();
  ctx.config.execution.runner.enabled = false;
  const result = await new GovernedAnalyzerScanner(descriptor).scan(ctx);
  assert.equal(result.status, 'skipped');
});


test('S01-A4: counts without independent file accounting cannot claim complete coverage', async () => {
  const scanRunner = runner((_, id) => { const raw = sarif(id, false) as any; delete raw.runs[0].properties.coverageFiles; return response(id, {}, raw); });
  await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, scanRunner).scan(context()), /file accounting missing/);
});

test('S01-A4: omitted, duplicate, foreign and falsely excluded applicable inputs are rejected', async () => {
  for (const mutate of [
    (files: any[]) => files.pop(),
    (files: any[]) => { files[1] = { ...files[0] }; },
    (files: any[]) => { files[1].path = 'code/foreign.py'; },
    (files: any[]) => { files[1] = { path: 'code/other.py', state: 'excluded', reason: 'ignored' }; }
  ]) {
    const scanRunner = runner((_, id) => { const raw = sarif(id, false) as any; mutate(raw.runs[0].properties.coverageFiles); return response(id, {}, raw); });
    await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, scanRunner).scan(context()), /coverage/);
  }
});

test('S01-A4: partial coverage preserves valid findings and explicit unsupported accounting', async () => {
  const scanRunner = runner((_, id) => { const raw = sarif(id) as any; const p = raw.runs[0].properties;
    p.coverageFiles[1] = { path: 'code/other.py', state: 'unsupported', reason: 'parser unavailable' }; p.analyzedFiles = 1;
    return response(id, {}, raw); });
  const result = await new GovernedAnalyzerScanner(descriptor, scanRunner).scan(context());
  assert.equal(result.status, 'failed'); assert.equal(result.findings.length, 1);
  assert.equal(result.evidence[0]?.metadata.unsupportedFiles, 1); assert.equal(result.evidence[0]?.metadata.coverageState, 'partial');
});

test('S01-A4: injected runner cannot claim a different snapshot digest', async () => {
  await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, runner(r => ({ ...r, inputDigest: 'f'.repeat(64) }))).scan(context()), /does not match local snapshot/);
});

test('S01-A4: finding locations must belong to analyzed files', async () => {
  const scanRunner = runner((_, id) => { const raw = sarif(id) as any; raw.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri = 'README.md'; return response(id, {}, raw); });
  await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, scanRunner).scan(context()), /does not belong to analyzed/);
});

test('S01-A4: oversized applicable input cannot silently disappear from the snapshot', async () => {
  const ctx = context(); ctx.config.scan.maxFileBytes = 1;
  await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, runner()).scan(ctx), /applicable files omitted/);
});

test('S01-A4: zero reported analyzed files with nonzero file accounting cannot pass', async () => {
  const scanRunner = runner((_, id) => { const raw = sarif(id, false) as any; raw.runs[0].properties.analyzedFiles = 0; return response(id, {}, raw); });
  await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, scanRunner).scan(context()), /does not reconcile/);
});

test('S01-A4: required governed coverage failure cannot be ignored into PASS', async () => {
  const cfg = config(); cfg.policy.requiredScanners = ['bandit']; cfg.policy.scannerFailureModes.bandit = 'ignore';
  const report = await runScan({ repository: context().repository, config: cfg,
    scanners: [new GovernedAnalyzerScanner(descriptor, runner((_, id) => { const raw = sarif(id, false) as any; raw.runs[0].properties.coverageState = 'partial'; return response(id, {}, raw); }))], now: () => new Date(at) });
  assert.equal(report.policy.decision, 'FAIL');
  assert.match(report.policy.reasons.join(' '), /bandit.*qualified evidence/);
});


test('S01-A4: source mutation during governed execution invalidates the response', async () => {
  const file = join(fixtureRoot, 'code/other.py');
  const scanRunner: GovernedAnalyzerRunner = { async runRepositoryProfile({runId}) { await writeFile(file, 'changed'); return response(runId); } };
  try { await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, scanRunner).scan(context()), /snapshot changed/); }
  finally { await writeFile(file, 'print(2)'); }
});

test('S01-A4: skipped inputs are recorded and cannot yield complete coverage', async () => {
  const scanRunner = runner((_, id) => { const raw = sarif(id) as any; const p = raw.runs[0].properties;
    p.coverageFiles[1] = { path: 'code/other.py', state: 'skipped', reason: 'time budget' }; p.analyzedFiles = 1;
    return response(id, {}, raw); });
  const result = await new GovernedAnalyzerScanner(descriptor, scanRunner).scan(context());
  assert.equal(result.status, 'failed'); assert.equal(result.evidence[0]?.metadata.skippedFiles, 1);
});

test('S01-A4: cancellation before capture cannot invoke the runner', async () => {
  const abort = new AbortController(); abort.abort(new Error('cancelled before scan'));
  let calls = 0;
  const scanRunner: GovernedAnalyzerRunner = { async runRepositoryProfile({runId}) { calls++; return response(runId); } };
  await assert.rejects(() => new GovernedAnalyzerScanner(descriptor, scanRunner).scan({...context(), signal: abort.signal}), /cancelled before scan/);
  assert.equal(calls, 0);
});

test('S01-A4: applicability patterns are mandatory and immutable', () => {
  assert.throws(() => validateGovernedAnalyzerDescriptor({ ...descriptor, applicableFileGlobs: [] }), /applicability globs/);
  assert.throws(() => validateGovernedAnalyzerDescriptor({ ...descriptor, applicableFileGlobs: ['../**'] }), /applicability globs/);
  const globs = ['**/*.py']; const value = validateGovernedAnalyzerDescriptor({ ...descriptor, applicableFileGlobs: globs });
  globs[0] = '**/*.js'; assert.deepEqual(value.applicableFileGlobs, ['**/*.py']); assert.ok(Object.isFrozen(value.applicableFileGlobs));
});
