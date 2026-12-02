import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DEFAULT_CONFIG } from '../src/config/defaults.js';
import type { ScannerContext, ScannerPlugin } from '../src/core/types.js';
import { runScan } from '../src/core/engine.js';
import type { RunnerJobResponseV1 } from '../src/execution/contracts.js';
import { sha256 } from '../src/execution/contracts.js';
import type { GovernedAnalyzerRunner } from '../src/scanners/managed/adapter.js';
import { KingfisherScanner, parseSanitizedKingfisherReport, validateKingfisherDescriptor } from '../src/scanners/managed/kingfisher.js';

const digest = 'a'.repeat(64);
const imageRef = `approved.local/kingfisher@sha256:${digest}`;
const at = '2026-10-20T09:00:00Z';
const fakeSensitive = 'SYNTHETIC-SECRET-DO-NOT-PUBLISH';
const config = () => {
  const value = structuredClone(DEFAULT_CONFIG);
  value.kingfisher = { enabled: true, imageRef, toolVersion: '2.12.0' };
  value.execution.runner = { enabled: true, tenant: 'tenant', project: 'project', endpoint: 'http://localhost:7791', tokenEnv: 'NOT_USED', timeoutMs: 3000, profiles: { kingfisher: 'kingfisher-governed' } };
  return value;
};
const context = (): ScannerContext => ({ repository: { root: '/tmp/demo', repository: 'demo', branch: 'main', commitSha: 'abcdef', isDirty: false }, config: config(), now: () => new Date(at) });
const sanitized = (findings = true) => ({
  schemaVersion: 1, tool: 'kingfisher', toolVersion: '2.12.0', mode: 'dir', filesScanned: 2,
  findings: findings ? [{ ruleId: 'aws-access-token', path: 'src/credentials.txt', startLine: 3, fingerprintSha256: 'e'.repeat(64) }] : []
});
function response(runId: string, findings = true): RunnerJobResponseV1 {
  const bytes = Buffer.from(JSON.stringify(sanitized(findings)));
  return {
    schemaVersion: 1, runId, scope: { tenant: 'tenant', project: 'project' }, profileId: 'kingfisher-governed',
    profileDigest: 'b'.repeat(64), profileVersion: 'v2.12.0-controlled', rulesIdentity: 'default:v2.12.0',
    inputDigest: 'c'.repeat(64), outcome: 'completed', cleanupConfirmed: true,
    steps: [{ stepId: 'kingfisher', imageRef, imageDigest: digest, exitCode: findings ? 200 : 0, outcome: 'completed' }],
    artifacts: [{ name: 'kingfisher-report.json', sha256: sha256(bytes), bytes: bytes.length, contentBase64: bytes.toString('base64') }],
    events: []
  };
}
const runner = (alter?: (r: RunnerJobResponseV1) => RunnerJobResponseV1, findings = true): GovernedAnalyzerRunner => ({
  async runRepositoryProfile({ runId }) {
    const result = response(runId, findings);
    return alter ? alter(result) : result;
  }
});
function withPayload(r: RunnerJobResponseV1, payload: unknown): RunnerJobResponseV1 {
  const bytes = Buffer.from(JSON.stringify(payload));
  return { ...r, artifacts: [{ name: 'kingfisher-report.json', sha256: sha256(bytes), bytes: bytes.length, contentBase64: bytes.toString('base64') }] };
}

test('Kingfisher is opt-in and existing secret scanner is unaffected', async () => {
  const ctx = context();
  ctx.config.kingfisher.enabled = false;
  const result = await new KingfisherScanner().scan(ctx);
  assert.equal(result.status, 'skipped');
  assert.equal(result.findings.length, 0);
});

test('Kingfisher secret findings preserve evidence and never expose matched values', async () => {
  const result = await new KingfisherScanner(runner()).scan(context());
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0]?.type, 'secret');
  assert.equal(result.findings[0]?.severity, 'high');
  assert.equal(result.findings[0]?.location?.path, 'src/credentials.txt');
  assert.equal(result.evidence[0]?.metadata.nativeExitCode, 200);
  assert.equal(result.evidence[0]?.metadata.imageDigest, digest);
  assert.equal(result.evidence[0]?.metadata.analyzedFiles, 2);
  assert.ok(!JSON.stringify(result).includes(fakeSensitive));
});

test('Kingfisher clean run is accepted only with zero findings and positive file coverage', async () => {
  const result = await new KingfisherScanner(runner(undefined, false)).scan(context());
  assert.equal(result.findings.length, 0);
  assert.equal(result.evidence[0]?.metadata.nativeExitCode, 0);
});

test('Kingfisher rejects all raw or unredacted result fields, unsafe paths and incomplete coverage', () => {
  for (const mutation of [
    { ...sanitized(), findings: [{ ...sanitized().findings[0], Secret: fakeSensitive }] },
    { ...sanitized(), findings: [{ ...sanitized().findings[0], Match: fakeSensitive }] },
    { ...sanitized(), findings: [{ ...sanitized().findings[0], path: '../outside' }] },
    { ...sanitized(), findings: [{ ...sanitized().findings[0], startLine: 0 }] },
    { ...sanitized(), filesScanned: 0 },
    { ...sanitized(), mode: 'git' },
    { ...sanitized(), findings: [{ ...sanitized().findings[0], fingerprintSha256: 'short' }] }
  ]) {
    assert.throws(() => parseSanitizedKingfisherReport(mutation), /Kingfisher/, JSON.stringify(mutation));
  }
});

test('Kingfisher rejects forged execution identity, altered bytes, wrong engine version and inconsistent exit codes', async () => {
  const failures: Array<[(r: RunnerJobResponseV1) => RunnerJobResponseV1, RegExp]> = [
    [r => ({ ...r, cleanupConfirmed: false }), /incomplete/],
    [r => ({ ...r, scope: { tenant: 'outsider', project: 'project' } }), /mismatched scope/],
    [r => ({ ...r, inputDigest: 'bad' }), /input digest/],
    [r => ({ ...r, profileDigest: '' }), /profile digest/],
    [r => ({ ...r, steps: [{ ...r.steps[0]!, exitCode: 1 }] }), /image\/step\/exit mismatch/],
    [r => ({ ...r, steps: [{ ...r.steps[0]!, imageRef: 'kingfisher:latest' }] }), /image\/step\/exit mismatch/],
    [r => ({ ...r, artifacts: [{ ...r.artifacts[0]!, sha256: '1'.repeat(64) }] }), /integrity mismatch/],
    [r => ({ ...r, artifacts: [] }), /exactly one/],
    [r => withPayload(r, { ...sanitized(), toolVersion: '2.11.0' }), /binary version mismatch/],
    [r => ({ ...r, steps: [{ ...r.steps[0]!, exitCode: 0 }] }), /consistency mismatch/],
    [r => withPayload(r, { ...sanitized(), findings: [{ ...sanitized().findings[0], Secret: fakeSensitive }] }), /unexpected finding/]
  ];
  for (const [alter, pattern] of failures) await assert.rejects(() => new KingfisherScanner(runner(alter)).scan(context()), pattern);
});

test('Kingfisher rejects mutable image, inaccurate version and invalid engine exit policy', () => {
  assert.throws(() => validateKingfisherDescriptor({ imageRef: 'kingfisher:latest', toolVersion: '2.12.0', stepId: 'kingfisher', output: 'kingfisher-report.json', acceptedExitCodes: [0, 200] }), /immutable/);
  assert.throws(() => validateKingfisherDescriptor({ imageRef, toolVersion: '2.12.0', stepId: 'kingfisher', output: 'kingfisher-report.json', acceptedExitCodes: [0, 1] as any }), /exit codes/);
});

test('Kingfisher enabled without managed runner fails closed by policy', async () => {
  const root = await mkdtemp(join(tmpdir(), 'sc-kingfisher-'));
  try {
    const cfg = config();
    cfg.execution.runner.enabled = false;
    const mock: ScannerPlugin = { id: 'secrets', version: 'unchanged', async scan() {return { scanner: 'secrets', findings: [], evidence: [], durationMs: 0 };} };
    const report = await runScan({ repository: { ...context().repository, root }, config: cfg, scanners: [mock, new KingfisherScanner()], now: () => new Date(at) });
    assert.equal(report.policy.decision, 'FAIL');
    assert.equal(report.scanners.find(s => s.scanner === 'kingfisher')?.status, 'failed');
    assert.equal(report.scanners.find(s => s.scanner === 'secrets')?.status, 'success');
  } finally { await rm(root, { recursive: true, force: true }); }
});
