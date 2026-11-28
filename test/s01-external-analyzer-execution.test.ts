import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_CONFIG } from '../src/config/defaults.js';
import type { ScannerContext } from '../src/core/types.js';
import { evaluatePolicy } from '../src/policy/evaluate.js';
import { ExternalSastScanner, findingsFromSarif } from '../src/scanners/external-sast/scanner.js';

const now = () => new Date('2026-11-27T00:00:00Z');
const clean = { version: '2.1.0', runs: [{ tool: { driver: { name: 'fixture', version: '1' } }, results: [] }] };
const report = (uri: string, level = 'error') => ({ version: '2.1.0', runs: [{ tool: { driver: { name: 'fixture', version: '1' } }, results: [{ ruleId: 'fixture-1', level, message: { text: 'fixture finding' }, locations: [{ physicalLocation: { artifactLocation: { uri } } }] }] }] });
async function fixture(fn: (ctx: ScannerContext, oldReport: string) => Promise<void>): Promise<void> {
  const root = await mkdtemp(join(tmpdir(), 's01-external-test-'));
  try {
    const oldReport = join(root, 'old.sarif');
    await writeFile(oldReport, JSON.stringify(clean));
    await writeFile(join(root, 'source.ts'), 'export const x = 1;');
    const config = structuredClone(DEFAULT_CONFIG);
    config.sast.external = { enabled: true, command: process.execPath, args: [], sarifFile: 'old.sarif', timeoutMs: 5000 };
    await fn({ repository: { root, repository: 'fixture', branch: 'main', commitSha: 'a'.repeat(40), isDirty: false }, config, now }, oldReport);
  } finally { await rm(root, { recursive: true, force: true }); }
}
function command(ctx: ScannerContext, source: string): void {
  ctx.config.sast.external.args = ['-e', source, '{sarifFile}'];
}
const writeReport = (raw: unknown) => `require('node:fs').writeFileSync(process.argv[1], ${JSON.stringify(JSON.stringify(raw))})`;

test('S01-A2: exit 2 cannot reuse a pre-existing clean report', async () => fixture(async (ctx, old) => {
  command(ctx, 'process.exit(2)');
  await assert.rejects(new ExternalSastScanner().scan(ctx), /exit code 2/);
  assert.deepEqual(JSON.parse(await readFile(old, 'utf8')), clean);
}));
test('S01-A2: zero exit without new output cannot reuse stale report', async () => fixture(async ctx => {
  command(ctx, 'process.exit(0)');
  await assert.rejects(new ExternalSastScanner().scan(ctx), /ENOENT/);
}));
test('S01-A2: report-only input is not current qualified execution', async () => fixture(async ctx => {
  ctx.config.sast.external.command = '';
  await assert.rejects(new ExternalSastScanner().scan(ctx), /report-only import/);
}));
test('S01-A2: fresh local findings remain visible but not qualified as complete', async () => fixture(async (ctx, old) => {
  command(ctx, writeReport(report('source.ts')));
  const first = await new ExternalSastScanner().scan(ctx);
  const second = await new ExternalSastScanner().scan(ctx);
  assert.equal(first.status, 'failed');
  assert.equal(first.findings.length, 1);
  assert.equal(first.findings[0]?.metadata?.nativeSeverity, 'error');
  assert.equal(first.evidence[0]?.metadata.coverageState, 'unverified');
  assert.match(String(first.evidence[0]?.metadata.resultDigest), /^[a-f0-9]{64}$/);
  assert.notEqual(first.evidence[0]?.metadata.runId, second.evidence[0]?.metadata.runId);
  assert.deepEqual(JSON.parse(await readFile(old, 'utf8')), clean);
}));
test('S01-A2: malformed, empty-run, unknown-severity and unsafe location reports fail', () => {
  for (const raw of [{version:'2.1.0',runs:[]}, {version:'2.1.0',runs:[null]}, {version:'2.1.0',runs:[{tool:{driver:{name:'x'}}}]}, report('../secret.ts'), report('%2e%2e/secret.ts'), report('file:///secret.ts'), report('C:/secret.ts'), report('source.ts','unknown')]) {
    assert.throws(() => findingsFromSarif(raw, now().toISOString()));
  }
});
test('S01-A2: process error overrides fresh report and findings', async () => fixture(async ctx => {
  command(ctx, writeReport(report('source.ts')) + ';process.exit(1)');
  await assert.rejects(new ExternalSastScanner().scan(ctx), /exit code 1/);
}));
test('S01-A2: malformed output fails rather than becoming zero findings', async () => fixture(async ctx => {
  command(ctx, `require('node:fs').writeFileSync(process.argv[1], '{')`);
  await assert.rejects(new ExternalSastScanner().scan(ctx), SyntaxError);
}));
test('S01-A2: changed repository snapshot rejects output', async () => fixture(async ctx => {
  command(ctx, writeReport(clean) + `;require('node:fs').writeFileSync('source.ts','changed')`);
  await assert.rejects(new ExternalSastScanner().scan(ctx), /snapshot changed/);
}));
test('S01-A2: timeout and cancellation reject incomplete process', async () => fixture(async ctx => {
  command(ctx, 'setInterval(()=>{},1000)');
  ctx.config.sast.external.timeoutMs = 100;
  await assert.rejects(new ExternalSastScanner().scan(ctx), /timed out/);
  ctx.config.sast.external.timeoutMs = 5000;
  const controller = new AbortController(); ctx.signal = controller.signal;
  const timer = setTimeout(() => controller.abort(new Error('cancel fixture')), 150);
  try { await assert.rejects(new ExternalSastScanner().scan(ctx), /cancel/i); }
  finally { clearTimeout(timer); }
}));
test('S01-A2: stdout is drained and bounded, oversized SARIF rejected', async () => fixture(async ctx => {
  command(ctx, `process.stdout.write(Buffer.alloc(5*1024*1024));setInterval(()=>{},1000)`);
  await assert.rejects(new ExternalSastScanner().scan(ctx), /output limit/);
  command(ctx, `const fs=require('node:fs');fs.writeFileSync(process.argv[1],'x');fs.truncateSync(process.argv[1],33*1024*1024)`);
  await assert.rejects(new ExternalSastScanner().scan(ctx), /oversized/);
}));

test('S01-A2: required unqualified external result cannot be ignored into PASS', async () => fixture(async ctx => {
  command(ctx, writeReport(clean));
  const result = await new ExternalSastScanner().scan(ctx);
  ctx.config.policy.requiredScanners = ['external-sast'];
  ctx.config.policy.scannerFailureModes['external-sast'] = 'ignore';
  assert.equal(evaluatePolicy(ctx.config, [result], [], now()).decision, 'FAIL');
}));
test('S01-A2: native critical score is preserved and invalid score rejected', () => {
  const raw = report('source.ts');
  const result = raw.runs[0]!.results[0]!;
  const scored = { ...raw, runs: [{...raw.runs[0], results: [{...result, properties: {securitySeverity: '9.5', confidence:'high'}}]}] };
  const finding = findingsFromSarif(scored, now().toISOString()).findings[0];
  assert.equal(finding?.severity, 'critical');
  assert.equal(finding?.metadata?.nativeSecuritySeverity, '9.5');
  assert.equal(finding?.metadata?.nativeConfidence, 'high');
  scored.runs[0]!.results[0]!.properties.securitySeverity = '99';
  assert.throws(() => findingsFromSarif(scored, now().toISOString()), /invalid securitySeverity/);
});
test('S01-A2: absent executable fails without reusing report', async () => fixture(async ctx => {
  ctx.config.sast.external.command = join(ctx.repository.root, 'does-not-exist');
  ctx.config.sast.external.args = ['{sarifFile}'];
  await assert.rejects(new ExternalSastScanner().scan(ctx), /failed to start/);
}));
