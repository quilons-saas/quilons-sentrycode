import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_CONFIG } from '../src/config/defaults.js';
import { SCHEMA_VERSION, type EvidenceRecord, type ScannerResult, type ScannerPlugin } from '../src/core/types.js';
import { runScan } from '../src/core/engine.js';
import { evaluatePolicy } from '../src/policy/evaluate.js';
import { DependencyScanner } from '../src/scanners/dependencies/scanner.js';
import { SupplyChainScanner } from '../src/scanners/supply-chain/scanner.js';

const now = () => new Date('2026-11-27T00:00:00Z');
const subject = { repository: 's01-fixture', commitSha: 'a'.repeat(40), branch: 'main' };
const result = (scanner: string, evidence: EvidenceRecord[] = []): ScannerResult => ({ scanner, findings: [], evidence, durationMs: 0, status: 'success' });
const clean = ['secrets', 'sast', 'git-assurance'].map(id => result(id));
const plugins: ScannerPlugin[] = clean.map(item => ({ id: item.scanner, version: 'test', async scan() { return item; } }));
function evidence(scanner: string, type: string, metadata: EvidenceRecord['metadata']): EvidenceRecord {
  return { schemaVersion: SCHEMA_VERSION, id: `${scanner}-${type}`, type, scanner, ...subject, generatedAt: now().toISOString(), findingIds: [], metadata };
}
const dependency = result('dependencies', [evidence('dependencies', 'dependency.check', { componentCount: 1 })]);
function supply(overrides: EvidenceRecord['metadata'] = {}): ScannerResult {
  return result('supply-chain', [evidence('supply-chain', 'supply-chain.scan', {
    provider: 'syft-grype', componentCount: 1, coverageComplete: true, intelligenceSha256: 'b'.repeat(64),
    intelligenceBuiltAt: '2026-11-26T00:00:00Z', intelligenceImportedAt: '2026-11-26T01:00:00Z', intelligenceMaxAgeHours: 48, ...overrides
  })]);
}

test('S01: real dependency and supply-chain scanners cannot return PASS without intelligence', async () => {
  const root = await mkdtemp(join(tmpdir(), 's01-intelligence-'));
  try {
    const config = structuredClone(DEFAULT_CONFIG);
    await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', dependencies: { 'fixture-lib': '1.0.0' } }));
    await writeFile(join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { 'fixture-lib': '1.0.0' } }, 'node_modules/fixture-lib': { version: '1.0.0', license: 'MIT' } } }));
    const repository = { root, ...subject, isDirty: false };
    const report = await runScan({ repository, config, scanners: [...plugins, new DependencyScanner(), new SupplyChainScanner()], now });
    assert.equal(report.scanners.find(s => s.scanner === 'dependencies')?.evidence.find(e => e.type === 'dependency.check')?.metadata.componentCount, 1);
    assert.equal(report.scanners.find(s => s.scanner === 'supply-chain')?.status, 'skipped');
    assert.equal(report.policy.decision, 'FAIL');
    assert.match(report.policy.reasons.join(' '), /lack qualified/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('S01: missing, failed, unqualified, stale or incomplete supply-chain evidence cannot PASS', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  const invalid = [undefined, { ...supply(), status: 'failed' as const }, supply({ intelligenceSha256: null }),
    supply({ intelligenceMaxAgeHours: 1 }), supply({ coverageComplete: false }), supply({ componentCount: 0 }),
    supply({ provider: 'syft-grype-import' }), supply({ intelligenceImportedAt: '2026-11-25T00:00:00Z' }),
    supply({ intelligenceBuiltAt: '2026-12-01T00:00:00Z', intelligenceImportedAt: '2026-12-01T00:00:00Z' })];
  for (const scanner of invalid) {
    const report = evaluatePolicy(config, [...clean, dependency, ...(scanner ? [scanner] : [])], [], now());
    assert.equal(report.decision, 'FAIL');
  }
});

test('S01: qualified evidence must match the subject and cover the known inventory count', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  for (const field of ['repository', 'commitSha', 'branch'] as const) {
    const wrong = supply(); wrong.evidence[0]![field] = 'wrong';
    assert.equal(evaluatePolicy(config, [...clean, dependency, wrong], [], now()).decision, 'FAIL');
  }
  const twoComponents = result('dependencies', [evidence('dependencies', 'dependency.check', { componentCount: 2 })]);
  assert.equal(evaluatePolicy(config, [...clean, twoComponents, supply()], [], now()).decision, 'FAIL');
  assert.equal(evaluatePolicy(config, [...clean, dependency, supply()], [], now()).decision, 'PASS');
});

test('S01: explicit review policy yields WARN; ignore cannot yield a clean decision', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.policy.scannerFailureModes['supply-chain'] = 'warn';
  assert.equal(evaluatePolicy(config, [...clean, dependency], [], now()).decision, 'WARN');
  config.policy.scannerFailureModes['supply-chain'] = 'ignore';
  assert.equal(evaluatePolicy(config, [...clean, dependency], [], now()).decision, 'FAIL');
});


test('S01-A5: declaration-only input requires governed vulnerability assessment even with zero native components', async () => {
  const root = await mkdtemp(join(tmpdir(), 's01-declaration-'));
  try {
    const config = structuredClone(DEFAULT_CONFIG);
    await writeFile(join(root, 'package.json'), JSON.stringify({ dependencies: { 'fixture-lib': '^1.0.0' } }));
    const repository = { root, ...subject, isDirty: false };
    const report = await runScan({ repository, config, scanners: [...plugins, new DependencyScanner(), new SupplyChainScanner()], now });
    const metadata = report.scanners.find(s => s.scanner === 'dependencies')?.evidence.find(e => e.type === 'dependency.check')?.metadata;
    assert.equal(metadata?.componentCount, 0);
    assert.equal(metadata?.dependencyInputCount, 1);
    assert.equal(report.policy.decision, 'FAIL');
  } finally { await rm(root, { recursive: true, force: true }); }
});
test('S01-A5: repository without recognized dependency inputs preserves existing clean policy', async () => {
  const root = await mkdtemp(join(tmpdir(), 's01-no-declaration-'));
  try {
    const config = structuredClone(DEFAULT_CONFIG);
    await writeFile(join(root, 'README.md'), 'fixture');
    const repository = { root, ...subject, isDirty: false };
    const report = await runScan({ repository, config, scanners: [...plugins, new DependencyScanner(), new SupplyChainScanner()], now });
    assert.equal(report.policy.decision, 'PASS');
  } finally { await rm(root, { recursive: true, force: true }); }
});
