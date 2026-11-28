import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DEFAULT_CONFIG } from '../src/config/defaults.js';
import { SupplyChainScanner, type SupplyChainRunner } from '../src/scanners/supply-chain/scanner.js';
import { DependencyScanner } from '../src/scanners/dependencies/scanner.js';
import { evaluatePolicy } from '../src/policy/evaluate.js';
import { snapshotRepository } from '../src/execution/snapshot.js';
import { sha256, type RunnerJobResponseV1 } from '../src/execution/contracts.js';
import type { ScannerResult } from '../src/core/types.js';

const now = () => new Date('2026-11-27T00:00:00Z');
const clean: ScannerResult[] = ['secrets', 'sast', 'git-assurance'].map(scanner => ({ scanner, findings: [], evidence: [], durationMs: 0 }));
const component = (name: string, version = '1.0.0', purl = `pkg:npm/${name}@${version}`) => ({ name, version, purl, 'bom-ref': purl });
const finding = (name: string, severity = 'High', version = '1.0.0', purl = `pkg:npm/${name}@${version}`) => ({ vulnerability: { id: 'CVE-FIXTURE', severity }, artifact: { name, version, purl } });
function response(runId: string, components: ReturnType<typeof component>[], matches: unknown[]): RunnerJobResponseV1 {
  const artifact = (name: string, raw: unknown) => { const bytes = Buffer.from(JSON.stringify(raw)); return { name, bytes: bytes.length, sha256: sha256(bytes), contentBase64: bytes.toString('base64') }; };
  return { schemaVersion: 1, runId, scope: { tenant: 'tenant', project: 'project' }, profileId: 'syft-grype', profileVersion: 'fixture', profileDigest: 'a'.repeat(64), inputDigest: 'b'.repeat(64), rulesIdentity: 'fixture', outcome: 'completed', cleanupConfirmed: true, steps: ['syft', 'grype'].map(stepId => ({ stepId, imageRef: `example/${stepId}@sha256:${'c'.repeat(64)}`, imageDigest: 'c'.repeat(64), outcome: 'completed', exitCode: 0 })), artifacts: [artifact('syft.cdx.json', { bomFormat: 'CycloneDX', specVersion: '1.5', components, metadata: { component: { 'bom-ref': 'root' } }, dependencies: [{ ref: 'root', dependsOn: components.map(c => c['bom-ref']) }] }), artifact('grype.json', { matches })], intelligence: { provider: 'grype-db', id: 'fixture', schema: 'v6', sha256: 'd'.repeat(64), builtAt: '2026-11-26T00:00:00Z', importedAt: '2026-11-26T01:00:00Z', maxAgeHours: 48, sources: ['fixture'] }, events: [] };
}
async function fixture(fn: (args: { scan: (components: ReturnType<typeof component>[], matches?: unknown[], mutate?: (r: RunnerJobResponseV1, root: string) => void | Promise<void>) => Promise<ScannerResult>; dependency: ScannerResult; config: typeof DEFAULT_CONFIG; root: string }) => Promise<void>, name = 'expected'): Promise<void> {
  const root = await mkdtemp(join(tmpdir(), 's01-a3-'));
  try {
    await writeFile(join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { [name]: '1.0.0' } }, [`node_modules/${name}`]: { version: '1.0.0', license: 'MIT' } } }));
    const config = structuredClone(DEFAULT_CONFIG); Object.assign(config.execution.runner, { enabled: true, tenant: 'tenant', project: 'project' });
    const context = { repository: { root, repository: 'fixture', commitSha: 'abc', branch: 'main', isDirty: false }, config, now };
    const dependency = await new DependencyScanner().scan(context);
    await fn({ config, dependency, root, scan: async (components, matches = [], mutate) => {
      const runner: SupplyChainRunner = { async runRepositoryProfile(args) { const result = response(args.runId, components, matches); result.inputDigest = (await snapshotRepository(args.repositoryRoot, args.config)).digest; await mutate?.(result, root); return result; } };
      return new SupplyChainScanner(runner).scan(context);
    } });
  } finally { await rm(root, { recursive: true, force: true }); }
}

test('S01-A3: equal inventory counts cannot hide a missing native component identity', async () => fixture(async ({ scan, dependency, config }) => {
  const result = await scan([component('substitute')]);
  assert.equal(result.status, 'failed'); assert.equal(result.evidence[0]?.metadata.missingNativeComponentCount, 1);
  assert.equal(result.evidence[0]?.metadata.coverageComplete, false);
  config.policy.scannerFailureModes['supply-chain'] = 'ignore';
  assert.equal(evaluatePolicy(config, [...clean, dependency, result], [], now()).decision, 'FAIL');
}));
test('S01-A3: exact component identity and qualified intelligence permit a clean decision', async () => fixture(async ({ scan, dependency, config }) => {
  const result = await scan([component('expected')]);
  assert.equal(result.status, undefined); assert.equal(result.evidence[0]?.metadata.missingNativeComponentCount, 0);
  assert.equal(result.evidence[0]?.metadata.coverageComplete, true);
  assert.equal(evaluatePolicy(config, [...clean, dependency, result], [], now()).decision, 'PASS');
}));
test('S01-A3: scoped npm percent encoding is reconciled without dropping scope', async () => fixture(async ({ scan }) => {
  assert.equal((await scan([component('@scope/demo', '1.0.0', 'pkg:npm/%40scope/demo@1.0.0')])).evidence[0]?.metadata.coverageComplete, true);
  assert.equal((await scan([component('@other/demo', '1.0.0', 'pkg:npm/%40other/demo@1.0.0')])).status, 'failed');
}, '@scope/demo'));
test('S01-A3: wrong version and qualifiers cannot substitute for the native identity', async () => fixture(async ({ scan }) => {
  assert.equal((await scan([component('expected', '2.0.0')])).status, 'failed');
  assert.equal((await scan([component('expected', '1.0.0', 'pkg:npm/expected@1.0.0?qualifier=other')])).status, 'failed');
}));
test('S01-A3: Grype matches outside the reconciled inventory remain visible but fail coverage', async () => fixture(async ({ scan }) => {
  const result = await scan([component('expected')], [finding('other')]);
  assert.equal(result.status, 'failed'); assert.equal(result.findings.length, 1);
  assert.equal(result.evidence[0]?.metadata.unmatchedGrypeMatchCount, 1);
}));
test('S01-A3: unknown Grype severity is incomplete coverage, not clean assurance', async () => fixture(async ({ scan }) => {
  const result = await scan([component('expected')], [finding('expected', 'Unknown')]);
  assert.equal(result.status, 'failed'); assert.match(result.error ?? '', /unknown severity/);
  assert.equal(result.findings[0]?.metadata?.nativeSeverity, 'Unknown');
}));
test('S01-A3: injected runners cannot bypass scope, exit, digest or intelligence validation', async () => fixture(async ({ scan }) => {
  const mutations: Array<(r: RunnerJobResponseV1) => void> = [r => { r.runId = 'wrong'; }, r => { r.scope.tenant = 'wrong'; }, r => { r.profileId = 'wrong'; }, r => { r.inputDigest = 'invalid'; }, r => { r.steps[1]!.exitCode = 1; }, r => { delete r.intelligence; }, r => { r.intelligence!.maxAgeHours = 1; }, r => { r.intelligence!.sources = []; }];
  for (const mutate of mutations) await assert.rejects(() => scan([component('expected')], [], mutate));
}));
test('S01-A3: required managed supply-chain evidence cannot be missing even with zero known native components', () => {
  const config = structuredClone(DEFAULT_CONFIG); config.execution.runner.enabled = true;
  config.policy.scannerFailureModes['supply-chain'] = 'ignore';
  const empty: ScannerResult = { scanner: 'dependencies', findings: [], evidence: [], durationMs: 0 };
  const supply: ScannerResult = { scanner: 'supply-chain', findings: [], evidence: [], durationMs: 0 };
  assert.equal(evaluatePolicy(config, [...clean, empty, supply], [], now()).decision, 'FAIL');
});


test('S01-A5: well-formed but unrelated input digest is rejected', async () => fixture(async ({ scan }) => {
  await assert.rejects(() => scan([component('expected')], [], r => { r.inputDigest = 'f'.repeat(64); }), /does not match local snapshot/);
}));
test('S01-A5: mutation after runner snapshot invalidates evidence', async () => fixture(async ({ scan }) => {
  await assert.rejects(() => scan([component('expected')], [], async (_, root) => { await writeFile(join(root, 'package.json'), '{}'); }), /snapshot changed/);
}));
test('S01-A5: excluded dependency declaration cannot yield complete assurance', async () => fixture(async ({ scan, config }) => {
  config.scan.exclude.push('package-lock.json');
  let called = false;
  await assert.rejects(() => scan([component('expected')], [], () => { called = true; }), /dependency input.*omitted/);
  assert.equal(called, false);
}));
test('S01-A6: default selection includes dependency lockfiles', async () => fixture(async ({ scan, root }) => {
  for (const name of ['yarn.lock', 'Cargo.lock', 'poetry.lock', 'uv.lock']) await writeFile(join(root, name), '# lock fixture');
  const result = await scan([component('expected')]);
  assert.equal(result.evidence[0]?.metadata.dependencyInputCount, 5);
  assert.equal(result.evidence[0]?.metadata.coverageComplete, true);
}));
test('S01-A6: explicit lockfile exclusion still fails closed', async () => fixture(async ({ scan, config, root }) => {
  await writeFile(join(root, 'yarn.lock'), '# lock fixture');
  config.scan.exclude.push('**/*.lock');
  let called = false;
  await assert.rejects(() => scan([component('expected')], [], () => { called = true; }), /dependency input.*omitted/);
  assert.equal(called, false);
}));
test('S01-A5: qualified response records independently discovered dependency inputs', async () => fixture(async ({ scan }) => {
  const result = await scan([component('expected')]);
  assert.equal(result.evidence[0]?.metadata.dependencyInputCount, 1);
  assert.equal(result.evidence[0]?.metadata.coverageComplete, true);
}));


test('S01-A6: accepted offline provisioner identity and full v6 schema are compatible', async () => fixture(async ({ scan }) => {
  const result = await scan([component('expected')], [], r => { r.intelligence!.provider = 'anchore-grype-db'; r.intelligence!.schema = 'v6.1.10'; });
  assert.equal(result.evidence[0]?.metadata.intelligenceProvider, 'anchore-grype-db');
  assert.equal(result.evidence[0]?.metadata.intelligenceSchema, 'v6.1.10');
  assert.equal(result.status, undefined);
}));
test('S01-A6: unsupported intelligence schema and excessive freshness window fail closed', async () => fixture(async ({ scan }) => {
  for (const schema of ['v5', 'v7', 'v6-other', 'unknown']) await assert.rejects(() => scan([component('expected')], [], r => { r.intelligence!.schema = schema; }), /schema incompatible/);
  await assert.rejects(() => scan([component('expected')], [], r => { r.intelligence!.maxAgeHours = 24 * 366; }), /freshness policy/);
}));


// Model the exact structure of the controlled Syft output recovered from the
// October acceptance: duplicate root observations and no metadata.component.
async function rootGraphFixture(fn: (args: { scan: (components: ReturnType<typeof component>[], matches?: unknown[], mutate?: (r: RunnerJobResponseV1, root: string) => void | Promise<void>) => Promise<ScannerResult>; root: string }) => Promise<void>): Promise<void> {
  await fixture(async ({ root, scan }) => {
    await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'application', version: '1.0.0', dependencies: { expected: '1.0.0' } }));
    await writeFile(join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'application', version: '1.0.0', dependencies: { expected: '1.0.0' } }, 'node_modules/expected': { version: '1.0.0' } } }));
    await fn({ root, scan });
  });
}
function rootGraph(r: RunnerJobResponseV1, edges: unknown[] = [{ ref: 'pkg:npm/application@1.0.0', dependsOn: ['pkg:npm/expected@1.0.0'] }]) {
  const a = r.artifacts[0]!;
  const raw = JSON.parse(Buffer.from(a.contentBase64, 'base64').toString('utf8'));
  delete raw.metadata;
  raw.dependencies = edges;
  const b = Buffer.from(JSON.stringify(raw));
  Object.assign(a, { bytes: b.length, sha256: sha256(b), contentBase64: b.toString('base64') });
}
test('S01-A6: verified first-party root does not masquerade as an unresolved dependency and its findings remain visible', async () => rootGraphFixture(async ({ scan }) => {
  const result = await scan([component('expected'), component('application'), component('application')], [finding('application')], r => rootGraph(r));
  assert.equal(result.status, undefined);
  assert.equal(result.evidence[0]?.metadata.firstPartyRootCount, 1);
  assert.equal(result.evidence[0]?.metadata.componentCount, 2);
  assert.equal(result.evidence[0]?.metadata.unknownRelationshipCount, 0);
  assert.equal(result.findings.length, 1);
}));
test('S01-A6: missing or conflicting graph cannot establish first-party root', async () => rootGraphFixture(async ({ scan }) => {
  const components = [component('expected'), component('application')];
  const noEdge = await scan(components, [], r => rootGraph(r, []));
  assert.equal(noEdge.status, 'failed');
  const inbound = await scan(components, [], r => rootGraph(r, [{ ref: 'pkg:npm/application@1.0.0', dependsOn: ['pkg:npm/expected@1.0.0'] }, { ref: 'pkg:npm/expected@1.0.0', dependsOn: ['pkg:npm/application@1.0.0'] }]));
  assert.equal(inbound.status, 'failed');
}));
test('S01-A6: root identity cannot excuse another unresolved dependency', async () => rootGraphFixture(async ({ scan }) => {
  const result = await scan([component('expected'), component('application'), component('unexplained')], [], r => rootGraph(r));
  assert.equal(result.status, 'failed');
  assert.equal(result.evidence[0]?.metadata.firstPartyRootCount, 1);
  assert.equal(result.evidence[0]?.metadata.unknownRelationshipCount, 1);
}));
test('S01-A6: additional project inputs prevent unproven single-root inference', async () => rootGraphFixture(async ({ root, scan }) => {
  await writeFile(join(root, 'yarn.lock'), '# another input');
  const result = await scan([component('expected'), component('application')], [], r => rootGraph(r));
  assert.equal(result.status, 'failed');
  assert.equal(result.evidence[0]?.metadata.firstPartyRootCount, 0);
}));
