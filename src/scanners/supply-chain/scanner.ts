import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve, relative, sep } from 'node:path';
import { SCHEMA_VERSION, type DependencyComponent, type ScannerContext, type ScannerPlugin, type ScannerResult } from '../../core/types.js';
import { RunnerClient } from '../../execution/runner-client.js';
import type { RunnerJobResponseV1 } from '../../execution/contracts.js';
import { immutableImageDigest, sha256 } from '../../execution/contracts.js';
import { stableId } from '../../utils/hash.js';
import { discoverDependencies, discoverDependencyInputPaths, isDependencyInputPath, parseDependencyFiles } from '../../dependencies/discover.js';
import { snapshotRepository } from '../../execution/snapshot.js';
import { inventoryFromCycloneDx, findingsFromGrype, type ParsedInventory, type UnresolvedInventoryComponent } from './adapters.js';

const base = '.sentrycode/supply-chain';

function unresolvedFinding(item: UnresolvedInventoryComponent, detectedAt: string) {
  const subject = `${item.name}|${item.version ?? 'unknown'}|${item.purl ?? 'no-purl'}|${item.reason}`;
  const fingerprint = stableId('fp', `syft-unresolved|${subject}`);
  return {
    schemaVersion: SCHEMA_VERSION,
    id: stableId('finding', `${fingerprint}|${detectedAt}`),
    type: 'coverage', scanner: 'supply-chain', ruleId: 'dependency.inventory-unresolved',
    title: `Dependency inventory coverage incomplete: ${item.name}`,
    description: `Syft reported ${item.name}${item.version ? `@${item.version}` : ''}, but SentryCode could not normalize it (${item.reason}).`,
    severity: 'info' as const, fingerprint, detectedAt,
    remediation: 'Review the package identity and supported ecosystem mapping. Unresolved inventory remains incomplete coverage and cannot be treated as a clean dependency result.',
    metadata: { package: item.name, version: item.version ?? null, purl: item.purl ?? null, reason: item.reason, source: 'syft', coverageState: 'incomplete' }
  };
}

async function readJson(root: string, name: string): Promise<unknown | undefined> {
  try { return JSON.parse(await readFile(resolve(root, base, name), 'utf8')) as unknown; }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined; throw error; }
}
function safePath(root: string, name: string): string {
  const path = resolve(root, base, name); const rel = relative(resolve(root), path);
  if (rel.split(sep).includes('..') || rel.startsWith('..')) throw new Error('Supply-chain report escapes repository');
  return path;
}
function artifactJson(response: RunnerJobResponseV1, name: string): { raw: unknown; sha256: string } {
  const matches = response.artifacts.filter((item) => item.name === name);
  if (matches.length !== 1) throw new Error(`Runner must produce exactly one required artifact: ${name}`);
  const artifact = matches[0]!;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64) || artifact.contentBase64.length % 4 !== 0) throw new Error(`Runner artifact encoding invalid: ${name}`);
  const bytes = Buffer.from(artifact.contentBase64, 'base64');
  if (bytes.length !== artifact.bytes || sha256(bytes) !== artifact.sha256) throw new Error(`Runner artifact integrity failure: ${name}`);
  if (!bytes.length) throw new Error(`Runner produced empty artifact: ${name}`);
  try { return { raw: JSON.parse(bytes.toString('utf8')) as unknown, sha256: artifact.sha256 }; }
  catch { throw new Error(`Runner produced invalid JSON artifact: ${name}`); }
}

function assertManagedResponse(response: RunnerJobResponseV1, now: Date, runId: string, profileId: string, scope: { tenant: string; project: string }): void {
  if (response.schemaVersion !== 1 || response.runId !== runId || response.profileId !== profileId ||
      response.scope?.tenant !== scope.tenant || response.scope?.project !== scope.project) throw new Error('Supply-chain runner response identity/scope mismatch');
  if (!/^[a-f0-9]{64}$/i.test(response.inputDigest)) throw new Error('Supply-chain runner input digest invalid');
  if (response.steps.length !== 2 || response.artifacts.length !== 2) throw new Error('Supply-chain runner unexpected step/artifact count');
  if (!response.profileVersion?.trim()) throw new Error('Supply-chain runner did not report the exact profile version');
  if (!/^[a-f0-9]{64}$/i.test(response.profileDigest)) throw new Error('Supply-chain runner did not report a valid profile digest');
  if (!response.rulesIdentity.trim()) throw new Error('Supply-chain runner did not report a rules/intelligence identity');
  const step = (id: string) => {
    const matches = response.steps.filter((item) => item.stepId === id);
    if (matches.length !== 1) throw new Error(`Supply-chain runner must report exactly one ${id} step`);
    return matches[0]!;
  };
  const syft = step('syft');
  const grype = step('grype');
  for (const item of [syft, grype]) {
    const digest = immutableImageDigest(item.imageRef);
    if (!digest || digest !== item.imageDigest.toLowerCase()) throw new Error(`Supply-chain ${item.stepId} image identity is not immutable/bound`);
    // Qualified profiles do not use finding-threshold exits; findings are carried in structured JSON.
    // Therefore non-zero means execution failure, never "findings found".
    if (item.outcome !== 'completed' || item.exitCode !== 0) throw new Error(`Supply-chain ${item.stepId} execution did not complete with exit 0`);
  }
  const intelligence = response.intelligence;
  if (!intelligence || !/^(?:anchore-)?grype(?:$|-|_)/i.test(intelligence.provider) || !intelligence.id?.trim() || !intelligence.schema?.trim() || !Array.isArray(intelligence.sources) || !intelligence.sources.length || intelligence.sources.some(source => typeof source !== 'string' || !source.trim())) throw new Error('Supply-chain runner did not report governed Grype vulnerability intelligence');
  // The accepted controlled Grype runtime reads v6 databases only. The
  // historical provisioner reports full schema versions (e.g. v6.1.10).
  if (!/^v6(?:\.\d+){0,2}$/i.test(intelligence.schema)) throw new Error('Supply-chain intelligence schema incompatible with the controlled Grype v6 runtime');
  if (!/^[a-f0-9]{64}$/i.test(intelligence.sha256)) throw new Error('Supply-chain intelligence digest is invalid');
  const builtAt = Date.parse(intelligence.builtAt);
  const importedAt = Date.parse(intelligence.importedAt);
  const nowMs = now.getTime();
  if (!Number.isFinite(builtAt) || !Number.isFinite(importedAt)) throw new Error('Supply-chain intelligence timestamps are invalid');
  if (importedAt < builtAt) throw new Error('Supply-chain intelligence import time predates build time');
  if (builtAt > nowMs + 5 * 60_000 || importedAt > nowMs + 5 * 60_000) throw new Error('Supply-chain intelligence timestamp is in the future');
  const ageHours = (nowMs - builtAt) / 3_600_000;
  if (!Number.isFinite(intelligence.maxAgeHours) || intelligence.maxAgeHours <= 0 || intelligence.maxAgeHours > 24 * 365 || ageHours > intelligence.maxAgeHours) {
    throw new Error(`Supply-chain intelligence is stale or has an invalid freshness policy: ${ageHours.toFixed(1)}h`);
  }
}

// Compare exact package URLs, allowing only equivalent percent encoding. Do not
// collapse namespaces, versions, qualifiers or case-sensitive package names.
function packageIdentity(purl: string): string {
  // Decode each syntactic segment separately: an escaped delimiter must not
  // become a structural delimiter. Legacy npm PURLs encode namespace slashes.
  const match = /^pkg:([^/]+)\/([^?#]+)@([^?#@]+)([?#].*)?$/.exec(purl);
  if (!match) throw new Error('Invalid package identity');
  const type = match[1]!;
  const name = decodeURIComponent(match[2]!);
  const version = decodeURIComponent(match[3]!);
  return JSON.stringify([type, name, version, match[4] ?? '']);
}

// The controlled Syft wrapper can emit the application itself as a library
// component and expose its outgoing dependency edge without metadata.component.
// Recognize that root only from an independently captured, single npm project
// with matching manifest + lock root identities and an explicit SBOM graph.
// Never infer first-party status from a package name alone, or suppress findings.
function verifiedNpmSubjectRoot(raw: unknown, dependencyPaths: string[], input: Record<string, string>, inventory: ParsedInventory, native: DependencyComponent[]): string | undefined {
  if (dependencyPaths.length !== 2 || !dependencyPaths.includes('package.json') || !dependencyPaths.includes('package-lock.json')) return undefined;
  const object = (value: unknown): Record<string, unknown> | undefined => value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
  try {
    const manifest = object(JSON.parse(input['package.json']!));
    const lock = object(JSON.parse(input['package-lock.json']!));
    const packages = object(lock?.packages);
    const lockRoot = object(packages?.['']);
    const name = manifest?.name, version = manifest?.version;
    if (typeof name !== 'string' || !name || typeof version !== 'string' || !version || ![2, 3].includes(Number(lock?.lockfileVersion)) || lockRoot?.name !== name || lockRoot.version !== version) return undefined;
    if (manifest.workspaces !== undefined || Object.entries(packages ?? {}).some(([path, value]) => path !== '' && (!path.startsWith('node_modules/') || object(value)?.link === true))) return undefined;
    const identity = packageIdentity(`pkg:npm/${encodeURIComponent(name).replace('%40', '@')}@${encodeURIComponent(version)}`);
    if (native.some(component => packageIdentity(component.purl) === identity)) return undefined;
    const root = inventory.components.find(component => packageIdentity(component.purl) === identity && component.name === name && component.version === version && component.relationship === 'unknown');
    if (!root) return undefined;
    const report = object(raw);
    if (!Array.isArray(report?.components) || !Array.isArray(report.dependencies)) return undefined;
    const reportComponents = report.components;
    const refs = new Set<string>();
    for (const component of reportComponents) {
      const c = object(component);
      if (typeof c?.purl === 'string' && packageIdentity(c.purl) === identity) {
        if (c.name !== name || c.version !== version || typeof c['bom-ref'] !== 'string' || !c['bom-ref']) return undefined;
        refs.add(c['bom-ref']);
      }
    }
    if (refs.size !== 1) return undefined;
    const ref = [...refs][0]!;
    const edges = report.dependencies.map(object);
    if (edges.some(edge => !edge || typeof edge.ref !== 'string' || !Array.isArray(edge.dependsOn) || edge.dependsOn.some(child => typeof child !== 'string'))) return undefined;
    if (edges.some(edge => (edge!.dependsOn as string[]).includes(ref))) return undefined;
    const rootEdges = edges.filter(edge => edge!.ref === ref);
    if (rootEdges.length !== 1) return undefined;
    const directRefs = new Set(rootEdges[0]!.dependsOn as string[]);
    // All directly resolved native dependencies must be represented by outgoing
    // edges. The root is never a substitute for any actual dependency identity.
    if (!native.filter(component => component.direct).every(component => reportComponents.some((value: unknown) => {
      const c = object(value);
      return typeof c?.purl === 'string' && packageIdentity(c.purl) === packageIdentity(component.purl) && typeof c['bom-ref'] === 'string' && directRefs.has(c['bom-ref']);
    }))) return undefined;
    return root.purl;
  } catch { return undefined; }
}

function reconcileRelationships(inventory: ParsedInventory, native: DependencyComponent[]): ParsedInventory {
  if (inventory.relationshipCoverage.unknown === 0) return inventory;
  const byPurl = new Map(native.map(component => [packageIdentity(component.purl), component]));
  const components: DependencyComponent[] = inventory.components.map((component) => {
    if (component.relationship !== 'unknown') return component;
    const matched = byPurl.get(packageIdentity(component.purl));
    if (!matched) return component;
    return { ...component, relationship: matched.direct ? 'direct' : 'transitive', direct: matched.direct };
  });
  return {
    ...inventory,
    components,
    relationshipCoverage: {
      direct: components.filter((component) => component.relationship === 'direct').length,
      transitive: components.filter((component) => component.relationship === 'transitive').length,
      os: components.filter((component) => component.relationship === 'os').length,
      unknown: components.filter((component) => component.relationship === 'unknown').length,
      graphAvailable: inventory.relationshipCoverage.graphAvailable
    }
  };
}

export interface SupplyChainRunner {
  runRepositoryProfile(args: { runId: string; profileId: string; repositoryRoot: string; config: ScannerContext['config']; signal?: AbortSignal }): Promise<RunnerJobResponseV1>;
}

export class SupplyChainScanner implements ScannerPlugin {
  readonly id = 'supply-chain';
  readonly version = '0.4.0';
  constructor(private readonly injectedRunner?: SupplyChainRunner) {}

  private runner(context: ScannerContext): { client: SupplyChainRunner; profileId: string } | undefined {
    const config = context.config.execution?.runner;
    if (!config?.enabled) return undefined;
    const profileId = config.profiles[this.id];
    if (!profileId) throw new Error(`No runner profile configured for ${this.id}`);
    if (this.injectedRunner) return { client: this.injectedRunner, profileId };
    const token = process.env[config.tokenEnv];
    if (!token) throw new Error(`Runner credential is unavailable: ${config.tokenEnv}`);
    if (!config.tenant || !config.project) throw new Error('Runner tenant/project scope is not configured');
    return { client: new RunnerClient({ endpoint: config.endpoint, token, tenant: config.tenant, project: config.project, timeoutMs: config.timeoutMs }), profileId };
  }

  private async runManaged(context: ScannerContext, started: number, detectedAt: string, runner: { client: SupplyChainRunner; profileId: string }): Promise<ScannerResult> {
    const runId = `supply-${randomUUID()}`;
    const scope = context.config.execution.runner;
    if (!scope.tenant || !scope.project) throw new Error('Supply-chain runner requires explicit tenant/project scope');
    // Bind the report to independently captured input bytes, including when a
    // caller injects a runner. Do not infer native inventory from a later live read.
    const capture = async () => {
      context.signal?.throwIfAborted();
      const snapshot = await snapshotRepository(context.repository.root, context.config);
      const dependencyPaths = await discoverDependencyInputPaths(context.repository.root);
      const selected = new Set(snapshot.files.map(file => file.path));
      const missing = dependencyPaths.filter(path => !selected.has(path));
      if (missing.length) throw new Error(`Dependency inventory coverage incomplete: ${missing.length} dependency input(s) omitted from runner snapshot`);
      const nativeFiles = Object.fromEntries(snapshot.files.filter(file => isDependencyInputPath(file.path)).map(file => [file.path, Buffer.from(file.contentBase64, 'base64').toString('utf8')]));
      context.signal?.throwIfAborted();
      const rootInputs = Object.fromEntries(snapshot.files.filter(file => file.path === 'package.json' || file.path === 'package-lock.json').map(file => [file.path, Buffer.from(file.contentBase64, 'base64').toString('utf8')]));
      return { digest: snapshot.digest, dependencyPaths, native: parseDependencyFiles(nativeFiles, detectedAt).components, rootInputs };
    };
    const before = await capture();
    const response = await runner.client.runRepositoryProfile({ runId, profileId: runner.profileId, repositoryRoot: context.repository.root, config: context.config, ...(context.signal ? { signal: context.signal } : {}) });
    if (response.outcome !== 'completed') throw new Error(`Supply-chain execution failed: ${response.errorCode ?? response.outcome}`);
    if (!response.cleanupConfirmed) throw new Error('Supply-chain execution cleanup was not confirmed');
    assertManagedResponse(response, context.now(), runId, runner.profileId, scope);
    if (response.inputDigest !== before.digest) throw new Error('Supply-chain runner input digest does not match local snapshot');
    const after = await capture();
    if (after.digest !== before.digest || JSON.stringify(after.dependencyPaths) !== JSON.stringify(before.dependencyPaths)) {
      throw new Error('Supply-chain repository snapshot changed during execution');
    }
    const syft = artifactJson(response, 'syft.cdx.json');
    const grype = artifactJson(response, 'grype.json');
    const native = before.native;
    const inventory = reconcileRelationships(inventoryFromCycloneDx(syft.raw), native);
    const matches = findingsFromGrype(grype.raw, detectedAt);
    const findings = [...matches.map((item) => item.finding), ...inventory.unresolved.map((item) => unresolvedFinding(item, detectedAt))];
    const stepImages = response.steps.map((step) => `${step.stepId}:${step.imageRef}`).join(';');
    const incompleteReasons: string[] = [];
    const identities = new Map(inventory.components.map(component => [packageIdentity(component.purl), component]));
    const missingNative = native.filter(component => !identities.has(packageIdentity(component.purl)));
    const unmatchedFindings = matches.filter(match => {
      const component = identities.get(packageIdentity(match.componentPurl));
      return !component || component.version !== match.finding.metadata?.version;
    });
    const unknownSeverity = matches.filter(match => match.finding.metadata?.severityKnown !== true &&
      String(match.finding.metadata?.nativeSeverity ?? '').toLowerCase() !== 'negligible');
    if (unknownSeverity.length) incompleteReasons.push(`${unknownSeverity.length} Grype match(es) with unknown severity`);
    if (missingNative.length) incompleteReasons.push(`${missingNative.length} native component identity/identities missing from Syft inventory`);
    if (unmatchedFindings.length) incompleteReasons.push(`${unmatchedFindings.length} Grype match(es) outside Syft inventory`);
    if (inventory.unresolved.length) incompleteReasons.push(`${inventory.unresolved.length} unresolved component(s)`);
    const subjectRoot = verifiedNpmSubjectRoot(syft.raw, before.dependencyPaths, before.rootInputs, inventory, native);
    const unresolvedRelationships = inventory.relationshipCoverage.unknown - (subjectRoot ? 1 : 0);
    if (unresolvedRelationships) incompleteReasons.push(`${unresolvedRelationships} component relationship(s) unresolved`);
    const evidence = [{
      schemaVersion: SCHEMA_VERSION,
      id: stableId('evidence', `${context.repository.commitSha}|supply-chain|${response.inputDigest}|${response.profileDigest}|${response.intelligence?.sha256 ?? response.rulesIdentity}`),
      type: 'supply-chain.scan', scanner: this.id, repository: context.repository.repository, commitSha: context.repository.commitSha, branch: context.repository.branch,
      generatedAt: detectedAt, findingIds: findings.map((finding) => finding.id),
      metadata: {
        provider: 'syft-grype', providerVersion: response.profileVersion ?? response.profileDigest,
        componentCount: inventory.components.length,
        directComponentCount: inventory.relationshipCoverage.direct,
        transitiveComponentCount: inventory.relationshipCoverage.transitive,
        osComponentCount: inventory.relationshipCoverage.os,
        unknownRelationshipCount: unresolvedRelationships,
        firstPartyRootCount: subjectRoot ? 1 : 0, firstPartyRootPurl: subjectRoot ?? null,
        dependencyGraphAvailable: inventory.relationshipCoverage.graphAvailable || Boolean(subjectRoot),
        ecosystems: [...new Set(inventory.components.map((component) => component.ecosystem))].sort().join(','),
        unresolvedComponentCount: inventory.unresolved.length, matchCount: matches.length,
        coverageComplete: incompleteReasons.length === 0,
        dependencyInputCount: before.dependencyPaths.length, nativeComponentCount: native.length, missingNativeComponentCount: missingNative.length, unmatchedGrypeMatchCount: unmatchedFindings.length,
        runId,
        coverageLimitations: incompleteReasons.join('; '),
        inputDigest: response.inputDigest, profileId: response.profileId, profileVersion: response.profileVersion ?? 'unknown', profileDigest: response.profileDigest, rulesIdentity: response.rulesIdentity,
        syftReportSha256: syft.sha256, grypeReportSha256: grype.sha256, imageIdentities: stepImages, cleanupConfirmed: response.cleanupConfirmed,
        intelligenceProvider: response.intelligence?.provider ?? 'unavailable-in-injected-runner', intelligenceId: response.intelligence?.id ?? response.rulesIdentity, intelligenceSchema: response.intelligence?.schema ?? 'unknown',
        intelligenceBuiltAt: response.intelligence?.builtAt ?? null, intelligenceImportedAt: response.intelligence?.importedAt ?? null, intelligenceSha256: response.intelligence?.sha256 ?? null,
        intelligenceMaxAgeHours: response.intelligence?.maxAgeHours ?? null,
        intelligenceSources: response.intelligence?.sources.join(',') ?? ''
      }
    }];
    return {
      scanner: this.id,
      findings,
      evidence,
      durationMs: Math.round(performance.now() - started),
      ...(incompleteReasons.length ? { status: 'failed' as const, error: `Dependency inventory coverage incomplete: ${incompleteReasons.join('; ')}` } : {})
    };
  }

  private async runImported(context: ScannerContext, started: number, detectedAt: string): Promise<ScannerResult> {
    const syft = await readJson(context.repository.root, 'syft.cdx.json');
    const grype = await readJson(context.repository.root, 'grype.json');
    if (syft === undefined && grype === undefined) return { scanner: this.id, findings: [], evidence: [], durationMs: Math.round(performance.now() - started), status: 'skipped', error: 'Managed supply-chain runner is disabled and no operator-produced Syft/Grype reports are available' };
    if (syft === undefined || grype === undefined) throw new Error('Syft and Grype reports are required together');
    safePath(context.repository.root, 'syft.cdx.json'); safePath(context.repository.root, 'grype.json');
    const binding = await readJson(context.repository.root, 'binding.json');
    if (!binding || typeof binding !== 'object' || Array.isArray(binding)) throw new Error('Supply-chain binding manifest is required');
    const b = binding as Record<string, unknown>;
    if (b.commitSha !== context.repository.commitSha || b.repository !== context.repository.repository || typeof b.inputDigest !== 'string' || b.provider !== 'syft-grype') throw new Error('Supply-chain report binding mismatch');
    const syftBytes = await readFile(safePath(context.repository.root, 'syft.cdx.json'));
    const grypeBytes = await readFile(safePath(context.repository.root, 'grype.json'));
    if (typeof b.syftSha256 === 'string' && sha256(syftBytes) !== b.syftSha256) throw new Error('Supply-chain Syft report hash mismatch');
    if (typeof b.grypeSha256 === 'string' && sha256(grypeBytes) !== b.grypeSha256) throw new Error('Supply-chain Grype report hash mismatch');
    const inventory = reconcileRelationships(inventoryFromCycloneDx(syft), (await discoverDependencies(context.repository.root, detectedAt)).components);
    const matches = findingsFromGrype(grype, detectedAt);
    const findings = [...matches.map((item) => item.finding), ...inventory.unresolved.map((item) => unresolvedFinding(item, detectedAt))];
    const incompleteReasons: string[] = [];
    // Generic customer-supplied report imports preserve backward compatibility: unresolved package
    // identities fail closed, while absent relationship graphs remain explicitly visible evidence.
    // The shipped managed profile is stricter and fails when direct/transitive scope is unresolved.
    if (inventory.unresolved.length) incompleteReasons.push(`${inventory.unresolved.length} unresolved component(s)`);
    return {
      scanner: this.id,
      findings,
      evidence: [{
        schemaVersion: SCHEMA_VERSION,
        id: stableId('evidence', `${context.repository.commitSha}|supply-chain|${String(b.inputDigest)}`),
        type: 'supply-chain.scan', scanner: this.id, repository: context.repository.repository, commitSha: context.repository.commitSha, branch: context.repository.branch, generatedAt: detectedAt, findingIds: findings.map((finding) => finding.id),
        metadata: {
          provider: 'syft-grype-import', providerVersion: typeof b.providerVersion === 'string' ? b.providerVersion : 'unknown',
          componentCount: inventory.components.length,
          directComponentCount: inventory.relationshipCoverage.direct,
          transitiveComponentCount: inventory.relationshipCoverage.transitive,
          osComponentCount: inventory.relationshipCoverage.os,
          unknownRelationshipCount: inventory.relationshipCoverage.unknown,
          dependencyGraphAvailable: inventory.relationshipCoverage.graphAvailable,
          unresolvedComponentCount: inventory.unresolved.length, matchCount: matches.length,
          coverageComplete: incompleteReasons.length === 0, coverageLimitations: incompleteReasons.join('; '),
          inputDigest: String(b.inputDigest), syftReportSha256: sha256(syftBytes), grypeReportSha256: sha256(grypeBytes)
        }
      }],
      durationMs: Math.round(performance.now() - started),
      ...(incompleteReasons.length ? { status: 'failed' as const, error: `Dependency inventory coverage incomplete: ${incompleteReasons.join('; ')}` } : {})
    };
  }

  async scan(context: ScannerContext): Promise<ScannerResult> {
    const started = performance.now(); const detectedAt = context.now().toISOString();
    const runner = this.runner(context);
    return runner ? this.runManaged(context, started, detectedAt, runner) : this.runImported(context, started, detectedAt);
  }
}
