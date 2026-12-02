import { randomUUID } from 'node:crypto';
import { relative } from 'node:path';
import { realpath } from 'node:fs/promises';
import { discoverFiles } from '../../core/files.js';
import { snapshotRepository } from '../../execution/snapshot.js';
import { matchesAny } from '../../utils/glob.js';
import { SCHEMA_VERSION, type ScannerContext, type ScannerPlugin, type ScannerResult } from '../../core/types.js';
import type { RunnerJobResponseV1 } from '../../execution/contracts.js';
import { immutableImageDigest, sha256, validateProfileId } from '../../execution/contracts.js';
import { RunnerClient } from '../../execution/runner-client.js';
import { stableId } from '../../utils/hash.js';
import { type GovernedAnalyzerDescriptor, validateGovernedAnalyzerDescriptor } from './contracts.js';
import { managedCoverageFromSarif, managedFindingsFromSarif } from './sarif.js';

export interface GovernedAnalyzerRunner {
  runRepositoryProfile(args: { runId: string; profileId: string; repositoryRoot: string; config: ScannerContext['config']; signal?: AbortSignal; history?: { expectedHead: string } }): Promise<RunnerJobResponseV1>;
}

function requireHex(value: unknown, label: string): string {
  if (typeof value !== 'string' || !/^[a-f\d]{64}$/i.test(value)) throw new Error(`Managed analyzer ${label} missing/invalid`);
  return value.toLowerCase();
}

/**
 * A governed scanner is never a host-side subprocess. Execution is delegated to
 * the existing pinned-image, non-root, no-network worker. The legacy generic
 * SARIF importer is deliberately unaffected by this opt-in implementation.
 */
export class GovernedAnalyzerScanner implements ScannerPlugin {
  readonly id: string;
  readonly version: string;
  private readonly descriptor: GovernedAnalyzerDescriptor;

  constructor(descriptor: GovernedAnalyzerDescriptor, private readonly injectedRunner?: GovernedAnalyzerRunner) {
    this.descriptor = validateGovernedAnalyzerDescriptor(descriptor);
    this.id = descriptor.id;
    this.version = descriptor.version;
  }

  async scan(context: ScannerContext): Promise<ScannerResult> {
    const started = performance.now();
    const settings = context.config.execution.runner;
    if (!settings.enabled) return {
      scanner: this.id, findings: [], evidence: [], durationMs: Math.round(performance.now() - started),
      status: 'skipped', error: 'governed scanner worker is not enabled'
    };
    const profileId = settings.profiles[this.id];
    if (!profileId) throw new Error(`No runner profile configured for ${this.id}`);
    validateProfileId(profileId);
    if (!settings.tenant || !settings.project) throw new Error('Managed analyzer requires explicit tenant/project scope');
    const runner = this.injectedRunner ?? (() => {
      const token = process.env[settings.tokenEnv];
      if (!token) throw new Error(`Runner credential is unavailable: ${settings.tokenEnv}`);
      return new RunnerClient({
        endpoint: settings.endpoint, token, tenant: settings.tenant,
        project: settings.project, timeoutMs: settings.timeoutMs
      });
    })();
    context.signal?.throwIfAborted();
    // Retain only the digest and paths between captures, not the snapshot payload.
    const root = await realpath(context.repository.root);
    const capture = async () => {
      context.signal?.throwIfAborted();
      const snapshot = await snapshotRepository(root, context.config);
      const allSelected = await discoverFiles(root, { ...context.config, scan: { ...context.config.scan, maxFileBytes: Number.MAX_SAFE_INTEGER } });
      const paths = snapshot.files.map(file => file.path);
      const included = new Set(paths);
      if (allSelected.some(file => {
        const path = relative(root, file).replace(/\\/g, '/');
        return !included.has(path) && matchesAny(path, [...this.descriptor.applicableFileGlobs]);
      })) throw new Error('Managed analyzer coverage incomplete: applicable files omitted from snapshot');
      context.signal?.throwIfAborted();
      return { digest: snapshot.digest, paths };
    };
    const before = await capture();
    const runId = `${this.id}-${randomUUID()}`;
    const response = await runner.runRepositoryProfile({ runId, profileId, repositoryRoot: context.repository.root, config: context.config, ...(context.signal ? { signal: context.signal } : {}) });
    if (response.schemaVersion !== 1 || response.runId !== runId || response.profileId !== profileId ||
        response.scope?.tenant !== settings.tenant || response.scope?.project !== settings.project) {
      throw new Error('Managed analyzer response identity/scope mismatch');
    }
    if (response.outcome !== 'completed' || response.cleanupConfirmed !== true) throw new Error(`Managed analyzer execution incomplete: ${response.errorCode ?? response.outcome}`);
    const profileDigest = requireHex(response.profileDigest, 'profile digest');
    const inputDigest = requireHex(response.inputDigest, 'input digest');
    if (inputDigest !== before.digest) throw new Error('Managed analyzer input digest does not match local snapshot');
    context.signal?.throwIfAborted();
    const after = await capture();
    if (after.digest !== before.digest) throw new Error('Managed analyzer repository snapshot changed during execution');
    if (!response.profileVersion?.trim() || !response.rulesIdentity?.trim()) throw new Error('Managed analyzer profile/rules provenance incomplete');
    const steps = response.steps.filter((item) => item.stepId === this.descriptor.stepId);
    if (response.steps.length !== 1 || steps.length !== 1) throw new Error('Managed analyzer runner step identity mismatch');
    const step = steps[0]!;
    const expectedImageDigest = immutableImageDigest(this.descriptor.imageRef)!;
    if (step.imageRef !== this.descriptor.imageRef || requireHex(step.imageDigest, 'image digest') !== expectedImageDigest ||
        step.outcome !== 'completed' || !this.descriptor.acceptedExitCodes.includes(step.exitCode ?? -1)) {
      throw new Error('Managed analyzer image/step/exit identity mismatch');
    }
    const artifacts = response.artifacts.filter((item) => item.name === this.descriptor.output);
    if (response.artifacts.length !== 1 || artifacts.length !== 1) throw new Error('Managed analyzer output artifact identity mismatch');
    const artifact = artifacts[0]!;
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(artifact.contentBase64) || artifact.contentBase64.length % 4 !== 0) throw new Error('Managed analyzer artifact encoding invalid');
    const bytes = Buffer.from(artifact.contentBase64, 'base64');
    if (bytes.length !== artifact.bytes || bytes.length === 0 || bytes.length > 32 * 1024 * 1024 || sha256(bytes) !== requireHex(artifact.sha256, 'artifact sha256')) {
      throw new Error('Managed analyzer artifact integrity failure');
    }
    let raw: unknown;
    try { raw = JSON.parse(bytes.toString('utf8')) as unknown; }
    catch { throw new Error('Managed analyzer generated invalid SARIF JSON'); }
    const at = context.now().toISOString();
    const findings = managedFindingsFromSarif({ raw, scannerId: this.id, toolName: this.descriptor.toolName, runId, commitSha: context.repository.commitSha, detectedAt: at });
    const coverage = managedCoverageFromSarif(raw, before.paths, this.descriptor.applicableFileGlobs);
    if (findings.some(finding => finding.location && !coverage.analyzedPaths.has(finding.location.path))) {
      throw new Error('Managed analyzer finding location does not belong to analyzed inputs');
    }
    const incomplete = 'Managed analyzer coverage incomplete or zero analyzed inputs';
    return {
      scanner: this.id, findings, ...(coverage.complete ? {} : { status: 'failed' as const, error: incomplete, failure: { category: 'coverage' as const, message: incomplete } }), durationMs: Math.round(performance.now() - started),
      evidence: [{
        schemaVersion: SCHEMA_VERSION,
        id: stableId('evidence', `${context.repository.commitSha}|${this.id}|${runId}|${inputDigest}|${artifact.sha256}`),
        type: 'sast.scan', scanner: this.id,
        repository: context.repository.repository, commitSha: context.repository.commitSha,
        branch: context.repository.branch, generatedAt: at, findingIds: findings.map((finding) => finding.id),
        metadata: {
          coverageContract: 'sentrycode.file-coverage.v1', coverageScope: 'selected-regular-file-snapshot', applicabilityGlobs: JSON.stringify(this.descriptor.applicableFileGlobs), coverageState: coverage.complete ? 'complete' : 'partial', discoveredFiles: coverage.discoveredFiles, unsupportedFiles: coverage.unsupportedFiles, skippedFiles: coverage.skippedFiles, analyzedFiles: coverage.analyzedFiles, analyzedProjects: coverage.analyzedProjects,
          excludedFiles: coverage.excludedFiles, tool: this.descriptor.toolName, scannerVersion: this.version,
          imageRef: step.imageRef, imageDigest: expectedImageDigest,
          runId, inputDigest, profileId, profileVersion: response.profileVersion,
          profileDigest, rulesIdentity: response.rulesIdentity, resultDigest: artifact.sha256,
          nativeExitCode: step.exitCode, findingCount: findings.length
        }
      }]
    };
  }
}
