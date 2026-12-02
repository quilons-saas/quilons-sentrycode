import type { SentryCodeConfig } from '../core/types.js';
import type { RunnerInputPayload, RunnerJobRequestV1, RunnerJobResponseV1 } from './contracts.js';
import { RUNNER_API_VERSION, sha256, validateRunId } from './contracts.js';
import { snapshotRepository } from './snapshot.js';
import { appendBoundedGitHistory } from './history-snapshot.js';

export interface RunnerClientOptions {
  endpoint: string;
  token: string;
  tenant: string;
  project: string;
  timeoutMs: number;
  /** Bound decoded HTTP response bytes, including base64 artifacts. */
  maxResponseBytes?: number;
}

function assertHexSha256(value: unknown, label: string): string {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/i.test(value)) throw new Error(`Runner returned invalid ${label}`);
  return value.toLowerCase();
}

function assertResponse(value: unknown, request: RunnerJobRequestV1): RunnerJobResponseV1 {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Runner returned malformed response');
  const result = value as RunnerJobResponseV1;
  if (result.schemaVersion !== RUNNER_API_VERSION || result.runId !== request.runId || result.profileId !== request.profileId || result.inputDigest !== request.input.digest) {
    throw new Error('Runner response binding mismatch');
  }
  if (result.scope?.tenant !== request.scope.tenant || result.scope?.project !== request.scope.project) throw new Error('Runner response scope mismatch');
  if (!['completed', 'failed', 'cancelled', 'timeout'].includes(result.outcome)) throw new Error('Runner returned invalid outcome');
  assertHexSha256(result.profileDigest, 'profile digest');
  if (typeof result.rulesIdentity !== 'string' || !result.rulesIdentity.trim()) throw new Error('Runner returned invalid rules identity');
  if (!Array.isArray(result.artifacts) || !Array.isArray(result.steps) || !Array.isArray(result.events) || typeof result.cleanupConfirmed !== 'boolean') throw new Error('Runner response is incomplete');
  const artifactNames = new Set<string>();
  for (const artifact of result.artifacts) {
    if (!artifact || typeof artifact.name !== 'string' || !artifact.name || artifactNames.has(artifact.name)) throw new Error('Runner returned invalid or duplicate artifact identity');
    artifactNames.add(artifact.name);
    const content = Buffer.from(artifact.contentBase64, 'base64');
    if (content.length !== artifact.bytes || sha256(content) !== assertHexSha256(artifact.sha256, `artifact digest for ${artifact.name}`)) throw new Error(`Runner artifact integrity failure: ${artifact.name}`);
  }
  if (result.outcome === 'completed' && !result.cleanupConfirmed) throw new Error('Runner completed without cleanup confirmation');
  if (result.intelligence) {
    assertHexSha256(result.intelligence.sha256, 'intelligence digest');
    if (!Number.isFinite(result.intelligence.maxAgeHours) || result.intelligence.maxAgeHours <= 0) throw new Error('Runner returned invalid intelligence freshness policy');
  }
  return result;
}

// The worker defaults to 64 MiB total raw artifacts. Base64 and JSON
// overhead fit inside this 128 MiB transport ceiling. Bound decoded bytes
// independently of Content-Length (which may describe compressed content).
const MAX_RUNNER_RESPONSE_BYTES = 128 * 1024 * 1024;
async function readBoundedResponse(response: Response, maxBytes: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks: Buffer[] = [];
  let total = 0;
  let complete = false;
  try {
    const length = response.headers.get('content-length');
    if (length !== null && /^\d+$/.test(length) && Number(length) > maxBytes) throw new Error('Runner response exceeds byte limit');
    while (true) {
      const { done, value } = await reader.read();
      if (done) { complete = true; break; }
      total += value.byteLength;
      if (total > maxBytes) throw new Error('Runner response exceeds byte limit');
      chunks.push(Buffer.from(value));
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, total));
  } finally {
    if (!complete) await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

function parsedJson(body: string): unknown | undefined {
  if (!body.trim()) return undefined;
  try { return JSON.parse(body) as unknown; } catch { return undefined; }
}

export class RunnerClient {
  constructor(private readonly options: RunnerClientOptions) {
    if (!/^https?:\/\//.test(options.endpoint)) throw new Error('Runner endpoint must be HTTP(S)');
    if (!options.token) throw new Error('Runner token is required');
    if (!options.tenant || !options.project) throw new Error('Runner tenant/project scope is required');
    if (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0 || options.timeoutMs > 2_147_483_647) throw new Error('Runner timeout must be positive and within the timer limit');
    const limit = options.maxResponseBytes ?? MAX_RUNNER_RESPONSE_BYTES;
    if (!Number.isSafeInteger(limit) || limit <= 0 || limit > MAX_RUNNER_RESPONSE_BYTES) throw new Error('Runner response byte limit is invalid');
  }

  private async cancelRun(runId: string): Promise<void> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), Math.min(5_000, this.options.timeoutMs));
    try {
      const response = await fetch(new URL(`/v1/jobs/${encodeURIComponent(runId)}`, this.options.endpoint), {
        method: 'DELETE',
        headers: { authorization: `Bearer ${this.options.token}` },
        signal: controller.signal
      });
      // 404 is safe: either the request never reached the runner or the job already completed/cleaned up.
      await response.body?.cancel().catch(() => undefined);
      if (!response.ok && response.status !== 404) throw new Error(`Runner cancellation failed (${response.status})`);
    } finally {
      clearTimeout(timeout);
    }
  }

  async runRepositoryProfile(args: { runId: string; profileId: string; repositoryRoot: string; config: SentryCodeConfig; signal?: AbortSignal; history?: { expectedHead: string } }): Promise<RunnerJobResponseV1> {
    validateRunId(args.runId);
    // Do not submit a job that was cancelled before or during local capture.
    const ensureActive = () => { if (args.signal?.aborted) throw new Error('Runner request cancelled'); };
    ensureActive();
    const baseInput = await snapshotRepository(args.repositoryRoot, args.config);
    ensureActive();
    const input = args.history ? await appendBoundedGitHistory(args.repositoryRoot, baseInput, args.history.expectedHead) : baseInput;
    ensureActive();
    return this.runCapturedProfile({ runId: args.runId, profileId: args.profileId, input, ...(args.signal ? { signal: args.signal } : {}) });
  }

  /** Execute an already independently captured input through the existing authenticated transport. */
  async runCapturedProfile(args: { runId: string; profileId: string; input: RunnerInputPayload; signal?: AbortSignal }): Promise<RunnerJobResponseV1> {
    validateRunId(args.runId);
    if (args.signal?.aborted) throw new Error('Runner request cancelled');
    const request: RunnerJobRequestV1 = { schemaVersion: RUNNER_API_VERSION, runId: args.runId, scope: { tenant: this.options.tenant, project: this.options.project }, profileId: args.profileId, input: args.input };
    const controller = new AbortController();
    let timedOut = false;
    let externallyCancelled = false;
    let mayOwnRemoteJob = true;
    const timeout = setTimeout(() => { timedOut = true; controller.abort(new Error('Runner request timed out')); }, this.options.timeoutMs);
    const onAbort = () => { externallyCancelled = true; controller.abort(args.signal?.reason ?? new Error('Runner request cancelled')); };
    if (args.signal) args.signal.addEventListener('abort', onAbort, { once: true });
    if (args.signal?.aborted) onAbort();
    try {
      const response = await fetch(new URL('/v1/jobs', this.options.endpoint), {
        method: 'POST',
        headers: { authorization: `Bearer ${this.options.token}`, 'content-type': 'application/json' },
        body: JSON.stringify(request),
        signal: controller.signal
      });
      // A definite HTTP rejection (notably a duplicate ID) must not cancel
      // another caller's existing job. 422 can be a bound execution outcome.
      if (response.status >= 400 && response.status < 500 && response.status !== 422) mayOwnRemoteJob = false;
      const body = await readBoundedResponse(response, this.options.maxResponseBytes ?? MAX_RUNNER_RESPONSE_BYTES);
      if (controller.signal.aborted) throw new Error('Runner request cancelled');
      const parsed = parsedJson(body);
      // Execution failures are intentionally returned as a bound RunnerJobResponse with HTTP 422.
      // Preserve that typed outcome so the scanner can distinguish findings from execution failure.
      if (response.ok || response.status === 422) {
        try { return assertResponse(parsed, request); }
        catch (error) {
          if (response.ok) throw error;
        }
      }
      throw new Error(`Runner request failed (${response.status}): ${body.slice(0, 512)}`);
    } catch (error) {
      if (mayOwnRemoteJob) await this.cancelRun(args.runId).catch(() => undefined);
      if (controller.signal.aborted) {
        if (timedOut) throw new Error(`Runner request timed out after ${this.options.timeoutMs}ms`);
        if (externallyCancelled) throw new Error('Runner request cancelled');
      }
      throw error;
    } finally {
      clearTimeout(timeout);
      if (args.signal) args.signal.removeEventListener('abort', onAbort);
    }
  }
}
