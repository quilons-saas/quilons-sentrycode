import { spawn } from 'node:child_process';
import { GOSEC_WORKER } from './gosec-worker.js';
import { ESLINT_WORKER } from './eslint-worker.js';
import { SONDA_WORKER } from './sonda-worker.js';
import { CLANG_WORKER } from './clang-worker.js';
import { TRIVY_WORKER } from './trivy-worker.js';
import { randomUUID } from 'node:crypto';
import { chmod, chown, lstat, mkdir, readFile, realpath, rm } from 'node:fs/promises';
import { relative, resolve, sep } from 'node:path';
import type { LoadedRunnerProfile, RunnerArtifact, RunnerEvent, RunnerOutcome, RunnerStepIdentity } from './contracts.js';
import { immutableImageDigest, RUNNER_LABEL_PREFIX, sha256, validateRunId } from './contracts.js';

export interface DockerExecutorOptions {
  dockerBinary?: string;
  installationId: string;
  epoch: string;
  inputDirectory: string;
  outputDirectory: string;
  profileDirectory: string;
  workVolumeName?: string;
  profileVolumeName?: string;
  workVolumeRoot?: string;
  profileVolumeRoot?: string;
  cpuLimit?: number;
  memoryLimit?: string;
  pidsLimit?: number;
  maxLogBytes?: number;
  maxArtifactBytes?: number;
}

interface CommandResult { code: number; stdout: string; stderr: string; outputLimited: boolean }

function boundedAppend(current: Buffer[], chunk: Buffer, state: { bytes: number; limited: boolean }, maxBytes: number): void {
  if (state.limited) return;
  const remaining = maxBytes - state.bytes;
  if (remaining <= 0) { state.limited = true; return; }
  current.push(chunk.subarray(0, remaining));
  state.bytes += Math.min(chunk.length, remaining);
  if (chunk.length > remaining) state.limited = true;
}

async function runCommand(binary: string, args: string[], maxBytes: number): Promise<CommandResult> {
  return new Promise((resolveResult, reject) => {
    const child = spawn(binary, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const outState = { bytes: 0, limited: false };
    const errState = { bytes: 0, limited: false };
    child.stdout.on('data', (chunk: Buffer) => boundedAppend(out, chunk, outState, maxBytes));
    child.stderr.on('data', (chunk: Buffer) => boundedAppend(err, chunk, errState, maxBytes));
    child.once('error', reject);
    child.once('close', (code) => resolveResult({
      code: code ?? -1,
      stdout: Buffer.concat(out).toString('utf8'),
      stderr: Buffer.concat(err).toString('utf8'),
      outputLimited: outState.limited || errState.limited
    }));
  });
}

function safeName(value: string): string { return value.replace(/[^A-Za-z0-9_.-]/g, '-').slice(0, 48); }

export function boundedScannerLog(value: string, maxLength = 512): string {
  const singleLine = value.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  if (!singleLine) return '';
  return singleLine.length <= maxLength ? singleLine : `${singleLine.slice(0, Math.max(0, maxLength - 3))}...`;
}

export function ownershipFallbackAllowed(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const code = (error as NodeJS.ErrnoException).code;
  return code === 'EPERM' || code === 'EACCES';
}

export async function prepareWorkerOutputDirectory(
  directory: string,
  platform: NodeJS.Platform = process.platform,
  changeOwner: (path: string, uid: number, gid: number) => Promise<void> = chown,
  changeMode: (path: string, mode: number) => Promise<void> = chmod
): Promise<'owned' | 'portable-permissions'> {
  await mkdir(directory, { recursive: true, mode: 0o770 });
  await changeMode(directory, 0o770).catch(() => undefined);

  if (platform === 'win32') return 'portable-permissions';

  try {
    await changeOwner(directory, 65532, 65532);
    return 'owned';
  } catch (error) {
    if (!ownershipFallbackAllowed(error)) throw error;

    // Some containerized named-volume backends permit chmod but reject chown
    // even for the installation runner running as root. The directory is
    // per-run and mounted only into the isolated scanner worker as /output.
    // Keep the worker non-root and grant write access only at this job-local
    // boundary rather than escalating the scanner container to root.
    await changeMode(directory, 0o777);
    return 'portable-permissions';
  }
}

export function dockerMountArgs(options: DockerExecutorOptions, includeLegacyTmpfs = true): string[] {
  const legacyTmpfs = includeLegacyTmpfs ? ['--mount', 'type=tmpfs,dst=/tmp,tmpfs-size=67108864,tmpfs-mode=1777'] : [];
  const volumeSubpath = (absolute: string, root: string, label: string): string => {
    const normalized = absolute.replace(/\\/g, '/');
    const normalizedRoot = root.replace(/\\/g, '/').replace(/\/$/, '');
    if (!normalized.startsWith(`${normalizedRoot}/`)) throw new Error(`${label} is outside configured volume root`);
    const subpath = normalized.slice(normalizedRoot.length + 1);
    if (!subpath || subpath === '..' || subpath.startsWith('../') || subpath.includes('/../')) throw new Error(`Invalid ${label} volume subpath`);
    return subpath;
  };
  if (options.workVolumeName) {
    const workRoot = options.workVolumeRoot ?? '/runner-work';
    const inputSubpath = volumeSubpath(options.inputDirectory, workRoot, 'input');
    const outputSubpath = volumeSubpath(options.outputDirectory, workRoot, 'output');
    // The job output directory is prepared by the runner. Never populate it
    // from image contents or replace its ownership/mode with image metadata.
    const args = [
      ...legacyTmpfs,
      '--mount', `type=volume,src=${options.workVolumeName},dst=/input,volume-subpath=${inputSubpath},readonly`,
      '--mount', `type=volume,src=${options.workVolumeName},dst=/output,volume-subpath=${outputSubpath},volume-nocopy`
    ];
    if (options.profileVolumeName) {
      const profileRoot = options.profileVolumeRoot ?? '/runner-profiles';
      const profileSubpath = volumeSubpath(options.profileDirectory, profileRoot, 'profile');
      args.push('--mount', `type=volume,src=${options.profileVolumeName},dst=/profile,volume-subpath=${profileSubpath},readonly`);
    } else {
      args.push('--mount', `type=bind,src=${options.profileDirectory},dst=/profile,readonly`);
    }
    return args;
  }
  return [
    ...legacyTmpfs,
    '--mount', `type=bind,src=${options.inputDirectory},dst=/input,readonly`,
    '--mount', `type=bind,src=${options.outputDirectory},dst=/output`,
    '--mount', `type=bind,src=${options.profileDirectory},dst=/profile,readonly`
  ];
}

/** Only exact controlled worker identities receive their tested resource envelope. */
export function workerResourceArgs(imageRef: string, options: DockerExecutorOptions): string[] {
  if (imageRef === TRIVY_WORKER.imageRef) return ['--cpus','2','--memory','2g','--pids-limit','128','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777'];
  if (imageRef === SONDA_WORKER.imageRef) return ['--cpus','2','--memory','2g','--pids-limit','128','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777'];
  if (imageRef === CLANG_WORKER.imageRef) return ['--cpus','2','--memory','2g','--pids-limit','128','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777'];
  if (imageRef === ESLINT_WORKER.imageRef) return ['--cpus','2','--memory','2g','--pids-limit','128','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777'];
  if (imageRef === GOSEC_WORKER.imageRef) return ['--cpus','2','--memory','2g','--pids-limit','128','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=768m'];
  return ['--cpus',String(options.cpuLimit ?? 0.5),'--memory',options.memoryLimit ?? '256m','--pids-limit',String(options.pidsLimit ?? 32),'--tmpfs','/tmp:rw,noexec,nosuid,size=64m'];
}

/** Controlled ESLint uses the exact verified local manifest, not a mutable tag.
 * Only the exact ESLint profile may use this local manifest. Never pull a substitute. */
export function workerImageArgs(imageRef: string): string[] {
  if (imageRef === TRIVY_WORKER.imageRef) return ['--pull','never',TRIVY_WORKER.imageRef];
  if (imageRef === SONDA_WORKER.imageRef) return ['--pull','never',SONDA_WORKER.imageRef];
  if (imageRef === CLANG_WORKER.imageRef) return ['--pull','never',CLANG_WORKER.imageRef];
  return imageRef === ESLINT_WORKER.imageRef ? ['--pull','never',ESLINT_WORKER.imageRef] : [imageRef];
}

/** Docker container Image can denote the config or manifest; require the manifest descriptor too. */
export function eslintContainerIdentityMatches(value: string): boolean {
  const match = /^(\S+)\s+([\s\S]+)$/.exec(value.trim());
  if (!match) return false;
  const manifest = `sha256:${ESLINT_WORKER.imageDigest}`;
  const config = `sha256:${ESLINT_WORKER.imageConfigDigest}`;
  if (match[1] !== manifest && match[1] !== config) return false;
  try {
    const descriptor: unknown = JSON.parse(match[2]!);
    return typeof descriptor === 'object' && descriptor !== null && 'digest' in descriptor && descriptor.digest === manifest;
  } catch { return false; }
}

export function trivyContainerIdentityMatches(value: string): boolean {
  const match = /^(\S+)\s+([\s\S]+)$/.exec(value.trim());
  if (!match) return false;
  const manifest = `sha256:${TRIVY_WORKER.imageDigest}`;
  const config = `sha256:${TRIVY_WORKER.imageConfigDigest}`;
  if (match[1] !== manifest && match[1] !== config) return false;
  try {
    const descriptor: unknown = JSON.parse(match[2]!);
    return typeof descriptor === 'object' && descriptor !== null && 'digest' in descriptor && descriptor.digest === manifest;
  } catch { return false; }
}

export function clangContainerIdentityMatches(value: string): boolean {
  const match = /^(\S+)\s+([\s\S]+)$/.exec(value.trim());
  if (!match) return false;
  const manifest = `sha256:${CLANG_WORKER.imageDigest}`;
  const config = `sha256:${CLANG_WORKER.imageConfigDigest}`;
  if (match[1] !== manifest && match[1] !== config) return false;
  try {
    const descriptor: unknown = JSON.parse(match[2]!);
    return typeof descriptor === 'object' && descriptor !== null && 'digest' in descriptor && descriptor.digest === manifest;
  } catch { return false; }
}

export function sondaContainerIdentityMatches(value: string): boolean {
  const match = /^(\S+)\s+([\s\S]+)$/.exec(value.trim());
  if (!match) return false;
  const manifest = `sha256:${SONDA_WORKER.imageDigest}`;
  const config = `sha256:${SONDA_WORKER.imageConfigDigest}`;
  if (match[1] !== manifest && match[1] !== config) return false;
  try {
    const descriptor: unknown = JSON.parse(match[2]!);
    return typeof descriptor === 'object' && descriptor !== null && 'digest' in descriptor && descriptor.digest === manifest;
  } catch { return false; }
}

export class DockerWorkerExecutor {
  private readonly docker: string;
  private readonly maxLogBytes: number;
  private readonly maxArtifactBytes: number;

  constructor(private readonly options: DockerExecutorOptions) {
    this.docker = options.dockerBinary ?? 'docker';
    this.maxLogBytes = options.maxLogBytes ?? 2 * 1024 * 1024;
    this.maxArtifactBytes = options.maxArtifactBytes ?? 64 * 1024 * 1024;
  }

  private labels(runId: string, stepId?: string): string[] {
    const values: Record<string, string> = {
      [`${RUNNER_LABEL_PREFIX}.runner`]: 'true',
      [`${RUNNER_LABEL_PREFIX}.installation`]: this.options.installationId,
      [`${RUNNER_LABEL_PREFIX}.epoch`]: this.options.epoch,
      [`${RUNNER_LABEL_PREFIX}.run`]: runId
    };
    if (stepId) values[`${RUNNER_LABEL_PREFIX}.step`] = stepId;
    return Object.entries(values).flatMap(([key, value]) => ['--label', `${key}=${value}`]);
  }

  async cleanupRun(runId: string): Promise<boolean> {
    validateRunId(runId);
    const query = await runCommand(this.docker, ['ps', '-aq', '--filter', `label=${RUNNER_LABEL_PREFIX}.installation=${this.options.installationId}`, '--filter', `label=${RUNNER_LABEL_PREFIX}.run=${runId}`], 128 * 1024);
    if (query.code !== 0) return false;
    const ids = query.stdout.split(/\s+/).filter(Boolean);
    if (ids.length) {
      const removed = await runCommand(this.docker, ['rm', '-f', ...ids], 128 * 1024);
      if (removed.code !== 0) return false;
    }
    const verify = await runCommand(this.docker, ['ps', '-aq', '--filter', `label=${RUNNER_LABEL_PREFIX}.installation=${this.options.installationId}`, '--filter', `label=${RUNNER_LABEL_PREFIX}.run=${runId}`], 128 * 1024);
    return verify.code === 0 && !verify.stdout.trim();
  }

  async recoverStaleWorkers(): Promise<number> {
    const query = await runCommand(this.docker, ['ps', '-aq', '--filter', `label=${RUNNER_LABEL_PREFIX}.runner=true`, '--filter', `label=${RUNNER_LABEL_PREFIX}.installation=${this.options.installationId}`], 256 * 1024);
    if (query.code !== 0) throw new Error(`Unable to enumerate runner-owned workers: ${query.stderr.trim() || query.stdout.trim()}`);
    const ids = query.stdout.split(/\s+/).filter(Boolean);
    if (!ids.length) return 0;
    const removed = await runCommand(this.docker, ['rm', '-f', ...ids], 256 * 1024);
    if (removed.code !== 0) throw new Error(`Unable to remove stale runner-owned workers: ${removed.stderr.trim() || removed.stdout.trim()}`);
    return ids.length;
  }

  async execute(runId: string, profile: LoadedRunnerProfile, signal?: AbortSignal): Promise<{
    outcome: RunnerOutcome;
    errorCode?: string;
    steps: RunnerStepIdentity[];
    artifacts: RunnerArtifact[];
    events: RunnerEvent[];
    cleanupConfirmed: boolean;
  }> {
    validateRunId(runId);
    if (profile.manifest.id === ESLINT_WORKER.profileId || profile.manifest.steps.some(step => step.imageRef === ESLINT_WORKER.imageRef)) {
      if (profile.manifest.id !== ESLINT_WORKER.profileId || profile.profileDigest !== ESLINT_WORKER.profileDigest || profile.manifest.version !== ESLINT_WORKER.profileVersion || profile.manifest.rulesIdentity !== ESLINT_WORKER.rulesIdentity || profile.manifest.steps.length !== 1 || profile.manifest.steps[0]?.imageRef !== ESLINT_WORKER.imageRef) throw new Error('Exact controlled ESLint profile identity required');
    }
    if (profile.manifest.id === TRIVY_WORKER.profileId || profile.manifest.steps.some(step => step.imageRef === TRIVY_WORKER.imageRef)) {
      if (profile.manifest.id !== TRIVY_WORKER.profileId || profile.profileDigest !== TRIVY_WORKER.profileDigest || profile.manifest.version !== TRIVY_WORKER.profileVersion || profile.manifest.rulesIdentity !== TRIVY_WORKER.rulesIdentity || profile.manifest.steps.length !== 1 || profile.manifest.steps[0]?.imageRef !== TRIVY_WORKER.imageRef) throw new Error('Exact controlled Trivy profile identity required');
    }
    if (profile.manifest.id === CLANG_WORKER.profileId || profile.manifest.steps.some(step => step.imageRef === CLANG_WORKER.imageRef)) {
      if (profile.manifest.id !== CLANG_WORKER.profileId || profile.profileDigest !== CLANG_WORKER.profileDigest || profile.manifest.version !== CLANG_WORKER.profileVersion || profile.manifest.rulesIdentity !== CLANG_WORKER.rulesIdentity || profile.manifest.steps.length !== 1 || profile.manifest.steps[0]?.imageRef !== CLANG_WORKER.imageRef) throw new Error('Exact controlled Clang profile identity required');
    }
    if (profile.manifest.id === SONDA_WORKER.profileId || profile.manifest.steps.some(step => step.imageRef === SONDA_WORKER.imageRef)) {
      if (profile.manifest.id !== SONDA_WORKER.profileId || profile.profileDigest !== SONDA_WORKER.profileDigest || profile.manifest.version !== SONDA_WORKER.profileVersion || profile.manifest.rulesIdentity !== SONDA_WORKER.rulesIdentity || profile.manifest.steps.length !== 1 || profile.manifest.steps[0]?.imageRef !== SONDA_WORKER.imageRef) throw new Error('Exact controlled Sonda profile identity required');
    }
    await prepareWorkerOutputDirectory(this.options.outputDirectory);
    const steps: RunnerStepIdentity[] = [];
    const events: RunnerEvent[] = [];
    const emit = (code: RunnerEvent['code'], message: string, stepId?: string) => events.push({ at: new Date().toISOString(), code, message, ...(stepId ? { stepId } : {}) });
    let outcome: RunnerOutcome = 'completed';
    let errorCode: string | undefined;

    for (const step of profile.manifest.steps) {
      if (signal?.aborted) { outcome = 'cancelled'; errorCode = 'SCANNER_CANCELLED'; emit('SCANNER_CANCELLED', 'Scanner run cancelled before launch', step.id); break; }
      const name = `sc-${safeName(runId)}-${safeName(step.id)}-${randomUUID().slice(0, 8)}`;
      const imageDigest = immutableImageDigest(step.imageRef)!;
      emit('SCANNER_STARTING', `Starting scanner step ${step.id}`, step.id);
      const createArgs = [
        'create', '--name', name,
        ...this.labels(runId, step.id),
        '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
        '--user', '65532:65532', ...workerResourceArgs(step.imageRef, this.options),
        ...dockerMountArgs(this.options, step.imageRef !== GOSEC_WORKER.imageRef && step.imageRef !== ESLINT_WORKER.imageRef && step.imageRef !== TRIVY_WORKER.imageRef && step.imageRef !== CLANG_WORKER.imageRef && step.imageRef !== SONDA_WORKER.imageRef),
        ...Object.entries(step.environment ?? {}).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
        ...workerImageArgs(step.imageRef),
        ...step.args
      ];
      let create: CommandResult;
      try { create = await runCommand(this.docker, createArgs, this.maxLogBytes); }
      catch (error) {
        outcome = 'failed'; errorCode = 'SCANNER_LAUNCH_FAILED'; emit('SCANNER_LAUNCH_FAILED', `Unable to invoke container runtime: ${(error as Error).message}`, step.id);
        steps.push({ stepId: step.id, imageRef: step.imageRef, imageDigest, exitCode: null, outcome });
        break;
      }
      if (create.code !== 0 || !create.stdout.trim()) {
        outcome = 'failed'; errorCode = 'SCANNER_LAUNCH_FAILED'; emit('SCANNER_LAUNCH_FAILED', 'Container creation failed', step.id);
        steps.push({ stepId: step.id, imageRef: step.imageRef, imageDigest, exitCode: null, outcome });
        break;
      }
      const containerId = create.stdout.trim().split(/\s+/).at(-1)!;
      if (step.imageRef === ESLINT_WORKER.imageRef) {
        const inspected = await runCommand(this.docker, ['inspect','--format','{{.Image}} {{json .ImageManifestDescriptor}}',containerId], 4096);
        if (inspected.code !== 0 || inspected.outputLimited || !eslintContainerIdentityMatches(inspected.stdout)) {
          outcome = 'failed'; errorCode = 'SCANNER_LAUNCH_FAILED'; emit('SCANNER_LAUNCH_FAILED','Controlled ESLint container image identity mismatch',step.id);
          steps.push({stepId:step.id,imageRef:step.imageRef,imageDigest,exitCode:null,outcome});
          await this.cleanupRun(runId); break;
        }
      }
      if (step.imageRef === TRIVY_WORKER.imageRef) {
        const inspected = await runCommand(this.docker, ['inspect','--format','{{.Image}} {{json .ImageManifestDescriptor}}',containerId], 4096);
        if (inspected.code !== 0 || inspected.outputLimited || !trivyContainerIdentityMatches(inspected.stdout)) {
          outcome = 'failed'; errorCode = 'SCANNER_LAUNCH_FAILED'; emit('SCANNER_LAUNCH_FAILED','Controlled Trivy container image identity mismatch',step.id);
          steps.push({stepId:step.id,imageRef:step.imageRef,imageDigest,exitCode:null,outcome});
          await this.cleanupRun(runId); break;
        }
      }
      if (step.imageRef === CLANG_WORKER.imageRef) {
        const inspected = await runCommand(this.docker, ['inspect','--format','{{.Image}} {{json .ImageManifestDescriptor}}',containerId], 4096);
        if (inspected.code !== 0 || inspected.outputLimited || !clangContainerIdentityMatches(inspected.stdout)) {
          outcome = 'failed'; errorCode = 'SCANNER_LAUNCH_FAILED'; emit('SCANNER_LAUNCH_FAILED','Controlled Clang container image identity mismatch',step.id);
          steps.push({stepId:step.id,imageRef:step.imageRef,imageDigest,exitCode:null,outcome});
          await this.cleanupRun(runId); break;
        }
      }
      if (step.imageRef === SONDA_WORKER.imageRef) {
        const inspected = await runCommand(this.docker, ['inspect','--format','{{.Image}} {{json .ImageManifestDescriptor}}',containerId], 4096);
        if (inspected.code !== 0 || inspected.outputLimited || !sondaContainerIdentityMatches(inspected.stdout)) {
          outcome = 'failed'; errorCode = 'SCANNER_LAUNCH_FAILED'; emit('SCANNER_LAUNCH_FAILED','Controlled Sonda container image identity mismatch',step.id);
          steps.push({stepId:step.id,imageRef:step.imageRef,imageDigest,exitCode:null,outcome});
          await this.cleanupRun(runId); break;
        }
      }
      const start = await runCommand(this.docker, ['start', containerId], this.maxLogBytes);
      if (start.code !== 0) {
        outcome = 'failed'; errorCode = 'SCANNER_LAUNCH_FAILED'; emit('SCANNER_LAUNCH_FAILED', 'Container start failed', step.id);
        steps.push({ stepId: step.id, imageRef: step.imageRef, imageDigest, exitCode: null, outcome });
        await this.cleanupRun(runId);
        break;
      }

      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeout = new Promise<'timeout'>((resolveTimeout) => { timer = setTimeout(() => resolveTimeout('timeout'), step.timeoutMs); });
      const cancelled = new Promise<'cancelled'>((resolveCancelled) => {
        if (!signal) return;
        if (signal.aborted) resolveCancelled('cancelled');
        else signal.addEventListener('abort', () => resolveCancelled('cancelled'), { once: true });
      });
      const wait = runCommand(this.docker, ['wait', containerId], 128 * 1024).then((result) => ({ type: 'wait' as const, result }));
      const result = await Promise.race([wait, timeout, cancelled]);
      if (timer) clearTimeout(timer);
      if (result === 'timeout') {
        outcome = 'timeout'; errorCode = 'SCANNER_TIMEOUT'; emit('SCANNER_TIMEOUT', `Scanner step exceeded ${step.timeoutMs}ms`, step.id);
        steps.push({ stepId: step.id, imageRef: step.imageRef, imageDigest, exitCode: null, outcome });
        await this.cleanupRun(runId); break;
      }
      if (result === 'cancelled') {
        outcome = 'cancelled'; errorCode = 'SCANNER_CANCELLED'; emit('SCANNER_CANCELLED', 'Scanner step cancelled', step.id);
        steps.push({ stepId: step.id, imageRef: step.imageRef, imageDigest, exitCode: null, outcome });
        await this.cleanupRun(runId); break;
      }
      const exitCode = result.result.code === 0 ? Number(result.result.stdout.trim().split(/\s+/).at(-1)) : NaN;
      const logs = await runCommand(this.docker, ['logs', containerId], this.maxLogBytes);
      if (logs.outputLimited) {
        outcome = 'failed'; errorCode = 'SCANNER_OUTPUT_LIMIT'; emit('SCANNER_OUTPUT_LIMIT', `Scanner output exceeded ${this.maxLogBytes} bytes`, step.id);
        steps.push({ stepId: step.id, imageRef: step.imageRef, imageDigest, exitCode: Number.isInteger(exitCode) ? exitCode : null, outcome });
        await this.cleanupRun(runId); break;
      }
      if (!Number.isInteger(exitCode) || !step.acceptedExitCodes.includes(exitCode)) {
        outcome = 'failed';
        errorCode = 'SCANNER_EXECUTION_FAILED';

        const scannerLog = boundedScannerLog(
          [logs.stderr, logs.stdout].filter((value) => value.trim()).join(' | ')
        );

        emit(
          'SCANNER_EXECUTION_FAILED',
          `Scanner step exited with ${Number.isInteger(exitCode) ? exitCode : 'unknown'}${scannerLog ? `: ${scannerLog}` : ''}`,
          step.id
        );

        steps.push({ stepId: step.id, imageRef: step.imageRef, imageDigest, exitCode: Number.isInteger(exitCode) ? exitCode : null, outcome });
        await this.cleanupRun(runId); break;
      }
      emit('SCANNER_COMPLETED', `Scanner step completed with exit ${exitCode}`, step.id);
      steps.push({ stepId: step.id, imageRef: step.imageRef, imageDigest, exitCode, outcome: 'completed' });
      await runCommand(this.docker, ['rm', '-f', containerId], 128 * 1024);
    }

    const artifacts: RunnerArtifact[] = [];
    if (outcome === 'completed') {
      const requested = [...new Set(profile.manifest.steps.flatMap((step) => step.outputs))];
      let total = 0;
      const outputRoot = await realpath(this.options.outputDirectory);
      for (const name of requested) {
        const absolute = resolve(this.options.outputDirectory, name);
        const st = await lstat(absolute).catch(() => undefined);
        if (!st?.isFile() || st.isSymbolicLink()) {
          outcome = 'failed'; errorCode = 'SCANNER_OUTPUT_MISSING'; emit('SCANNER_OUTPUT_MISSING', `Scanner artifact is missing or not a regular file: ${name}`); break;
        }
        const resolved = await realpath(absolute);
        const rel = relative(outputRoot, resolved);
        if (!rel || rel === '..' || rel.startsWith(`..${sep}`)) {
          outcome = 'failed'; errorCode = 'SCANNER_OUTPUT_MISSING'; emit('SCANNER_OUTPUT_MISSING', `Scanner artifact escapes the isolated output root: ${name}`); break;
        }
        total += st.size;
        if (total > this.maxArtifactBytes) { outcome = 'failed'; errorCode = 'SCANNER_OUTPUT_LIMIT'; emit('SCANNER_OUTPUT_LIMIT', `Scanner artifacts exceeded ${this.maxArtifactBytes} bytes`); break; }
        const content = await readFile(resolved);
        artifacts.push({ name, sha256: sha256(content), bytes: content.length, contentBase64: content.toString('base64') });
      }
    }

    const cleanupConfirmed = await this.cleanupRun(runId);
    if (!cleanupConfirmed && outcome === 'completed') {
      outcome = 'failed'; errorCode = 'SCANNER_CLEANUP_UNCONFIRMED';
      emit('SCANNER_CLEANUP_UNCONFIRMED', 'Runner-owned worker cleanup could not be confirmed');
    }
    if (outcome !== 'completed') await rm(this.options.outputDirectory, { recursive: true, force: true }).catch(() => undefined);
    return { outcome, ...(errorCode ? { errorCode } : {}), steps, artifacts, events, cleanupConfirmed };
  }
}
