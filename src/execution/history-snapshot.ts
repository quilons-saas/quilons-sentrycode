/** Bounded, opt-in Git-history input for a managed secret scanner.
 * Uses SentryCode's existing host Git dependency; no Git is required in the worker.
 * Refuses truncated history, so a partial scan cannot be reported as complete.
 */
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolve } from 'node:path';
import type { RunnerInputFile, RunnerInputPayload } from './contracts.js';
import { sha256 } from './contracts.js';
import { canonicalInputDigest } from './snapshot.js';

const execFileAsync = promisify(execFile);
const PREFIX = '__quilons_history__';
const SHA = /^[a-f0-9]{40,64}$/i;
export interface HistoryLimits { maxCommits: number; maxFiles: number; maxBytes: number; maxFileBytes: number }
export const DEFAULT_HISTORY_LIMITS: HistoryLimits = {
  maxCommits: 20, maxFiles: 500, maxBytes: 16 * 1024 * 1024, maxFileBytes: 1024 * 1024
};

async function gitText(root: string, ...args: string[]): Promise<string> {
  const { stdout } = await execFileAsync('git', ['-C', root, ...args], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 20_000, windowsHide: true });
  return stdout;
}
async function gitBytes(root: string, ...args: string[]): Promise<Buffer> {
  const { stdout } = await execFileAsync('git', ['-C', root, ...args], { encoding: 'buffer', maxBuffer: 2 * 1024 * 1024, timeout: 20_000, windowsHide: true });
  return stdout;
}
function validPath(path: string): boolean {
  return Boolean(path) && path.length <= 400 && !path.includes('\\') && !path.includes('\0') &&
    !path.startsWith('/') && !path.split('/').some(p => !p || p === '.' || p === '..' || p === '.git' || p === PREFIX);
}
/** Appends historic committed content under a reserved input namespace.
 * The current snapshot remains intact, and its digest includes every historical byte.
 */
export async function appendBoundedGitHistory(
  root: string, input: RunnerInputPayload, expectedHead: string, limits: HistoryLimits = DEFAULT_HISTORY_LIMITS
): Promise<RunnerInputPayload> {
  if (!SHA.test(expectedHead)) throw new Error('History requires a full revision binding');
  if (!Number.isSafeInteger(limits.maxCommits) || limits.maxCommits < 1 || limits.maxCommits > 500 ||
      !Number.isSafeInteger(limits.maxFiles) || limits.maxFiles < 1 || limits.maxFiles > 10000 ||
      !Number.isSafeInteger(limits.maxBytes) || limits.maxBytes < 1 || limits.maxBytes > 256 * 1024 * 1024 ||
      !Number.isSafeInteger(limits.maxFileBytes) || limits.maxFileBytes < 1 || limits.maxFileBytes > 16 * 1024 * 1024) {
    throw new Error('Unsafe Git history bounds');
  }
  const repo = resolve(root);
  const before = (await gitText(repo, 'rev-parse', '--verify', 'HEAD')).trim().toLowerCase();
  if (before !== expectedHead.toLowerCase()) throw new Error('Git history revision mismatch');
  if (input.files.some(f => f.path === PREFIX || f.path.startsWith(`${PREFIX}/`))) throw new Error('History namespace collision');
  if ((await gitText(repo, 'rev-parse', '--is-shallow-repository')).trim() !== 'false') {
    throw new Error('Shallow Git repository cannot prove complete history coverage');
  }
  const revs = (await gitText(repo, 'rev-list', '--max-count', String(limits.maxCommits + 1), 'HEAD')).trim().split('\n').filter(Boolean);
  if (!revs.length || revs.length > limits.maxCommits || revs.some(s => !SHA.test(s))) {
    throw new Error('Git history exceeds approved commit bound; coverage incomplete');
  }
  const files: RunnerInputFile[] = [...input.files];
  let historyCount = 0;
  let historyBytes = 0;
  const seen = new Set(files.map(f => f.path));
  for (const commit of revs) {
    const tree = await gitBytes(repo, 'ls-tree', '-rz', '--full-tree', commit);
    const records = tree.toString('utf8').split('\0').filter(Boolean);
    for (const record of records) {
      const tab = record.indexOf('\t');
      if (tab < 0) throw new Error('Malformed historical tree');
      const meta = record.slice(0, tab).split(' ');
      const path = record.slice(tab + 1);
      if (meta.length !== 3 || meta[1] !== 'blob') continue;
      if (meta[0] === '120000' || !validPath(path) || !SHA.test(meta[2]!)) throw new Error('Unsafe historical file');
      const sizeText = (await gitText(repo, 'cat-file', '-s', meta[2]!)).trim();
      const size = Number(sizeText);
      if (!Number.isSafeInteger(size) || size < 0 || size > limits.maxFileBytes) throw new Error('Historical file exceeds limit');
      if (++historyCount > limits.maxFiles || historyBytes + size > limits.maxBytes) throw new Error('Git history coverage exceeds file/byte bound');
      const content = await gitBytes(repo, 'cat-file', 'blob', meta[2]!);
      if (content.length !== size) throw new Error('Historical object changed during read');
      historyBytes += size;
      const snapshotPath = `${PREFIX}/${commit}/${path}`;
      if (seen.has(snapshotPath)) throw new Error('Duplicate historical path');
      seen.add(snapshotPath);
      files.push({ path: snapshotPath, size, sha256: sha256(content), contentBase64: content.toString('base64') });
    }
  }
  const after = (await gitText(repo, 'rev-parse', '--verify', 'HEAD')).trim().toLowerCase();
  if (before !== after) throw new Error('Git history changed while collecting');
  files.sort((a,b) => a.path.localeCompare(b.path));
  return { files, totalBytes: input.totalBytes + historyBytes, digest: canonicalInputDigest(files) };
}
