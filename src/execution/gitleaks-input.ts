import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { realpath, readdir } from 'node:fs/promises';
import { relative, join } from 'node:path';
import { createHash } from 'node:crypto';
import { discoverFiles } from '../core/files.js';
import type { ScannerContext } from '../core/types.js';
import { matchesAny } from '../utils/glob.js';
import { sha256, type RunnerInputPayload, type RunnerInputFile } from './contracts.js';
import { canonicalInputDigest, DEFAULT_SNAPSHOT_LIMITS, snapshotRepository } from './snapshot.js';

export const HISTORY_PREFIX = '__quilons_history__/';
const REVISION = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const gitExec = promisify(execFile);
const utf8 = new TextDecoder('utf-8', { fatal: true });
export interface GitleaksInput { input: RunnerInputPayload; historyCommits: number; historyMoreAvailable: boolean; }
function selected(path: string, context: ScannerContext): boolean {
  const pieces = path.split('/');
  if (!matchesAny(path, context.config.scan.include)) return false;
  return !pieces.some((_, i) => { const p = pieces.slice(0,i+1).join('/'); return matchesAny(p,context.config.scan.exclude) || (i<pieces.length-1 && matchesAny(`${p}/`,context.config.scan.exclude)); });
}
function validPath(path: string): boolean {
  return !!path && path.length <= 960 && !/[\\\x00-\x1f\x7f:<>"|?*]/.test(path) && !path.split('/').some(p=>!p||p==='.'||p==='..'||/^(?:\.git|__quilons_history__)$/i.test(p)||/[. ]$/.test(p)||/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p));
}
async function git(root: string, signal: AbortSignal|undefined, args: string[], maxBuffer=16*1024*1024): Promise<Buffer> {
  signal?.throwIfAborted();
  // Read raw committed objects, never check out or execute repository-controlled code.
  const env = {...Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^GIT_/i.test(k))),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:process.platform==='win32'?'NUL':'/dev/null',GIT_OPTIONAL_LOCKS:'0',GIT_NO_LAZY_FETCH:'1'};
  try { const {stdout}=await gitExec('git',['--no-replace-objects','-c','protocol.allow=never','-C',root,...args],{encoding:'buffer',maxBuffer,timeout:20_000,windowsHide:true,env,...(signal?{signal}:{})}); return stdout; }
  catch { throw new Error('Gitleaks Git input collection failed or exceeded its bounds'); }
}
export async function captureGitleaksInput(context: ScannerContext, history: boolean): Promise<GitleaksInput> {
  const { signal,config }=context; signal?.throwIfAborted();
  const root=await realpath(context.repository.root);
  const revision=context.repository.commitSha?.toLowerCase();
  if (!revision || !REVISION.test(revision)) throw new Error('Gitleaks requires a full repository revision');
  const head=async()=>utf8.decode(await git(root,signal,['rev-parse','--verify','HEAD'])).trim();
  if (await head()!==revision) throw new Error('Gitleaks repository revision mismatch');
  const top=await realpath(utf8.decode(await git(root,signal,['rev-parse','--show-toplevel'])).trim());
  if(relative(root,top)!=='')throw new Error('Gitleaks requires the authoritative repository root');
  async function checkEntries(dir:string):Promise<void>{
    for(const entry of await readdir(dir,{withFileTypes:true})){
      signal?.throwIfAborted();
      const absolute=join(dir,entry.name), path=relative(root,absolute).replace(/\\/g,'/');
      if(matchesAny(path,config.scan.exclude)||matchesAny(`${path}/`,config.scan.exclude))continue;
      if(entry.isDirectory())await checkEntries(absolute);
      else if(selected(path,context)&&!entry.isFile())throw new Error('Gitleaks unsupported selected snapshot object');
    }
  }
  await checkEntries(root);
  const base=await snapshotRepository(root,config);
  if(context.groupAInputDigest!==undefined&&base.digest!==context.groupAInputDigest)throw new Error('Group A applicability snapshot changed; coverage incomplete');
  const all=await discoverFiles(root,{...config,scan:{...config.scan,maxFileBytes:Number.MAX_SAFE_INTEGER}});
  const seen=new Set(base.files.map(f=>f.path));
  if (all.some(p=>!seen.has(relative(root,p).replace(/\\/g,'/')))) throw new Error('Gitleaks selected file omitted from snapshot');
  if (base.files.some(f=>!validPath(f.path))) throw new Error('Gitleaks unsafe or reserved snapshot path');
  const files:RunnerInputFile[]=[...base.files]; let total=base.totalBytes, historyCommits=0, historyMoreAvailable=false;
  if (history) {
    const n=config.secrets.historyMaxCommits;
    if (!Number.isSafeInteger(n)||n<1||n>500) throw new Error('Gitleaks history commit bound must be 1–500');
    if (utf8.decode(await git(root,signal,['rev-parse','--is-shallow-repository'])).trim()!=='false') throw new Error('Gitleaks shallow history is incomplete');
    const commits=utf8.decode(await git(root,signal,['rev-list','--topo-order',`--max-count=${n+1}`,revision])).trim().split(/\r?\n/).filter(Boolean);
    if (!commits.length||commits.length>n+1||commits[0]!==revision||commits.some(c=>!REVISION.test(c))||new Set(commits).size!==commits.length) throw new Error('Gitleaks invalid history enumeration');
    historyMoreAvailable=commits.length>n;
    for (const commit of commits.slice(0,n)) {
      historyCommits++;
      const tree=utf8.decode(await git(root,signal,['ls-tree','-rz','--full-tree',commit]));
      for (const record of tree.split('\0').filter(Boolean)) {
        signal?.throwIfAborted();
        const tab=record.indexOf('\t'); if(tab<1)throw new Error('Gitleaks invalid Git tree record');
        const [mode,type,oid,...extra]=record.slice(0,tab).split(' '),path=record.slice(tab+1);
        if(!validPath(path)||extra.length||!oid||!REVISION.test(oid))throw new Error('Gitleaks invalid historical path or object');
        if(!selected(path,context))continue;
        if(type!=='blob'||!['100644','100755'].includes(mode??''))throw new Error('Gitleaks unsupported selected historical object');
        const size=Number(utf8.decode(await git(root,signal,['cat-file','-s',oid])).trim());
        if(!Number.isSafeInteger(size)||size<0||size>Math.min(config.scan.maxFileBytes,DEFAULT_SNAPSHOT_LIMITS.maxFileBytes)||files.length>=DEFAULT_SNAPSHOT_LIMITS.maxFiles||total+size>DEFAULT_SNAPSHOT_LIMITS.maxTotalBytes)throw new Error('Gitleaks configured history exceeds snapshot limits');
        const content=await git(root,signal,['cat-file','blob',oid],Math.max(1,size));
        if(content.length!==size||createHash(oid.length===40?'sha1':'sha256').update(`blob ${size}\0`).update(content).digest('hex')!==oid)throw new Error('Gitleaks historical object integrity mismatch');
        const bound=`${HISTORY_PREFIX}${commit}/${path}`;
        if(seen.has(bound))throw new Error('Gitleaks duplicate historical path');
        seen.add(bound);total+=size;files.push({path:bound,size,sha256:sha256(content),contentBase64:content.toString('base64')});
      }
    }
  }
  signal?.throwIfAborted();
  if(await head()!==revision)throw new Error('Gitleaks repository revision changed during capture');
  files.sort((a,b)=>a.path.localeCompare(b.path));
  return {input:{files,totalBytes:total,digest:canonicalInputDigest(files)},historyCommits,historyMoreAvailable};
}
