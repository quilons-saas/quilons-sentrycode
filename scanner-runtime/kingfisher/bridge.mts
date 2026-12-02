/** Strict in-worker Kingfisher SARIF scrubber. Only allowlisted metadata leaves the worker. */
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { lstat, mkdtemp, readFile, readdir, rm, open } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const INPUT = '/input';
const OUTPUT = '/output';
const CLI = '/usr/local/bin/kingfisher';
const MAX_REPORT = 16 * 1024 * 1024;
const MAX_FINDINGS = 20000;
const SAFE_RULE = /^[A-Za-z0-9._-]{1,128}$/;
const VERSION = /\b2\.[0-9]+\.[0-9]+\b/;
const HISTORY_PREFIX = '__quilons_history__/';

function obj(v: unknown): Record<string,unknown> {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw Error('invalid SARIF record');
  return v as Record<string,unknown>;
}
export function safePath(value: unknown): string {
  if (typeof value !== 'string' || !value || value.includes('\\') || value.includes('\0') || value.length > 512) throw Error('unsafe source path');
  let path = value;
  if (path.startsWith('file://')) {
    // Accept only actual mounted source URIs, not arbitrary absolute paths.
    path = decodeURIComponent(path.slice('file://'.length));
  }
  if (isAbsolute(path)) {
    if (!path.startsWith(INPUT+'/')) throw Error('unsafe source path');
    path = relative(INPUT,path).replaceAll('\\','/');
  }
  if (path === '.' || path === '..' || path.startsWith('/') || path.startsWith('../') || path.split('/').some(x => !x || x === '.' || x === '..' || x === '.git')) throw Error('unsafe source path');
  return path;
}
export function scrubSarif(raw: Buffer, files: number, version: string): { bytes: Buffer; count: number } {
  if (!Number.isSafeInteger(files) || files < 1 || !VERSION.test(version)) throw Error('scanner coverage/version incomplete');
  if (raw.length < 2 || raw.length > MAX_REPORT) throw Error('invalid scanner report size');
  let document: unknown;
  try { document = JSON.parse(raw.toString('utf8')) as unknown; }
  catch { throw Error('invalid Kingfisher SARIF'); }
  const doc = obj(document);
  if (doc.version !== '2.1.0' || !Array.isArray(doc.runs) || doc.runs.length !== 1) throw Error('invalid Kingfisher SARIF runs');
  const run = obj(doc.runs[0]);
  const driver = obj(obj(run.tool).driver);
  if (typeof driver.name !== 'string' || !/kingfisher/i.test(driver.name) || !Array.isArray(run.results) || run.results.length > MAX_FINDINGS) throw Error('invalid Kingfisher SARIF identity/results');
  const findings = run.results.map((r:unknown) => {
    const result = obj(r);
    if (typeof result.ruleId !== 'string' || !SAFE_RULE.test(result.ruleId) || !Array.isArray(result.locations) || !result.locations.length) throw Error('invalid finding');
    const phys = obj(obj(result.locations[0]).physicalLocation);
    const rawPath = safePath(obj(phys.artifactLocation).uri);
    let path = rawPath;
    let commit: string | undefined;
    if (rawPath.startsWith(HISTORY_PREFIX)) {
      const parts = rawPath.slice(HISTORY_PREFIX.length).split('/');
      if (parts.length < 2 || !/^[a-f0-9]{40,64}$/i.test(parts[0]!)) throw Error('invalid historic attribution');
      commit = parts.shift()!.toLowerCase();
      path = safePath(parts.join('/'));
    }
    const line = obj(phys.region).startLine;
    if (!Number.isSafeInteger(line) || (line as number) < 1) throw Error('invalid location');
    // Never propagate message, match, secret, snippet or captured values.
    const fp = createHash('sha256').update(result.ruleId+'|'+path+'|'+String(line)).digest('hex');
    return { ruleId:result.ruleId, path, startLine:line, fingerprintSha256:fp, ...(commit ? {commit} : {}) };
  });
  return {bytes:Buffer.from(JSON.stringify({schemaVersion:1,tool:'kingfisher',toolVersion:version,mode:'dir',filesScanned:files,findings})),count:findings.length};
}
export async function countFiles(root: string = INPUT): Promise<number> {
  let count = 0;
  const walk = async (dir:string):Promise<void> => {
    for (const entry of await readdir(dir,{withFileTypes:true})) {
      const full=join(dir,entry.name);
      const st=await lstat(full);
      if(st.isSymbolicLink()) throw Error('input contains link');
      if(st.isDirectory()) await walk(full);
      else if(!st.isFile()) throw Error('input contains nonregular file');
      else if(++count>10000) throw Error('input exceeds file bound');
    }
  };
  await walk(root);return count;
}
async function invoke(args:string[], ms:number):Promise<{code:number|null;stdout:Buffer}> {
  return await new Promise((ok,no)=> {
    const child=spawn(CLI,args,{stdio:['ignore','pipe','ignore'],windowsHide:true});
    let bytes=Buffer.alloc(0);let done=false;
    const fail=()=>{if(done)return;done=true;clearTimeout(timer);no(Error('Kingfisher invocation failed'));};
    const timer=setTimeout(()=>{child.kill('SIGKILL');fail();},ms);
    child.stdout.on('data',(b:Buffer)=>{if(bytes.length+b.length>65536){child.kill('SIGKILL');fail();return;}bytes=Buffer.concat([bytes,b]);});
    child.on('error',fail);
    child.on('close',code=>{clearTimeout(timer);if(done)return;done=true;ok({code,stdout:bytes});});
  });
}
export async function run():Promise<number> {
  const files=await countFiles();if(files<1)throw Error('empty input');
  const probe=await invoke(['--version'],5000);
  const version=probe.code===0?probe.stdout.toString('utf8').match(VERSION)?.[0]:undefined;
  if(!version)throw Error('Kingfisher version unavailable');
  const tmp=await mkdtemp(join(tmpdir(),'kingfisher-'));
  try {
    const nativePath=join(tmp,'native.sarif');
    const result=await invoke(['scan',INPUT,'--no-validate','--no-update-check','--git-history','none','--format','sarif','--output',nativePath],120000);
    // --no-validate disallows 205. 1/2/3 and every other status are failures.
    if(result.code!==0 && result.code!==200)throw Error('Kingfisher execution failed');
    const st=await lstat(nativePath);
    if(!st.isFile()||st.size<2||st.size>MAX_REPORT)throw Error('invalid native report');
    const {bytes,count}=scrubSarif(await readFile(nativePath),files,version);
    if((result.code===0 && count!==0)||(result.code===200 && count===0))throw Error('Kingfisher scan/report mismatch');
    const output=await open(join(OUTPUT,'kingfisher-report.json'),'wx',0o600);
    try {await output.writeFile(bytes);}finally{await output.close();}
    return result.code;
  }finally{await rm(tmp,{recursive:true,force:true});}
}
if(process.argv[1] && resolve(fileURLToPath(import.meta.url))===resolve(process.argv[1])) {
  try{process.exitCode=await run();}
  catch{console.error('Kingfisher bridge: execution or validation failed');process.exitCode=12;}
}
