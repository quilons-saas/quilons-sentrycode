import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { appendBoundedGitHistory } from '../src/execution/history-snapshot.js';
import { canonicalInputDigest } from '../src/execution/snapshot.js';
const run = (root:string,...args:string[]):string => execFileSync('git',['-C',root,...args],{encoding:'utf8'}).trim();
async function fixture():Promise<{root:string;head:string}> {
 const root = await mkdtemp(join(tmpdir(),'sc-history-'));
 run(root,'init','-q');run(root,'config','user.name','Fixture');run(root,'config','user.email','fixture@example.invalid');
 await writeFile(join(root,'removed.txt'),'synthetic-test-secret');run(root,'add','removed.txt');run(root,'commit','-qm','fixture');
 await unlink(join(root,'removed.txt'));run(root,'add','-A');run(root,'commit','-qm','remove');
 return {root,head:run(root,'rev-parse','HEAD')};
}
const empty = {files:[],totalBytes:0,digest:canonicalInputDigest([])};
test('history input captures removed content and binds it to commit identity',async()=> {
 const {root,head}=await fixture();try {
  const result=await appendBoundedGitHistory(root,empty,head);
  assert.equal(result.files.length,1);
  assert.match(result.files[0]!.path,/^__quilons_history__\/[a-f0-9]{40}\/removed\.txt$/);
  assert.equal(Buffer.from(result.files[0]!.contentBase64,'base64').toString(),'synthetic-test-secret');
  assert.equal(result.digest,canonicalInputDigest(result.files));
 }finally{await rm(root,{recursive:true,force:true});}
});
test('history must not misreport truncated scans as complete',async()=>{
 const {root,head}=await fixture();try {
  await assert.rejects(()=>appendBoundedGitHistory(root,empty,head,{maxCommits:1,maxFiles:50,maxBytes:1024,maxFileBytes:1024}),/commit bound/);
  await assert.rejects(()=>appendBoundedGitHistory(root,empty,'a'.repeat(40)),/revision mismatch/);
 }finally{await rm(root,{recursive:true,force:true});}
});
test('history byte bounds prevent oversized historical secrets from entering runner',async()=>{
 const {root,head}=await fixture();try {
  await assert.rejects(()=>appendBoundedGitHistory(root,empty,head,{maxCommits:2,maxFiles:50,maxBytes:4,maxFileBytes:1024}),/byte bound/);
 }finally{await rm(root,{recursive:true,force:true});}
});
