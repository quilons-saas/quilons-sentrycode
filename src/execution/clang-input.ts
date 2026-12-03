import {posix} from 'node:path';
import type {RunnerInputPayload} from './contracts.js';
import {canonicalInputDigest} from './snapshot.js';
/** Exact extensions supported by the qualified controlled Clang bridge. */
export function clangInputKind(path:string):'tu'|'header'|undefined {
 const ext=/\.[^.\/]+$/.exec(path)?.[0];
 if(ext&&['.c','.C','.cc','.cpp','.cxx','.c++','.CC','.CPP','.CXX'].includes(ext))return 'tu';
 if(ext&&['.h','.H','.hh','.hpp','.hxx','.h++','.ipp','.inl','.tpp'].includes(ext))return 'header';
 return undefined;
}
const text=(v:unknown):v is string=>typeof v==='string'&&v.length>0&&v.length<=4096&&!/[\x00\r\n]/.test(v);
/** A known, structurally valid compilation database is build context, not IaC.
 * Require every entry to identify an actual captured translation unit. Anything
 * ambiguous, malformed, empty or unknown remains in conservative Trivy scope.
 * This does not authorize or execute compiler arguments; the Clang bridge does that.
 */
export function trivyInputWithoutClangDatabases(input:RunnerInputPayload,clangSelected:boolean){
 const excluded:Array<{path:string;sha256:string;bytes:number;reason:string}>=[];
 if(!clangSelected)return {input,excluded};
 const units=new Set(input.files.filter(f=>clangInputKind(f.path)==='tu').map(f=>'/input/'+f.path));
 const files=input.files.filter(f=>{
  if(posix.basename(f.path)!=='compile_commands.json'||!units.size)return true;
  try{
   const raw:unknown=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.from(f.contentBase64,'base64')));
   if(!Array.isArray(raw)||!raw.length||raw.length>10000)return true;
   const valid=raw.every(v=>{
    if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).some(k=>!['directory','file','arguments','command','output'].includes(k)))return false;
    if(!text(v.directory)||!text(v.file)||/[\\]/.test(v.directory)||/[\\]/.test(v.file)||('output' in v&&!text(v.output)))return false;
    const args=Array.isArray(v.arguments)&&v.arguments.length>=2&&v.arguments.length<=512&&v.arguments.every(text)&&!('command' in v);
    const command=text(v.command)&&!('arguments' in v);
    if(!args&&!command)return false;
    const dir=posix.resolve('/input',posix.dirname(f.path),v.directory);
    if(dir!=='/input'&&!dir.startsWith('/input/'))return false;
    return units.has(posix.resolve(dir,v.file));
   });
   if(!valid)return true;
   excluded.push({path:f.path,sha256:f.sha256,bytes:f.size,reason:'recognized Clang compilation database; inspected as build context by Clang'});
   return false;
  }catch{return true;}
 });
 return {input:excluded.length?{files,totalBytes:files.reduce((n,f)=>n+f.size,0),digest:canonicalInputDigest(files)}:input,excluded};
}
