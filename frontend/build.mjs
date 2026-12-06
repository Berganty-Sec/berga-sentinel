// Offline, deterministic production assets. No registry, transpiler or third-party runtime.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const source=new URL('./',import.meta.url);
const target=new URL('../src/berga_sentinel/backend/web/',import.meta.url);
await mkdir(target,{recursive:true});
const manifest={};
for(const name of ['index.html','app.js','core.js','style.css']) {
  if(name.endsWith('.js')) { const result=spawnSync(process.execPath,['--check',fileURLToPath(new URL(name,source))],{encoding:'utf8'});if(result.status!==0)throw new Error(result.stderr); }
  const bytes=await readFile(new URL(name,source));
  await writeFile(new URL(name,target),bytes);
  manifest[name]=createHash('sha256').update(bytes).digest('hex');
}
console.log(JSON.stringify({build:'berga-dashboard.v1',assets:manifest,external_dependencies:0}));
