import { readFileSync } from 'node:fs';
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';

const worker = readFileSync('worker.js', 'utf8');
const html = readFileSync('public/index.html', 'utf8');
const config = readFileSync('wrangler.jsonc', 'utf8');

assert.match(worker, /async function mutateStateCAS\(/, 'D1 writes must use compare-and-swap');
assert.match(worker, /if\(user\.role!=='admin'\).*403/s, 'admin-only state mutations must be enforced server-side');
assert.match(worker, /if\(addMatch&&method==='POST'\)/, 'new-record endpoint must exist');
assert.match(worker, /if\(recordMatch&&\(method==='PUT'\|\|method==='DELETE'\)\)/, 'record mutation endpoint must exist');
assert.match(worker, /audience:'maintenance'/, 'Hub exchange must use maintenance audience');
assert.match(worker, /maintenance_session/, 'session cookie must exist');
assert.match(worker, /env\.DB/, 'D1 binding must be used');
assert.match(worker, /env\.BUCKET/, 'R2 binding must be used');
assert.match(config, /"database_name": "maintenance-v2"/, 'must target existing maintenance-v2 D1');
assert.match(config, /"bucket_name": "maintenance-v2"/, 'must target existing maintenance-v2 R2');
assert.match(html, /fetch\('\/api\/auth\/me'/, 'frontend must authenticate against Worker');
assert.match(html, /fetch\('\/api\/state'/, 'frontend must load state from Worker');
assert.doesNotMatch(html, /localStorage\.(getItem|setItem|removeItem)\s*\(/, 'frontend must not use localStorage as its data store');
assert.match(html, /cloudRole !== 'admin'/, 'frontend must include user-role guards');
assert.match(html, /cloudRole === 'admin'/, 'frontend must conditionally render admin controls');

const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)]
  .map(m => m[1]).filter(s => s.trim());
assert.ok(scripts.length > 0, 'inline scripts must exist');
for (const [i, source] of scripts.entries()) {
  const check = spawnSync(process.execPath, ['--check', '--input-type=commonjs'], { input: source, encoding: 'utf8' });
  assert.equal(check.status, 0, `inline script ${i + 1} syntax error:\n${check.stderr || check.stdout}`);
}
console.log(JSON.stringify({ passed: true, inlineScripts: scripts.length, checks: 14 }, null, 2));
