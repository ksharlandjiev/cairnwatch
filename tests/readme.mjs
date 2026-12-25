// The numbers in README.md must match the data. Run: node tests/readme.mjs
// Update the line "Current data: ..." in README.md when this fails.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
const run = spawnSync(process.execPath, [path.join(ROOT, 'tools', 'validate.mjs')], { encoding: 'utf8' });
assert.equal(run.status, 0, run.stdout + run.stderr);
const m = /campaigns: (\d+)\s+indicators published: (\d+)\s+\(critical (\d+), watch (\d+)\)/.exec(run.stdout);
assert.ok(m, 'validate.mjs output has no totals line');
const want = `Current data: ${m[1]} campaigns, ${m[2]} indicators (${m[3]} critical, ${m[4]} watch).`;
assert.ok(readme.includes(want), `README.md must contain: ${want}`);
assert.ok(readme.split('\n').length <= 80, 'README.md is longer than 80 lines');
console.log('README numbers match the data');
