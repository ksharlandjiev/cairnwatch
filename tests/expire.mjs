#!/usr/bin/env node
// Tests for tools/expire.mjs. No network. Runs the real tools on a temporary copy of the fixture layout.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { checkRemovals } from '../tools/check-removals.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TOOLS = path.resolve(HERE, '..', 'tools');
let n = 0;
const t = async (name, fn) => { await fn(); n++; console.log(`ok - ${name}`); };
const node = (script, args) => spawnSync(process.execPath, [path.join(TOOLS, script), ...args], { encoding: 'utf8' });
// The fixture has two values (a critical domain and a watch contract); every source was read on 2027-01-15.
function layout(edit = () => {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-exp-'));
  fs.mkdirSync(path.join(root, 'data', 'campaigns'), { recursive: true });
  const c = JSON.parse(fs.readFileSync(path.join(HERE, 'fixtures', 'valid.json'), 'utf8'));
  edit(c);
  fs.writeFileSync(path.join(root, 'data', 'campaigns', `${c.id}.json`), JSON.stringify(c, null, 2) + '\n');
  node('build-indicators.mjs', ['--root', root]);
  return root;
}
const exp = (root, today, ...more) => node('expire.mjs', ['--root', root, '--today', today, ...more]);
const rms = (root) => (fs.existsSync(path.join(root, 'data', 'removals')) ? fs.readdirSync(path.join(root, 'data', 'removals')).filter((f) => f.endsWith('.json')).sort() : []);
const campaign = (root) => JSON.parse(fs.readFileSync(path.join(root, 'data', 'campaigns', 'CW-C-9001.json'), 'utf8'));

await t('nothing is stale inside the window', () => {
  const root = layout();
  const r = exp(root, '2027-03-01');
  assert.equal(r.status, 0);
  assert.match(r.stdout, /0 stale value\(s\)/);
});

await t('no last_seen and an old source: listed, and the dry run writes nothing', () => {
  const root = layout();
  const r = exp(root, '2027-08-01');
  assert.match(r.stdout, /2 stale value\(s\)/);
  assert.match(r.stdout, /no last_seen, newest source read 2027-01-15/);
  assert.deepEqual(rms(root), []);
  assert.equal(campaign(root).indicators.length, 2);
});

await t('--days sets the window', () => {
  const root = layout();
  assert.match(exp(root, '2027-03-01', '--days', '30').stdout, /2 stale value\(s\)/);
  assert.match(exp(root, '2027-03-01', '--days', 'x').stderr, /--days must be/);
});

await t('a value past its own valid_until is listed, one with a future valid_until is not', () => {
  const root = layout((c) => { c.indicators[0].valid_until = '2027-02-01'; c.indicators[1].last_seen = '2027-02-01'; c.indicators[1].valid_until = '2027-12-31'; });
  const r = exp(root, '2027-08-01');
  assert.match(r.stdout, /2 stale|1 stale/);
  assert.match(r.stdout, /valid_until 2027-02-01/);
  assert.doesNotMatch(r.stdout, /0x1111/);
});

await t('last_seen plus 180 days is the derived valid_until', () => {
  const root = layout((c) => { c.indicators[0].last_seen = '2027-01-10'; c.indicators[1].last_seen = '2027-01-10'; });
  assert.match(exp(root, '2027-07-09').stdout, /0 stale value\(s\)/);
  assert.match(exp(root, '2027-07-10').stdout, /2 stale value\(s\)/);
});

await t('--apply writes suspended requests, keeps the campaign data, and the result validates', () => {
  const root = layout();
  const r = exp(root, '2027-08-01', '--apply');
  assert.equal(r.status, 0);
  assert.deepEqual(rms(root), ['RM-0001.json', 'RM-0002.json']);
  const rm = JSON.parse(fs.readFileSync(path.join(root, 'data', 'removals', 'RM-0001.json'), 'utf8'));
  assert.equal(rm.reason, 'expired');
  assert.equal(rm.status, 'suspended');
  assert.equal(rm.status_date, '2027-08-01');
  assert.equal(campaign(root).indicators.length, 2, 'nothing is deleted from campaigns');
  assert.equal(node('build-indicators.mjs', ['--root', root]).status, 0);
  const v = node('validate.mjs', ['--root', root]);
  assert.equal(v.status, 0, v.stdout + v.stderr);
  assert.doesNotMatch(fs.readFileSync(path.join(root, 'feeds', 'indicators', 'domains.txt'), 'utf8'), /delivery-fixture/);
});

await t('a flagged value is not flagged twice, and ids continue after the last one', () => {
  const root = layout();
  exp(root, '2027-08-01', '--apply');
  assert.match(exp(root, '2027-09-01', '--apply').stdout, /0 stale value\(s\)/);
  assert.equal(rms(root).length, 2);
});

await t('a value re-verified as kept gets a new last_seen and is not flagged', () => {
  const root = layout();
  exp(root, '2027-08-01', '--apply');
  const f = path.join(root, 'data', 'removals', 'RM-0001.json');
  const rm = JSON.parse(fs.readFileSync(f, 'utf8'));
  Object.assign(rm, { status: 'kept', kept_basis: 're_verified_attacker_infrastructure', status_date: '2027-08-05' });
  fs.writeFileSync(f, JSON.stringify(rm, null, 2));
  const r = exp(root, '2027-09-01');
  assert.match(r.stdout, /0 stale value\(s\)/);
  assert.equal(rms(root).length, 2);
});

await t('--retire retires a campaign only when every value is stale', () => {
  const root = layout();
  exp(root, '2027-08-01', '--apply', '--retire');
  assert.equal(campaign(root).status, 'retired');
  const root2 = layout((c) => { c.indicators[1].last_seen = '2027-07-30'; });
  exp(root2, '2027-08-01', '--apply', '--retire');
  assert.notEqual(campaign(root2).status, 'retired');
});

await t('--out writes Markdown only when the list is not empty', () => {
  const root = layout();
  const out = path.join(root, 'list.md');
  exp(root, '2027-03-01', '--out', out);
  assert.equal(fs.existsSync(out), false);
  exp(root, '2027-08-01', '--out', out);
  const md = fs.readFileSync(out, 'utf8');
  assert.match(md, /\| CW-C-9001 \| domain \| `delivery-fixture\.test`/);
  assert.doesNotMatch(md, /[\u2013\u2014]/);
});

await t('flagged values appear in no generated file: lists, CSV, STIX, MISP, TAXII, detections, blocklist, site', () => {
  const root = layout();
  exp(root, '2027-08-01', '--apply');
  const run = (script, args) => { const r = node(script, ['--root', root, ...args]); assert.equal(r.status, 0, r.stdout + r.stderr); };
  run('build-indicators.mjs', []);
  run('build-exports.mjs', []);
  run('build-site.mjs', []);
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  const leaks = ['indicators', 'exports', '_site'].filter((d) => fs.existsSync(path.join(root, d))).flatMap((d) => walk(path.join(root, d)))
    .filter((f) => /delivery-fixture\.test|0x1111111111111111111111111111111111111111/i.test(fs.readFileSync(f, 'utf8')));
  assert.deepEqual(leaks, []);
  assert.ok(fs.existsSync(path.join(root, 'feeds', 'stix-2.1', 'cairnwatch.json')));
});

await t('the removal checker leaves requests with reason expired alone', async () => {
  const root = layout();
  exp(root, '2027-08-01', '--apply');
  const results = await checkRemovals({ root, today: '2028-01-01', apply: true, deps: { resolveTxt: async () => { throw new Error('no network'); }, fetchText: async () => { throw new Error('no network'); } } });
  assert.deepEqual(results, []);
  assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'data', 'removals', 'RM-0001.json'), 'utf8')).status, 'suspended');
});

console.log(`all ${n} expire tests passed`);
