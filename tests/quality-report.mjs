#!/usr/bin/env node
// Tests for tools/quality-report.mjs. No network.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TOOL = path.resolve(HERE, '..', 'tools', 'quality-report.mjs');
let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`ok - ${name}`); };
const base = () => JSON.parse(fs.readFileSync(path.join(HERE, 'fixtures', 'valid.json'), 'utf8'));
function layout(records, removals = []) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-qr-'));
  fs.mkdirSync(path.join(root, 'data', 'campaigns'), { recursive: true });
  for (const c of records) fs.writeFileSync(path.join(root, 'data', 'campaigns', `${c.id}.json`), JSON.stringify(c));
  if (removals.length) { fs.mkdirSync(path.join(root, 'data', 'removals'), { recursive: true }); for (const r of removals) fs.writeFileSync(path.join(root, 'data', 'removals', `${r.id}.json`), JSON.stringify(r)); }
  return root;
}
const report = (root, ...more) => JSON.parse(spawnSync(process.execPath, [TOOL, '--root', root, '--today', '2027-03-01', '--json', ...more], { encoding: 'utf8' }).stdout);

t('counts values by best tier, single-source values and missing steps', () => {
  const c = base();
  c.indicators[1].sources[0].url = 'https://news.ycombinator.com/item?id=1'; // tier 4 alone: counted as tier 4 (the validator would reject it)
  c.fix_steps = [];
  const rep = report(layout([c]));
  const r = rep.campaigns[0];
  assert.equal(r.values, 2);
  assert.deepEqual(r.tiers, { 1: 0, 2: 1, 3: 0, 4: 1 });
  assert.equal(r.single_source, 1);
  assert.equal(r.has_check_step, true);
  assert.equal(r.has_respond_step, false);
  assert.equal(rep.totals.without_respond_step, 1);
});

t('a value with a tier field is counted at its lowered tier', () => {
  const c = base();
  c.indicators[1].sources[0].tier = 3;
  assert.equal(report(layout([c])).campaigns[0].tiers[3], 1);
});

t('values past or near valid_until are counted; unknown valid_until is not', () => {
  const c = base();
  c.indicators[0].valid_until = '2027-02-01';
  c.indicators[1].valid_until = '2027-03-20';
  const rep = report(layout([c]));
  assert.equal(rep.campaigns[0].past_expiry, 1);
  assert.equal(rep.campaigns[0].near_expiry, 1);
  const rep2 = report(layout([base()]));
  assert.equal(rep2.campaigns[0].past_expiry + rep2.campaigns[0].near_expiry, 0);
});

t('flagged values are not counted, retired campaigns are listed but left out of the totals', () => {
  const c = base();
  const r = base(); r.id = 'CW-C-9002'; r.status = 'retired';
  const rm = { schema_version: 1, id: 'RM-0001', type: 'domain', value: 'delivery-fixture.test', reason: 'expired', requested: '2027-02-01', status: 'suspended', status_date: '2027-02-01' };
  const rep = report(layout([c, r], [rm]));
  assert.equal(rep.campaigns[0].values, 1);
  assert.equal(rep.campaigns[0].flagged, 1);
  assert.equal(rep.totals.campaigns, 1);
});

t('the text report prints the table and writes nothing', () => {
  const root = layout([base()]);
  const before = fs.readdirSync(root).sort();
  const r = spawnSync(process.execPath, [TOOL, '--root', root, '--today', '2027-03-01'], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /CW-C-9001 +confirmed/);
  assert.match(r.stdout, /Totals/);
  assert.doesNotMatch(r.stdout, /[\u2013\u2014]/);
  assert.deepEqual(fs.readdirSync(root).sort(), before);
});

console.log(`all ${n} quality report tests passed`);
