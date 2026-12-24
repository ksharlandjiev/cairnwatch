#!/usr/bin/env node
// Tests for the standard exports and the website. Node 20+, no dependencies.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildMisp, buildStix, stixPattern, uuid5 } from '../tools/build-exports.mjs';
import { buildSite } from '../tools/build-site.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const campaigns = fs.readdirSync(path.join(ROOT, 'campaigns')).filter((f) => f.endsWith('.json')).sort().map((f) => JSON.parse(fs.readFileSync(path.join(ROOT, 'campaigns', f), 'utf8')));
let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`ok - ${name}`); };

t('ids are stable and UUID version 4 shaped', () => {
  assert.equal(uuid5('x'), uuid5('x'));
  assert.notEqual(uuid5('x'), uuid5('y'));
  assert.match(uuid5('x'), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});
t('the STIX bundle is deterministic and covers every indicator', () => {
  const a = JSON.stringify(buildStix(campaigns));
  assert.equal(a, JSON.stringify(buildStix(campaigns)));
  const b = JSON.parse(a);
  const live = campaigns.filter((c) => c.status !== 'retired');
  const inds = b.objects.filter((o) => o.type === 'indicator');
  assert.equal(inds.length, live.reduce((s, c) => s + c.indicators.length, 0));
  assert.equal(b.objects.filter((o) => o.type === 'campaign').length, live.length);
  assert.equal(b.objects.filter((o) => o.type === 'relationship' && o.relationship_type === 'indicates').length, inds.length);
  for (const o of b.objects.filter((x) => x.type !== 'marking-definition')) assert.deepEqual(o.object_marking_refs, ['marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9'], o.id);
});
t('STIX patterns escape quotes and backslashes', () => {
  assert.equal(stixPattern({ type: 'domain', value: "a'b.top" }), "[domain-name:value = 'a\\'b.top']");
  assert.equal(stixPattern({ type: 'sha256', value: 'AB' }), "[file:hashes.'SHA-256' = 'ab']");
  assert.equal(stixPattern({ type: 'key_sha256', value: 'AB' }), "[x-cairnwatch-key-sha256:value = 'ab']");
});
t('the MISP feed has one event per campaign with indicators, TLP:CLEAR, critical values marked for IDS', () => {
  const m = buildMisp(campaigns);
  const withInd = campaigns.filter((c) => c.status !== 'retired' && c.indicators.length);
  assert.equal(Object.keys(m.manifest).length, withInd.length);
  for (const e of Object.values(m.events)) {
    assert.deepEqual(e.Event.Tag, [{ name: 'tlp:clear' }]);
    assert.ok(e.Event.Attribute.length > 0);
  }
  const all = Object.values(m.events).flatMap((e) => e.Event.Attribute);
  const crit = withInd.flatMap((c) => c.indicators).filter((i) => i.confidence_level === 'critical').map((i) => i.value).sort();
  assert.deepEqual(all.filter((a) => a.to_ids).map((a) => a.value).sort(), crit);
});
t('a key hash becomes a MISP text attribute', () => {
  const c = { ...campaigns[0], indicators: [{ type: 'key_sha256', value: 'a'.repeat(64), role: 'key', confidence_level: 'watch', sources: [{ publisher: 'P', url: null, retrieved: '2027-01-01', quote: 'x' }] }] };
  const a = Object.values(buildMisp([c]).events)[0].Event.Attribute[0];
  assert.equal(a.type, 'text');
  assert.equal(a.value, 'a'.repeat(64));
});
t('the committed exports are up to date', () => {
  const committed = fs.readFileSync(path.join(ROOT, 'exports', 'stix-2.1', 'cairnwatch.json'), 'utf8');
  assert.equal(committed, JSON.stringify(buildStix(campaigns), null, 1) + '\n', 'run: node tools/build-exports.mjs');
});
t('the website escapes every value and has a page per campaign and per indicator', () => {
  const evil = { ...campaigns[0], id: 'CW-C-9999', summary: '<script>alert(1)</script>', indicators: [{ ...campaigns[0].indicators[0], value: 'x"><img src=x>.top' }] };
  const files = buildSite([evil]);
  const html = Object.values(files).join('\n');
  assert.ok(!html.includes('<script>alert(1)'));
  assert.ok(!html.includes('<img src=x>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  const site = buildSite(campaigns);
  const live = campaigns.filter((c) => c.status !== 'retired');
  assert.equal(Object.keys(site).filter((f) => f.startsWith('campaigns/')).length, live.length);
  assert.ok(Object.keys(site).filter((f) => f.startsWith('i/')).length >= 1);
  assert.ok(!Object.values(site).some((h) => /<script/i.test(h)), 'no scripts on the site');
});
console.log(`all ${n} export and site tests passed`);
