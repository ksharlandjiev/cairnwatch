#!/usr/bin/env node
// Tests for the STIX 2.1 attack-pattern objects and the campaign relationships. Node 20+, no dependencies, no network.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildStix } from '../tools/build-exports.mjs';
import { ATTACK_NAMES, attackName } from '../tools/lib/attack-names.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const base = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'campaigns', 'CW-C-0001.json'), 'utf8'));
let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`ok - ${name}`); };
const camp = (id, extra = {}) => ({ ...base, id, indicators: [], attack: undefined, attack_techniques: undefined, related: undefined, ...extra });

t('each technique becomes one attack-pattern with a MITRE ATT&CK external reference, shared between campaigns', () => {
  const b = buildStix([camp('CW-C-9201', { attack_techniques: ['T1059.007', 'T1566'] }), camp('CW-C-9202', { attack_techniques: ['T1059.007'] })]);
  const aps = b.objects.filter((o) => o.type === 'attack-pattern');
  assert.deepEqual(aps.map((o) => o.external_references[0].external_id).sort(), ['T1059.007', 'T1566']);
  const js = aps.find((o) => o.external_references[0].external_id === 'T1059.007');
  assert.equal(js.name, 'JavaScript');
  assert.equal(js.external_references[0].source_name, 'mitre-attack');
  assert.equal(js.external_references[0].url, 'https://attack.mitre.org/techniques/T1059/007/');
  const uses = b.objects.filter((o) => o.type === 'relationship' && o.relationship_type === 'uses');
  assert.equal(uses.length, 3);
  assert.equal(uses.filter((o) => o.target_ref === js.id).length, 2);
});
t('a relationship points at objects that exist in the bundle', () => {
  const b = buildStix([camp('CW-C-9201', { attack_techniques: ['T1566.002'], related: ['CW-C-9202'] }), camp('CW-C-9202', { related: ['CW-C-9201'] })]);
  const ids = new Set(b.objects.map((o) => o.id));
  for (const r of b.objects.filter((o) => o.type === 'relationship')) assert.ok(ids.has(r.source_ref) && ids.has(r.target_ref), r.id);
});
t('related campaigns give one related-to relationship, also when both records name each other', () => {
  const b = buildStix([camp('CW-C-9201', { related: ['CW-C-9202'] }), camp('CW-C-9202', { related: ['CW-C-9201'] }), camp('CW-C-9203', { related: ['CW-C-9201', 'CW-C-9999'] })]);
  const rel = b.objects.filter((o) => o.type === 'relationship' && o.relationship_type === 'related-to');
  assert.equal(rel.length, 2);
  assert.equal(new Set(rel.map((o) => o.id)).size, 2);
});
t('a retired campaign has no attack-pattern and no relationship', () => {
  const b = buildStix([camp('CW-C-9201', { status: 'retired', attack_techniques: ['T1059'] })]);
  assert.equal(b.objects.filter((o) => o.type === 'attack-pattern' || o.relationship_type === 'uses').length, 0);
});
t('an unknown technique id gets a generic name; names in the table match their ids', () => {
  assert.equal(attackName('T9999'), 'MITRE ATT&CK technique T9999');
  for (const id of Object.keys(ATTACK_NAMES)) assert.match(id, /^T\d{4}(\.\d{3})?$/);
});
t('the attack field name wins over the table and ids are stable', () => {
  const c = camp('CW-C-9201', { attack: [{ id: 'T1059.007', name: 'Own name' }] });
  const a = JSON.stringify(buildStix([c]));
  assert.equal(a, JSON.stringify(buildStix([c])));
  assert.equal(JSON.parse(a).objects.find((o) => o.type === 'attack-pattern').name, 'Own name');
});
t('the committed bundle has no IP address in any attack-pattern or relationship', () => {
  const b = JSON.parse(fs.readFileSync(path.join(ROOT, 'feeds', 'stix-2.1', 'cairnwatch.json'), 'utf8'));
  const text = JSON.stringify(b.objects.filter((o) => o.type === 'attack-pattern' || o.type === 'relationship'));
  assert.ok(!/\b\d{1,3}(\.\d{1,3}){3}\b/.test(text));
});
console.log(`${n} tests passed`);
