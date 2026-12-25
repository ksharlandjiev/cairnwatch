#!/usr/bin/env node
// A fixture layout that uses every indicator type, marker kind and optional campaign field, built into a temporary root with the real tools.
//   node tests/all-types.mjs                 checks it (validator, lists, CSV, STIX, MISP, site)
//   node tests/all-types.mjs <file>          also writes the STIX bundle to <file>, so CI can run the OASIS validator on it
// Why: the committed data may not use a new type yet, and the OASIS check in CI only sees the committed bundle.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { buildCsv, buildMisp, buildStix } from '../tools/build-exports.mjs';
import { buildSite } from '../tools/build-site.mjs';
import { deriveOutputs, listJson, readJson } from '../tools/lib/common.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.join(HERE, 'fixtures', 'all-types');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-all-'));
fs.cpSync(path.join(SRC, 'campaigns'), path.join(root, 'data', 'campaigns'), { recursive: true });
const tool = (name) => spawnSync(process.execPath, [path.join(HERE, '..', 'tools', name), '--root', root], { encoding: 'utf8' });
let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`ok - ${name}`); };

try {
  assert.equal(tool('build-indicators.mjs').status, 0);
  const campaigns = listJson(path.join(root, 'data', 'campaigns')).map(readJson);
  const types = new Set(campaigns.flatMap((c) => c.indicators.map((i) => i.type)));

  t('the validator accepts the fixture and warns about the weak hashes', () => {
    const v = tool('validate.mjs');
    assert.equal(v.status, 0, v.stdout + v.stderr);
    assert.match(v.stdout, /md5, sha1, ja3, ja3s or jarm value\(s\): confidence is capped at watch/);
  });
  t('the fixture uses every new indicator type, a marker kind and every optional campaign field', () => {
    for (const x of ['package', 'prompt_sha256', 'md5', 'sha1', 'marker', 'url', 'host_artifact', 'cmdline_pattern', 'user_agent', 'tls_fingerprint']) assert.ok(types.has(x), x);
    const c = campaigns[0];
    assert.ok(c.automation && c.tooling?.length && c.related?.length && c.scope?.length && c.targets?.length && c.attack_techniques?.length && c.cve?.length && c.detections?.length);
    assert.ok(c.indicators.some((i) => i.kind === 'path' && i.role === 'persistence'));
    assert.ok(c.indicators.some((i) => i.version_range));
  });
  t('every type reaches the lists, the CSV files, STIX and MISP', () => {
    const { rows, files } = deriveOutputs(campaigns.map((data) => ({ data })), [], new Set());
    for (const name of ['packages.txt', 'prompt-hashes.txt', 'md5.txt', 'sha1.txt', 'urls.txt', 'host-artifacts.txt', 'cmdline-patterns.txt', 'user-agents.txt', 'tls-fingerprints.txt']) assert.ok(files[name].split('\n').length > 2, name);
    const csv = buildCsv(rows);
    for (const name of ['packages.csv', 'prompt-hashes.csv', 'md5.csv', 'sha1.csv', 'urls.csv', 'host-artifacts.csv', 'cmdline-patterns.csv', 'user-agents.csv', 'tls-fingerprints.csv']) assert.ok(csv[name].split('\r\n').length > 2, name);
    const stix = buildStix(campaigns);
    assert.equal(stix.objects.filter((o) => o.type === 'indicator').length, rows.length);
    // vulnerability and link attributes come from cve and detections, not from indicators
    assert.equal(Object.values(buildMisp(campaigns).events).flatMap((e) => e.Event.Attribute).filter((a) => !['vulnerability', 'link'].includes(a.type)).length, rows.length);
  });
  t('the site builds, with a packages page and no raw prompt text anywhere', () => {
    const site = buildSite(campaigns);
    assert.ok(site['packages.html']);
    assert.ok(Object.values(site).every((h) => !/ignore previous/i.test(h)));
  });
  if (process.argv[2]) {
    fs.mkdirSync(path.dirname(path.resolve(process.argv[2])), { recursive: true });
    fs.writeFileSync(process.argv[2], JSON.stringify(buildStix(campaigns), null, 1) + '\n');
    console.log(`STIX bundle of the fixture written to ${process.argv[2]}`);
  }
  console.log(`all ${n} all-types tests passed`);
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
