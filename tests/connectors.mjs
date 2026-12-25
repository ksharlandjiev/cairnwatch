#!/usr/bin/env node
// Tests for the connector examples. Dry-run mode only, and a fake HTTP function: no network, no credentials. Node 20+.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { run as sentinel, selectIndicators, batches, endpoint, API_VERSION } from '../connectors/sentinel/upload-indicators.mjs';
import { run as splunk, buildLookups } from '../connectors/splunk/build-lookup.mjs';
import { TAXII_COLLECTION_ID, SITE_URL } from '../tools/build-exports.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let n = 0;
const t = async (name, fn) => { await fn(); n++; console.log(`ok - ${name}`); };
const tmp = fs.mkdtempSync(path.join(process.env.KIROCREW_SCRATCH ?? os.tmpdir(), 'cw-conn-'));
const ind = (id, pattern, valid_until) => ({ type: 'indicator', spec_version: '2.1', id: `indicator--${id}`, created: '2026-12-01T00:00:00.000Z', modified: '2026-12-01T00:00:00.000Z', created_by_ref: 'identity--x', pattern, pattern_type: 'stix', valid_from: '2026-12-01T00:00:00.000Z', ...(valid_until ? { valid_until } : {}) });
const bundle = { type: 'bundle', id: 'bundle--1', objects: [
  { type: 'identity', id: 'identity--x' },
  ind('a', "[domain-name:value = 'live.test']", '2027-06-01T00:00:00.000Z'),
  ind('b', "[domain-name:value = 'old.test']", '2026-01-01T00:00:00.000Z'),
  ind('c', "[domain-name:value = 'unknown.test']"),
  ind('d', "[x-cairnwatch-eth-address:value = '0xabc']"),
] };
const file = path.join(tmp, 'bundle.json');
fs.writeFileSync(file, JSON.stringify(bundle));
const logs = () => { const l = []; return [l, (m) => l.push(m)]; };

await t('Sentinel dry run needs no network and no credentials, and sends nothing', async () => {
  const [l, log] = logs();
  const r = await sentinel(['--file', file, '--as-of', '2027-01-10'], {}, () => { throw new Error('network call in dry run'); }, log);
  assert.deepEqual([r.sent, r.indicators, r.requests, r.skipped], [0, 2, 1, { expired: 1, custom_pattern: 1 }]);
  assert.ok(l[0].startsWith('dry run:') && l.join('\n').includes('<workspace id>'));
});
await t('Sentinel drops expired and custom-pattern indicators, keeps unknown validity, removes created_by_ref', () => {
  const { kept } = selectIndicators(bundle, '2027-01-10');
  assert.deepEqual(kept.map((o) => o.id), ['indicator--a', 'indicator--c']);
  assert.ok(kept.every((o) => !('created_by_ref' in o)));
  assert.equal(selectIndicators(bundle, '2026-01-01').kept.length, 3, 'an indicator is not expired on its valid_until date');
});
await t('Sentinel batches hold at most 100 objects', () => {
  assert.deepEqual(batches(Array.from({ length: 250 }, (_, i) => i)).map((b) => b.length), [100, 100, 50]);
});
await t('Sentinel --send needs the environment, and uses it with the documented request shape', async () => {
  await assert.rejects(() => sentinel(['--file', file, '--send'], {}, () => { throw new Error('no'); }, () => {}), /SENTINEL_WORKSPACE_ID/);
  await assert.rejects(() => sentinel(['--file', file, '--send'], { SENTINEL_WORKSPACE_ID: 'x', SENTINEL_ACCESS_TOKEN: 'y' }, () => {}, () => {}), /GUID/);
  const calls = [];
  const ws = '00000000-1111-2222-3333-444444444444';
  const [l, log] = logs();
  const r = await sentinel(['--file', file, '--as-of', '2027-01-10', '--send'], { SENTINEL_WORKSPACE_ID: ws, SENTINEL_ACCESS_TOKEN: 'fake-secret-value' }, async (url, init) => { calls.push([url, init]); return { ok: true, status: 200 }; }, log);
  assert.equal(r.sent, 2);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], `https://api.ti.sentinel.azure.com/workspaces/${ws}/threat-intelligence-stix-objects:upload?api-version=${API_VERSION}`);
  assert.equal(calls[0][0], endpoint(ws));
  assert.equal(calls[0][1].method, 'POST');
  assert.equal(calls[0][1].headers.Authorization, 'Bearer fake-secret-value');
  const body = JSON.parse(calls[0][1].body);
  assert.equal(body.sourcesystem, 'Cairnwatch');
  assert.equal(body.stixobjects.length, 2);
  assert.ok(!l.join('\n').includes('fake-secret-value'), 'the credential is never logged');
  await assert.rejects(() => sentinel(['--file', file, '--send'], { SENTINEL_WORKSPACE_ID: ws, SENTINEL_ACCESS_TOKEN: 'z' }, async () => ({ ok: false, status: 403 }), () => {}), /HTTP 403/);
});
await t('Sentinel refuses a payload with an IP address', () => {
  const bad = { type: 'bundle', objects: [ind('e', "[url:value = 'http://10.0.0.1/x']")] };
  assert.throws(() => selectIndicators(bad, '2027-01-10'), /IP address/);
});
await t('the Sentinel script holds no credential and the real bundle yields only matchable indicators', () => {
  const code = fs.readFileSync(path.join(ROOT, 'connectors', 'sentinel', 'upload-indicators.mjs'), 'utf8');
  assert.ok(!/Bearer [A-Za-z0-9._-]{20,}/.test(code) && !/eyJ[A-Za-z0-9_-]{10,}/.test(code));
  const real = JSON.parse(fs.readFileSync(path.join(ROOT, 'feeds', 'stix-2.1', 'cairnwatch.json'), 'utf8'));
  const { kept } = selectIndicators(real, fs.readFileSync(path.join(ROOT, 'feeds', 'as-of.txt'), 'utf8').trim());
  assert.ok(kept.length > 0 && kept.every((o) => !/x-cairnwatch-/.test(o.pattern)));
});
await t('the Sentinel script runs from the command line in dry run mode', () => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'connectors', 'sentinel', 'upload-indicators.mjs'), '--file', file, '--as-of', '2027-01-10'], { encoding: 'utf8', env: { PATH: process.env.PATH } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /dry run: 2 indicators/);
});

const rows = [
  { type: 'domain', value: 'Live.test', campaign: 'CW-C-1', confidence_level: 'critical', last_seen: '2026-12-20', valid_until: '2027-06-18' },
  { type: 'domain', value: 'old.test', campaign: 'CW-C-1', confidence_level: 'watch', last_seen: null, valid_until: '2026-01-01' },
  { type: 'sha256', value: 'A'.repeat(64), campaign: 'CW-C-2', confidence_level: 'watch', last_seen: null, valid_until: null },
  { type: 'user_agent', value: 'Bad, "agent"/1.0', campaign: 'CW-C-2', confidence_level: 'watch', last_seen: null, valid_until: null },
  { type: 'package', value: 'npm:x', campaign: 'CW-C-3', confidence_level: 'watch', last_seen: null, valid_until: null },
];
await t('Splunk lookups hold active values only, with a wildcard row for each domain, and quote CSV cells', () => {
  const { files, counts } = buildLookups(rows, '2027-01-10');
  assert.deepEqual(counts, { domains: 1, sha256: 1, user_agents: 1 });
  assert.equal(files['cairnwatch_domains.csv'], 'domain,campaign,confidence_level,last_seen,valid_until\r\n*.live.test,CW-C-1,critical,2026-12-20,2027-06-18\r\nlive.test,CW-C-1,critical,2026-12-20,2027-06-18\r\n');
  assert.ok(!files['cairnwatch_domains.csv'].includes('old.test'));
  assert.ok(files['cairnwatch_sha256.csv'].includes(`${'a'.repeat(64)},CW-C-2,watch,,`));
  assert.ok(files['cairnwatch_user_agents.csv'].includes('"Bad, ""agent""/1.0",CW-C-2'));
  assert.throws(() => buildLookups([{ ...rows[0], value: 'host 10.1.2.3' }], '2027-01-10').files, /IP address/);
});
await t('Splunk build-lookup dry run writes nothing; --out writes three files; no --out and no --dry-run is an error', () => {
  const src = path.join(tmp, 'indicators.json');
  fs.writeFileSync(src, JSON.stringify({ indicators: rows }));
  const [, log] = logs();
  const out = path.join(tmp, 'lk');
  splunk(['--dry-run', '--file', src, '--as-of', '2027-01-10', '--out', out], log);
  assert.ok(!fs.existsSync(out));
  splunk(['--file', src, '--as-of', '2027-01-10', '--out', out], log);
  assert.deepEqual(fs.readdirSync(out).sort(), ['cairnwatch_domains.csv', 'cairnwatch_sha256.csv', 'cairnwatch_user_agents.csv']);
  assert.throws(() => splunk(['--file', src], log), /--out/);
  assert.throws(() => splunk(['--file', src, '--dry-run', '--as-of', 'tomorrow'], log), /as-of/);
});
await t('the real indicator list builds Splunk lookups without an expired value', () => {
  const { files } = splunk(['--dry-run', '--as-of', '2099-01-01'], () => {});
  assert.ok(files['cairnwatch_domains.csv'].split('\r\n').length >= 1);
  const today = new Date().toISOString().slice(0, 10);
  const real = JSON.parse(fs.readFileSync(path.join(ROOT, 'feeds', 'indicators', 'indicators.json'), 'utf8')).indicators.filter((r) => r.type === 'domain' && r.valid_until && r.valid_until < today);
  const now = splunk(['--dry-run'], () => {}).files['cairnwatch_domains.csv'];
  for (const r of real) assert.ok(!now.includes(`${r.value.toLowerCase()},`));
});
await t('the Splunk conf files define the lookups that the saved searches use, switched off', () => {
  const tr = fs.readFileSync(path.join(ROOT, 'connectors', 'splunk', 'transforms.conf'), 'utf8');
  const ss = fs.readFileSync(path.join(ROOT, 'connectors', 'splunk', 'savedsearches.conf'), 'utf8');
  const defined = [...tr.matchAll(/^\[(.+)\]$/gm)].map((m) => m[1]);
  const used = [...ss.matchAll(/\| lookup (\w+) /g)].map((m) => m[1]);
  assert.ok(used.length >= 3 && used.every((u) => defined.includes(u)));
  assert.equal((ss.match(/^enableSched = 0$/gm) ?? []).length, [...ss.matchAll(/^\[/gm)].length);
  assert.ok(tr.includes('WILDCARD(domain)'));
});
await t('the OpenCTI note uses the real TAXII collection id and address, and links the media type guide', () => {
  const note = fs.readFileSync(path.join(ROOT, 'connectors', 'opencti', 'README.md'), 'utf8');
  assert.ok(note.includes(TAXII_COLLECTION_ID) && note.includes(`${SITE_URL}/taxii2/api/`) && note.includes('guides/taxii-media-type.md'));
  assert.ok(fs.existsSync(path.join(ROOT, 'guides', 'taxii-media-type.md')));
});
await t('no connector file has an IP address, an emoji or a long dash', () => {
  const dir = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? dir(path.join(d, e.name)) : [path.join(d, e.name)]));
  for (const f of dir(path.join(ROOT, 'connectors'))) {
    const s = fs.readFileSync(f, 'utf8');
    assert.ok(!/\b\d{1,3}(\.\d{1,3}){3}\b/.test(s), f);
    assert.ok(!/[\u2013\u2014\p{Extended_Pictographic}]/u.test(s), f);
  }
});
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`all ${n} connector tests passed`);
