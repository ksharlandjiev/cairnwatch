#!/usr/bin/env node
// Tests for tools/check-removals.mjs. Network access is injected, so these tests make no network calls.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkRemovals, daysBetween } from '../tools/check-removals.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TOKEN = 'Abcdef0123456789Abcdef0123456789';
let n = 0;
const t = async (name, fn) => { await fn(); n++; console.log(`ok - ${name}`); };

// A fixture campaign with a two-publisher domain (delivery-fixture.test) and a one-publisher contract.
function layout(removals) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-rm-'));
  fs.mkdirSync(path.join(root, 'data', 'campaigns'), { recursive: true });
  fs.mkdirSync(path.join(root, 'data', 'removals'), { recursive: true });
  fs.copyFileSync(path.join(HERE, 'fixtures', 'valid.json'), path.join(root, 'data', 'campaigns', 'CW-C-9001.json'));
  for (const r of removals) fs.writeFileSync(path.join(root, 'data', 'removals', `${r.id}.json`), JSON.stringify(r, null, 2) + '\n');
  return root;
}
const req = (o = {}) => ({ schema_version: 1, id: 'RM-0001', type: 'domain', value: 'delivery-fixture.test', reason: 'not_malicious', requested: '2027-01-16', status: 'open', ...o });
const proof = (method) => ({ method, token: TOKEN });
const calls = [];
const deps = ({ txt = [], file = null, txtError = null, fileError = null } = {}) => ({
  resolveTxt: async (d) => { calls.push(['txt', d]); if (txtError) throw txtError; return txt; },
  fetchText: async (u) => { calls.push(['get', u]); if (fileError) throw fileError; return file ?? { status: 404, body: '' }; },
});
const readReq = (root, id = 'RM-0001') => JSON.parse(fs.readFileSync(path.join(root, 'data', 'removals', `${id}.json`), 'utf8'));
const campaign = (root) => JSON.parse(fs.readFileSync(path.join(root, 'data', 'campaigns', 'CW-C-9001.json'), 'utf8'));
const run = (root, today, d, apply = false) => checkRemovals({ root, today, apply, deps: d });
const enotfound = Object.assign(new Error('x'), { code: 'ENOTFOUND' });

await t('day counting', () => assert.equal(daysBetween('2027-01-16', '2027-01-23'), 7));

await t('dry run writes nothing, even when proof is found', async () => {
  const root = layout([req({ proof: proof('dns_txt') })]);
  const before = fs.readFileSync(path.join(root, 'data', 'removals', 'RM-0001.json'), 'utf8');
  const [r] = await run(root, '2027-01-17', deps({ txt: [[`cw-removal=${TOKEN}`]] }));
  assert.equal(r.action, 'removed');
  assert.equal(fs.readFileSync(path.join(root, 'data', 'removals', 'RM-0001.json'), 'utf8'), before);
  assert.equal(campaign(root).indicators.length, 2);
});

await t('--apply with a DNS TXT proof removes the value and deletes it from campaigns', async () => {
  const root = layout([req({ proof: proof('dns_txt') })]);
  await run(root, '2027-01-17', deps({ txt: [['v=spf1 -all'], [`cw-removal=${TOKEN}`]] }), true);
  const r = readReq(root);
  assert.equal(r.status, 'removed');
  assert.equal(r.status_date, '2027-01-17');
  assert.deepEqual(campaign(root).indicators.map((i) => i.type), ['eth_address']);
});

await t('removing the only critical indicator downgrades the campaign to watch', async () => {
  const root = layout([req({ proof: proof('dns_txt') })]);
  assert.equal(campaign(root).status, 'confirmed');
  await run(root, '2027-01-17', deps({ txt: [[`cw-removal=${TOKEN}`]] }), true);
  assert.equal(campaign(root).status, 'watch');
});

await t('a well-known file with the token is proof; a wrong token is not', async () => {
  let root = layout([req({ proof: proof('well_known_file') })]);
  let [r] = await run(root, '2027-01-17', deps({ file: { status: 200, body: `${TOKEN}\n` } }));
  assert.equal(r.action, 'removed');
  assert.ok(calls.some(([k, u]) => k === 'get' && u === 'https://delivery-fixture.test/.well-known/cw-removal.txt'));
  root = layout([req({ proof: proof('well_known_file') })]);
  [r] = await run(root, '2027-01-17', deps({ file: { status: 200, body: 'WrongToken0123456789WrongToken01' } }));
  assert.equal(r.action, 'none');
  root = layout([req({ proof: proof('well_known_file') })]);
  [r] = await run(root, '2027-01-17', deps({ file: { status: 301, body: TOKEN } }));
  assert.equal(r.action, 'none', 'a redirect is not proof');
});

await t('no proof after 7 days with two independent publishers: kept with its basis', async () => {
  const root = layout([req({ proof: proof('dns_txt') })]);
  await run(root, '2027-01-23', deps({ txtError: enotfound }), true);
  const r = readReq(root);
  assert.equal(r.status, 'kept');
  assert.equal(r.kept_basis, 'two_independent_publishers_and_no_ownership_proof');
  assert.equal(campaign(root).indicators.length, 2, 'kept values stay in campaigns');
});

await t('before 7 days and without proof nothing changes', async () => {
  const root = layout([req({ proof: proof('dns_txt') })]);
  const [r] = await run(root, '2027-01-22', deps({ txtError: enotfound }));
  assert.equal(r.action, 'none');
});

await t('an inconclusive lookup never produces kept', async () => {
  const root = layout([req({ proof: proof('dns_txt') })]);
  const [r] = await run(root, '2027-01-23', deps({ txtError: Object.assign(new Error('x'), { code: 'ESERVFAIL' }) }));
  assert.equal(r.action, 'none');
});

await t('a single-publisher value is not kept; it expires after 14 days of silence', async () => {
  const mk = () => layout([req({ id: 'RM-0002', type: 'eth_address', value: '0x1111111111111111111111111111111111111111' })]);
  let root = mk();
  let [r] = await run(root, '2027-01-23', deps());
  assert.equal(r.action, 'none');
  root = mk();
  [r] = await run(root, '2027-01-30', deps(), true);
  assert.equal(r.action, 'removed');
  assert.equal(readReq(root, 'RM-0002').status, 'removed');
  assert.deepEqual(campaign(root).indicators.map((i) => i.type), ['domain']);
});

await t('an allow-listed domain is removed without any lookup', async () => {
  calls.length = 0;
  const root = layout([req({ value: 'cdn.jsdelivr.net', proof: proof('dns_txt') })]);
  const [r] = await run(root, '2027-01-17', deps());
  assert.equal(r.action, 'removed');
  assert.equal(calls.length, 0);
});

await t('a value that is not listed is never looked up', async () => {
  calls.length = 0;
  const root = layout([req({ value: 'not-listed.test', proof: proof('dns_txt') })]);
  const [r] = await run(root, '2027-01-17', deps({ txt: [[`cw-removal=${TOKEN}`]] }));
  assert.equal(r.action, 'none');
  assert.equal(calls.length, 0);
});

await t('no proof token means no lookup; non-domain types never use the network', async () => {
  calls.length = 0;
  const root = layout([req({ proof: { method: 'none' } }), req({ id: 'RM-0002', type: 'eth_address', value: '0x1111111111111111111111111111111111111111', proof: proof('dns_txt') })]);
  await run(root, '2027-01-17', deps());
  assert.equal(calls.length, 0);
});

await t('requests that are already resolved are ignored', async () => {
  const root = layout([req({ status: 'kept', status_date: '2027-01-20', kept_basis: 're_verified_attacker_infrastructure' })]);
  assert.deepEqual(await run(root, '2027-03-01', deps()), []);
});


// ---- packages, urls and host artifacts ----
const src = (quote) => ({ url: 'https://publisher-one.test/report', publisher: 'Publisher One', retrieved: '2027-01-15', quote });
function layoutTypes(removals) {
  const root = layout(removals);
  const f = path.join(root, 'data', 'campaigns', 'CW-C-9001.json');
  const c = JSON.parse(fs.readFileSync(f, 'utf8'));
  c.indicators.push(
    { type: 'package', value: 'npm:fixture-bad-pkg', role: 'attacker_infra', confidence_level: 'watch', sources: [src('the package fixture-bad-pkg steals data')] },
    { type: 'url', value: 'https://delivery-fixture.test/payload/loader.js', role: 'attacker_infra', confidence_level: 'watch', sources: [src('loaded from https://delivery-fixture.test/payload/loader.js')] },
    { type: 'host_artifact', kind: 'mutex', value: 'FixtureMutex99', role: 'persistence', confidence_level: 'watch', sources: [src('the sample creates FixtureMutex99')] },
  );
  fs.writeFileSync(f, JSON.stringify(c, null, 2));
  return root;
}
const PKG_URL = 'https://www.npmjs.com/package/fixture-bad-pkg';
const pkgReq = (o = {}) => req({ type: 'package', value: 'npm:fixture-bad-pkg', proof: { method: 'registry_statement', token: TOKEN, url: PKG_URL }, ...o });
const page = (body, status = 200) => ({ status, body });

await t('package: a registry page that shows the token and names the package removes the value', async () => {
  calls.length = 0;
  const root = layoutTypes([pkgReq()]);
  const [r] = await run(root, '2027-01-17', deps({ file: page(`<h1>fixture-bad-pkg</h1><p>Maintainer note: ${TOKEN}</p>`) }), true);
  assert.equal(r.action, 'removed');
  assert.match(r.note, /registry_statement/);
  assert.deepEqual(calls, [['get', PKG_URL]], 'only the registry URL is fetched, no DNS');
  assert.equal(readReq(root).status, 'removed');
  assert.equal(campaign(root).indicators.some((i) => i.type === 'package'), false);
});

await t('package: a security advisory page on the registry domain works too', async () => {
  const root = layoutTypes([pkgReq({ proof: { method: 'registry_statement', token: TOKEN, url: 'https://blog.pypi.org/posts/fixture-bad-pkg-advisory/' }, type: 'package', value: 'pypi:fixture-bad-pkg' })]);
  const f = path.join(root, 'data', 'campaigns', 'CW-C-9001.json');
  const c = JSON.parse(fs.readFileSync(f, 'utf8'));
  c.indicators.find((i) => i.type === 'package').value = 'pypi:fixture-bad-pkg';
  fs.writeFileSync(f, JSON.stringify(c, null, 2));
  const [r] = await run(root, '2027-01-17', deps({ file: page(`Advisory for fixture-bad-pkg. ${TOKEN}`) }));
  assert.equal(r.action, 'removed');
});

await t('package: no token on the page, a missing page, or a page that does not name the package prove nothing', async () => {
  for (const file of [page('fixture-bad-pkg is fine'), page('', 404), page(`${TOKEN}`), page(`x${TOKEN}y fixture-bad-pkg`)]) {
    const root = layoutTypes([pkgReq()]);
    const [r] = await run(root, '2027-01-17', deps({ file }));
    assert.equal(r.action, 'none');
  }
});

await t('package: a URL outside the registry domain is never fetched', async () => {
  for (const url of ['https://evil.test/fixture-bad-pkg', 'https://github.com/x/fixture-bad-pkg', 'http://www.npmjs.com/package/fixture-bad-pkg', 'https://www.npmjs.com.evil.test/package/fixture-bad-pkg', 'https://www.npmjs.com/package/other-package', 'https://user@www.npmjs.com/package/fixture-bad-pkg', 'https://127.0.0.1/fixture-bad-pkg']) {
    calls.length = 0;
    const root = layoutTypes([pkgReq({ proof: { method: 'registry_statement', token: TOKEN, url } })]);
    const [r] = await run(root, '2027-01-17', deps({ file: page(`fixture-bad-pkg ${TOKEN}`) }));
    assert.equal(r.action, 'none', url);
    assert.equal(calls.length, 0, url);
  }
});

await t('package: a package that is not listed is never looked up; an unreachable registry is inconclusive and never kept', async () => {
  calls.length = 0;
  let root = layoutTypes([pkgReq({ value: 'npm:not-listed-pkg', proof: { method: 'registry_statement', token: TOKEN, url: 'https://www.npmjs.com/package/not-listed-pkg' } })]);
  await run(root, '2027-01-17', deps({ file: page(`not-listed-pkg ${TOKEN}`) }));
  assert.equal(calls.length, 0);
  root = layoutTypes([pkgReq()]);
  const [r] = await run(root, '2027-01-23', deps({ fileError: Object.assign(new Error('x'), { code: 'ECONNREFUSED' }) }));
  assert.equal(r.action, 'none');
});

await t('url: the well-known file on the host of the URL removes the value; DNS is not asked', async () => {
  calls.length = 0;
  const root = layoutTypes([req({ type: 'url', value: 'https://delivery-fixture.test/payload/loader.js', proof: proof('well_known_file') })]);
  const [r] = await run(root, '2027-01-17', deps({ file: page(`${TOKEN}\n`) }), true);
  assert.equal(r.action, 'removed');
  assert.deepEqual(calls, [['get', 'https://delivery-fixture.test/.well-known/cw-removal.txt']]);
  assert.equal(campaign(root).indicators.some((i) => i.type === 'url'), false);
});

await t('url: a DNS TXT record alone is not accepted for a url', async () => {
  const root = layoutTypes([req({ type: 'url', value: 'https://delivery-fixture.test/payload/loader.js', proof: proof('dns_txt') })]);
  const [r] = await run(root, '2027-01-17', deps({ txt: [[`cw-removal=${TOKEN}`]] }));
  assert.equal(r.action, 'none');
});

await t('host artifact: the well-known file on proof.domain removes the value', async () => {
  calls.length = 0;
  const root = layoutTypes([req({ type: 'host_artifact', value: 'FixtureMutex99', proof: { method: 'well_known_file', token: TOKEN, domain: 'owner-fixture.test' } })]);
  const [r] = await run(root, '2027-01-17', deps({ file: page(TOKEN) }));
  assert.equal(r.action, 'removed');
  assert.deepEqual(calls, [['get', 'https://owner-fixture.test/.well-known/cw-removal.txt']]);
});

await t('host artifact: no domain, an IP address as domain, or the wrong token means no lookup or no proof', async () => {
  for (const p of [{ method: 'well_known_file', token: TOKEN }, { method: 'well_known_file', token: TOKEN, domain: '192.0.2.10' }]) {
    calls.length = 0;
    const root = layoutTypes([req({ type: 'host_artifact', value: 'FixtureMutex99', proof: p })]);
    const [r] = await run(root, '2027-01-17', deps({ file: page(TOKEN) }));
    assert.equal(r.action, 'none');
    assert.equal(calls.length, 0);
  }
  const root = layoutTypes([req({ type: 'host_artifact', value: 'FixtureMutex99', proof: { method: 'well_known_file', token: TOKEN, domain: 'owner-fixture.test' } })]);
  assert.equal((await run(root, '2027-01-17', deps({ file: page('Zzzzzzzzzzzzzzzzzzzzzzzzzzzz') })))[0].action, 'none');
});

await t('other types have no proof method: no network call, ever', async () => {
  calls.length = 0;
  const root = layoutTypes([req({ type: 'eth_address', value: '0x1111111111111111111111111111111111111111', proof: { method: 'registry_statement', token: TOKEN, url: PKG_URL } })]);
  await run(root, '2027-01-17', deps({ file: page(TOKEN) }));
  assert.equal(calls.length, 0);
});

console.log(`all ${n} removal checker tests passed`);
