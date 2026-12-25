// Static checks of the TAXII 2.1 layout, without any network. Run: node tests/taxii.mjs
// The layout was also checked with the taxii2-client and stix2 Python packages against a local server (see guides/taxii-media-type.md).
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildStix, buildTaxii, TAXII_COLLECTION_ID } from '../tools/build-exports.mjs';
import { listJson, readJson } from '../tools/lib/common.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const campaigns = listJson(path.join(ROOT, 'data', 'campaigns')).map(readJson);
const removals = listJson(path.join(ROOT, 'data', 'removals')).map(readJson);
const bundle = buildStix(campaigns, removals);
const BASE = 'https://example.test/site';
const files = buildTaxii(bundle, BASE);
const TAXII = 'application/taxii+json;version=2.1';
const STIX = 'application/stix+json;version=2.1';
const TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
let failed = 0;
const t = (name, fn) => { try { fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.log(`FAIL ${name}\n     ${e.message}`); } };
const j = (p) => JSON.parse(files[p]);
const objPath = `taxii2/api/collections/${TAXII_COLLECTION_ID}`;

t('every endpoint exists as index.json and as an identical index.html (trailing-slash URL on GitHub Pages)', () => {
  const dirs = ['taxii2', 'taxii2/api', 'taxii2/api/collections', objPath, `${objPath}/manifest`, `${objPath}/objects`];
  for (const d of dirs) {
    assert.ok(files[`${d}/index.json`], d);
    assert.equal(files[`${d}/index.html`], files[`${d}/index.json`], d);
  }
  assert.equal(Object.keys(files).length, dirs.length * 2);
});
t('discovery: required fields, default is one of api_roots, URLs end with a slash and sit under the base', () => {
  const d = j('taxii2/index.json');
  assert.equal(typeof d.title, 'string');
  assert.ok(Array.isArray(d.api_roots) && d.api_roots.length >= 1);
  assert.ok(d.api_roots.includes(d.default));
  for (const u of d.api_roots) { assert.ok(u.startsWith(`${BASE}/taxii2/`)); assert.ok(u.endsWith('/')); }
});
t('API root: title, versions with the TAXII 2.1 media type, max_content_length covers the objects file', () => {
  const r = j('taxii2/api/index.json');
  assert.equal(typeof r.title, 'string');
  assert.deepEqual(r.versions, [TAXII]);
  assert.ok(Number.isInteger(r.max_content_length) && r.max_content_length >= Buffer.byteLength(files[`${objPath}/objects/index.json`]));
});
t('collection: UUID id, read only, STIX 2.1 media type, same body as in the collections list', () => {
  const c = j(`${objPath}/index.json`);
  assert.match(c.id, UUID);
  assert.equal(c.can_read, true);
  assert.equal(c.can_write, false);
  assert.deepEqual(c.media_types, [STIX]);
  assert.deepEqual(j('taxii2/api/collections/index.json').collections, [c]);
});
t('objects: envelope has more=false and no next (the whole collection is one page); ids are unique and well formed', () => {
  const o = j(`${objPath}/objects/index.json`);
  assert.equal(o.more, false);
  assert.ok(!('next' in o));
  assert.ok(Array.isArray(o.objects) && o.objects.length > 0);
  const ids = o.objects.map((x) => x.id);
  assert.equal(new Set(ids).size, ids.length, 'duplicate ids');
  for (const x of o.objects) {
    assert.match(x.id, /^[a-z0-9-]+--[0-9a-f-]{36}$/);
    assert.equal(x.id.split('--')[0], x.type);
    assert.equal(x.spec_version, '2.1', x.id);
    assert.match(x.id.split('--')[1], UUID);
  }
});
t('manifest: one record per object, same order, with date_added, version and media_type', () => {
  const m = j(`${objPath}/manifest/index.json`);
  const o = j(`${objPath}/objects/index.json`);
  assert.equal(m.more, false);
  assert.deepEqual(m.objects.map((x) => x.id), o.objects.map((x) => x.id));
  for (const [i, r] of m.objects.entries()) {
    assert.match(r.date_added, TS);
    assert.match(r.version, TS);
    assert.equal(r.media_type, STIX);
    assert.equal(r.version, o.objects[i].modified ?? o.objects[i].created ?? r.version);
  }
});
t('every relationship and *_ref points at an object inside the collection or a fixed marking', () => {
  const o = j(`${objPath}/objects/index.json`).objects;
  const ids = new Set(o.map((x) => x.id));
  for (const x of o) {
    for (const k of ['source_ref', 'target_ref', 'created_by_ref']) if (x[k]) assert.ok(ids.has(x[k]), `${x.id} ${k}`);
    for (const r of x.object_marking_refs ?? []) assert.ok(ids.has(r), `${x.id} marking`);
  }
});
t('the objects file matches the STIX bundle byte for byte in content', () => {
  assert.deepEqual(j(`${objPath}/objects/index.json`).objects, bundle.objects);
});
t('the built files carry no private address or loopback URL', () => {
  assert.ok(!/https?:\/\/(127\.|10\.|192\.168\.|localhost)/.test(Object.values(files).join('\n')));
});

if (failed) { console.log(`\n${failed} failed`); process.exit(1); }
console.log('\nall passed');
