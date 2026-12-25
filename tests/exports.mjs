#!/usr/bin/env node
// Tests for the standard exports and the website. Node 20+, no dependencies.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildCsv, buildMisp, buildStix, buildTaxii, CSV_FILES, TAXII_COLLECTION_ID, stixPattern, uuid5 } from '../tools/build-exports.mjs';
import { deriveOutputs } from '../tools/lib/common.mjs';
import { buildSite } from '../tools/build-site.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const campaigns = fs.readdirSync(path.join(ROOT, 'data', 'campaigns')).filter((f) => f.endsWith('.json')).sort().map((f) => JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'campaigns', f), 'utf8')));
const removalsDir = path.join(ROOT, 'data', 'removals');
const removals = fs.readdirSync(removalsDir).filter((f) => f.endsWith('.json')).sort().map((f) => JSON.parse(fs.readFileSync(path.join(removalsDir, f), 'utf8')));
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
// ---- package indicators ----
const pkgSrc = [{ publisher: 'P', url: 'https://p.test/r', retrieved: '2027-01-01', quote: 'the package fixture-loader' }];
const withPkg = (extra = {}) => ({ ...campaigns[0], id: 'CW-C-9100', indicators: [{ type: 'package', value: 'npm:@fixture/loader', role: 'attacker_infra', confidence_level: 'watch', sources: pkgSrc, ...extra }] });
t('a package becomes a STIX software pattern with the ecosystem, and the versions go into the description', () => {
  assert.equal(stixPattern({ type: 'package', value: 'npm:@fixture/loader' }), "[software:name = '@fixture/loader' AND software:x_cairnwatch_ecosystem = 'npm']");
  const o = buildStix([withPkg({ version_range: '>=1.2.0 <1.4.1' })]).objects.find((x) => x.type === 'indicator');
  assert.match(o.description, /Affected versions: >=1.2.0 <1.4.1\./);
  assert.equal(o.name, 'package npm:@fixture/loader');
});
t('a package becomes a MISP text attribute that keeps ecosystem, name and versions', () => {
  const a = Object.values(buildMisp([withPkg({ version_range: '1.0.0' })]).events)[0].Event.Attribute[0];
  assert.equal(a.type, 'text');
  assert.equal(a.value, 'npm:@fixture/loader');
  assert.match(a.comment, /Affected versions: 1\.0\.0\./);
});
t('packages.csv has the version_range column and other CSV files keep their columns', () => {
  const row = { type: 'package', value: 'npm:@fixture/loader', role: 'attacker_infra', campaign: 'CW-C-9100', confidence_level: 'watch', last_seen: null, valid_until: null, version_range: '>=1.0.0 <2.0.0', sources: [{ publisher: 'P', url: null }] };
  const csv = buildCsv([row]);
  const lines = csv['packages.csv'].split('\r\n');
  assert.equal(lines[0], 'value,type,role,campaign,confidence_level,last_seen,valid_until,publishers,source_urls,version_range');
  assert.equal(lines[1], 'npm:@fixture/loader,package,attacker_infra,CW-C-9100,watch,,,P,,>=1.0.0 <2.0.0');
  assert.equal(csv['domains.csv'].split('\r\n')[0], 'value,type,role,campaign,confidence_level,last_seen,valid_until,publishers,source_urls');
});
// ---- marker kinds ----
const withMarker = (extra) => ({ ...campaigns[0], id: 'CW-C-9101', indicators: [{ type: 'marker', value: '/var/tmp/.fixture-dropper', role: 'persistence', confidence_level: 'watch', sources: pkgSrc, ...extra }] });
t('a marker kind picks the MISP attribute type; a marker with no kind keeps pattern-in-file', () => {
  const attr = (extra) => Object.values(buildMisp([withMarker(extra)]).events)[0].Event.Attribute[0];
  assert.equal(attr({ kind: 'path' }).type, 'filename');
  assert.equal(attr({ kind: 'host_artifact' }).type, 'filename');
  assert.equal(attr({ kind: 'option_or_cron' }).category, 'Persistence mechanism');
  assert.equal(attr({ kind: 'http_marker' }).category, 'Network activity');
  assert.equal(attr({ kind: 'code_string' }).type, 'pattern-in-file');
  assert.equal(attr({ kind: undefined }).type, 'pattern-in-file');
  assert.match(attr({ kind: 'path' }).comment, /Used to stay on the host\./);
});
t('a marker kind and the persistence role become STIX labels', () => {
  const o = buildStix([withMarker({ kind: 'option_or_cron' })]).objects.find((x) => x.type === 'indicator');
  assert.ok(o.labels.includes('marker-kind-option-or-cron') && o.labels.includes('role-persistence'));
  assert.ok(!buildStix([withMarker({ kind: undefined })]).objects.find((x) => x.type === 'indicator').labels.some((l) => l.startsWith('marker-kind')));
});
t('markers.csv has a kind column that is empty when the record sets none', () => {
  const row = (kind) => ({ type: 'marker', value: 'abc_marker', role: 'kit', campaign: 'CW-C-1', confidence_level: 'watch', last_seen: null, valid_until: null, ...(kind ? { kind } : {}), sources: [{ publisher: 'P', url: null }] });
  const lines = buildCsv([row('path'), row()])['markers.csv'].split('\r\n');
  assert.ok(lines[0].endsWith(',source_urls,kind'));
  assert.ok(lines[1].endsWith(',P,,path'));
  assert.ok(lines[2].endsWith(',P,,'));
});
// ---- prompt hashes ----
const withPrompt = () => ({ ...campaigns[0], id: 'CW-C-9102', indicators: [{ type: 'prompt_sha256', value: 'e'.repeat(64), role: 'kit', confidence_level: 'watch', description: 'Asks an agent to read credential files', sources: pkgSrc }] });
t('a prompt hash gets a custom STIX pattern, a MISP text attribute and a CSV description column; no prompt text exists anywhere', () => {
  assert.equal(stixPattern({ type: 'prompt_sha256', value: 'AB' }), "[x-cairnwatch-prompt-sha256:value = 'ab']");
  const o = buildStix([withPrompt()]).objects.find((x) => x.type === 'indicator');
  assert.match(o.description, /Prompt: Asks an agent to read credential files\./);
  const a = Object.values(buildMisp([withPrompt()]).events)[0].Event.Attribute[0];
  assert.equal(a.type, 'text');
  assert.match(a.comment, /prompt text is never stored/);
  const row = { type: 'prompt_sha256', value: 'e'.repeat(64), role: 'kit', campaign: 'CW-C-9102', confidence_level: 'watch', last_seen: null, valid_until: null, description: 'Asks an agent, then sends', sources: [{ publisher: 'P', url: null }] };
  const lines = buildCsv([row])['prompt-hashes.csv'].split('\r\n');
  assert.ok(lines[0].endsWith(',source_urls,description'));
  assert.ok(lines[1].endsWith(',P,,"Asks an agent, then sends"'));
});
t('the indicator page of a prompt hash shows the description and escapes it', () => {
  const c = withPrompt();
  c.indicators[0].description = 'Reads files <b>now</b>';
  const html = Object.values(buildSite([c])).join('\n');
  assert.ok(html.includes('Reads files &lt;b&gt;now&lt;/b&gt;') && !html.includes('<b>now</b>'));
});
// ---- md5 and sha1 ----
t('md5 and sha1 get STIX file hash patterns and MISP md5 and sha1 attributes', () => {
  assert.equal(stixPattern({ type: 'md5', value: 'AB' }), "[file:hashes.MD5 = 'ab']");
  assert.equal(stixPattern({ type: 'sha1', value: 'AB' }), "[file:hashes.'SHA-1' = 'ab']");
  const c = { ...campaigns[0], id: 'CW-C-9103', indicators: ['md5', 'sha1'].map((type) => ({ type, value: type === 'md5' ? 'a'.repeat(32) : 'b'.repeat(40), role: 'sample', confidence_level: 'watch', sources: pkgSrc })) };
  assert.deepEqual(Object.values(buildMisp([c]).events)[0].Event.Attribute.map((a) => a.type), ['md5', 'sha1']);
  assert.ok(Object.values(buildMisp([c]).events)[0].Event.Attribute.every((a) => a.to_ids === false));
  assert.equal(buildStix([c]).objects.filter((o) => o.type === 'indicator').every((o) => o.confidence === 50), true);
});
t('md5.csv and sha1.csv exist and sha256 hashes.csv holds only sha256', () => {
  assert.ok(CSV_FILES['md5.csv'] === 'md5' && CSV_FILES['sha1.csv'] === 'sha1' && CSV_FILES['hashes.csv'] === 'sha256');
});
// ---- automation, tooling, related ----
t('automation and tooling travel in the STIX extension and the MISP tag; related becomes a related-to relationship only when both records are present', () => {
  const a = { ...campaigns[0], automation: 'agentic', tooling: ['Fixture Framework'], related: [campaigns[1].id, 'CW-C-9999'] };
  const b = buildStix([a, campaigns[1]]);
  const ext = Object.values(b.objects.find((o) => o.type === 'campaign' && o.external_references[0].external_id === a.id).extensions)[0];
  assert.equal(ext.automation, 'agentic');
  assert.deepEqual(ext.tooling, ['Fixture Framework']);
  const rel = b.objects.filter((o) => o.type === 'relationship' && o.relationship_type === 'related-to');
  assert.equal(rel.length, 1, 'the id that is not in the bundle gets no relationship');
  assert.ok(b.objects.some((o) => o.id === rel[0].source_ref) && b.objects.some((o) => o.id === rel[0].target_ref));
  assert.ok(!('automation' in Object.values(buildStix([campaigns[0]]).objects.find((o) => o.type === 'campaign').extensions)[0]));
  assert.ok(Object.values(buildMisp([a]).events)[0].Event.Tag.some((x) => x.name === 'cairnwatch:automation="agentic"'));
});
t('the campaign page shows automation, tooling and related links, escaped, and nothing when they are absent', () => {
  const c = { ...campaigns[0], automation: 'llm_assisted', tooling: ['<i>Framework</i>'], related: [campaigns[1].id] };
  const html = buildSite([c, campaigns[1]])[`campaigns/${c.id}.html`];
  assert.ok(html.includes('an LLM helps a human operator') && html.includes('&lt;i&gt;Framework&lt;/i&gt;') && html.includes(`href="${campaigns[1].id}.html"`));
  const plain = buildSite([campaigns[0]])[`campaigns/${campaigns[0].id}.html`];
  assert.ok(!plain.includes('Automation:') && !plain.includes('Related campaigns:'));
});
// ---- url ----
const withUrl = () => ({ ...campaigns[0], id: 'CW-C-9104', indicators: [{ type: 'url', value: 'https://loader-fixture.test/Path/Load.js', role: 'attacker_infra', confidence_level: 'watch', sources: pkgSrc }] });
t('a URL becomes a STIX url pattern and a MISP url attribute; the path keeps its case in the CSV', () => {
  assert.equal(stixPattern({ type: 'url', value: "https://h.test/it's" }), "[url:value = 'https://h.test/it\\'s']");
  assert.equal(Object.values(buildMisp([withUrl()]).events)[0].Event.Attribute[0].type, 'url');
  const row = { type: 'url', value: 'https://loader-fixture.test/Path/Load.js', role: 'attacker_infra', campaign: 'C', confidence_level: 'watch', last_seen: null, valid_until: null, sources: [{ publisher: 'P', url: null }] };
  assert.ok(buildCsv([row])['urls.csv'].includes('https://loader-fixture.test/Path/Load.js,url,'));
  assert.ok(deriveOutputs([{ data: withUrl() }], [], new Set()).files['urls.txt'].includes('/Path/Load.js\tCW-C-9104'));
});
// ---- host_artifact ----
t('host artifacts map to STIX objects and MISP types by kind', () => {
  const p = (kind, value) => stixPattern({ type: 'host_artifact', kind, value });
  assert.equal(p('mutex', 'Global\\X'), "[mutex:name = 'Global\\\\X']");
  assert.equal(p('process', 'a.exe'), "[process:image_ref.name = 'a.exe']");
  assert.equal(p('registry_key', 'HKCU\\Software\\X'), "[windows-registry-key:key = 'HKCU\\\\Software\\\\X']");
  assert.equal(p('service', 'Fixture Svc'), "[process:extensions.'windows-service-ext'.service_name = 'Fixture Svc']");
  assert.equal(p('scheduled_task', '\\A\\B'), "[x-cairnwatch-scheduled-task:value = '\\\\A\\\\B']");
  assert.equal(p('file_path', 'C:\\Users\\Public\\a.exe'), "[file:name = 'a.exe' AND file:parent_directory_ref.path = 'C:\\\\Users\\\\Public']");
  assert.equal(p('file_path', '/tmp/.x'), "[file:name = '.x' AND file:parent_directory_ref.path = '/tmp']");
  const attr = (kind) => Object.values(buildMisp([{ ...campaigns[0], id: 'CW-C-9105', indicators: [{ type: 'host_artifact', kind, value: 'Fixture', role: 'persistence', confidence_level: 'watch', sources: pkgSrc }] }]).events)[0].Event.Attribute[0].type;
  assert.deepEqual(['mutex', 'process', 'registry_key', 'scheduled_task', 'service', 'file_path'].map(attr), ['mutex', 'text', 'regkey', 'windows-scheduled-task', 'windows-service-name', 'filename']);
  const o = buildStix([{ ...campaigns[0], id: 'CW-C-9105', indicators: [{ type: 'host_artifact', kind: 'registry_key', value: 'HKCU\\Software\\X', role: 'persistence', confidence_level: 'watch', sources: pkgSrc }] }]).objects.find((x) => x.type === 'indicator');
  assert.ok(o.labels.includes('host-artifact-kind-registry-key') && o.labels.includes('role-persistence'));
});
// ---- cmdline_pattern and user_agent ----
t('a command line pattern becomes an escaped STIX process pattern, a user agent a request header pattern; MISP and CSV keep the case', () => {
  assert.equal(stixPattern({ type: 'cmdline_pattern', value: 'cmd /c a.b' }), "[process:command_line MATCHES '.*cmd /c a\\\\.b.*']");
  assert.equal(stixPattern({ type: 'user_agent', value: 'Fixture/1.0' }), "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = 'Fixture/1.0']");
  const one = (type, value) => ({ ...campaigns[0], id: 'CW-C-9106', indicators: [{ type, value, role: 'kit', confidence_level: 'watch', sources: pkgSrc }] });
  assert.equal(Object.values(buildMisp([one('user_agent', 'Fixture/1.0')]).events)[0].Event.Attribute[0].type, 'user-agent');
  assert.equal(Object.values(buildMisp([one('cmdline_pattern', 'cmd /c fixture')]).events)[0].Event.Attribute[0].type, 'text');
  const row = { type: 'user_agent', value: 'FixtureBot/1.0 (X)', role: 'kit', campaign: 'C', confidence_level: 'watch', last_seen: null, valid_until: null, sources: [{ publisher: 'P', url: null }] };
  assert.ok(buildCsv([row])['user-agents.csv'].includes('FixtureBot/1.0 (X),user_agent,kit'));
});
// ---- tls_fingerprint ----
t('TLS fingerprints map to STIX x509 or custom patterns and MISP types by kind, and the CSV has a kind column', () => {
  const p = (kind, value) => stixPattern({ type: 'tls_fingerprint', kind, value });
  assert.equal(p('cert_sha256', 'AB'), "[x509-certificate:hashes.'SHA-256' = 'ab']");
  assert.equal(p('ja3', 'AB'), "[x-cairnwatch-tls-ja3:value = 'ab']");
  assert.equal(p('jarm', 'AB'), "[x-cairnwatch-tls-jarm:value = 'ab']");
  const attr = (kind, value) => Object.values(buildMisp([{ ...campaigns[0], id: 'CW-C-9107', indicators: [{ type: 'tls_fingerprint', kind, value, role: 'attacker_infra', confidence_level: 'watch', sources: pkgSrc }] }]).events)[0].Event.Attribute[0].type;
  assert.deepEqual([attr('ja3', 'a'.repeat(32)), attr('jarm', 'a'.repeat(62)), attr('cert_sha256', 'a'.repeat(64)), attr('ja3s', 'a'.repeat(32))], ['ja3-fingerprint-md5', 'jarm-fingerprint', 'x509-fingerprint-sha256', 'text']);
  const row = { type: 'tls_fingerprint', kind: 'ja3', value: 'a'.repeat(32), role: 'attacker_infra', campaign: 'C', confidence_level: 'watch', last_seen: null, valid_until: null, sources: [{ publisher: 'P', url: null }] };
  const lines = buildCsv([row])['tls-fingerprints.csv'].split('\r\n');
  assert.ok(lines[0].endsWith(',source_urls,kind') && lines[1].endsWith(',P,,ja3'));
});
t('the plain lists of host artifacts and TLS fingerprints carry the kind as a sixth column; the other lists keep five', () => {
  const c = { ...campaigns[0], id: 'CW-C-9108', indicators: [{ type: 'tls_fingerprint', kind: 'jarm', value: 'a'.repeat(62), role: 'attacker_infra', confidence_level: 'watch', sources: pkgSrc }, { type: 'host_artifact', kind: 'mutex', value: 'FixtureMutex', role: 'kit', confidence_level: 'watch', sources: pkgSrc }, { type: 'marker', value: 'fixture_marker', role: 'kit', confidence_level: 'watch', sources: pkgSrc }] };
  const f = deriveOutputs([{ data: c }], [], new Set()).files;
  assert.ok(f['tls-fingerprints.txt'].includes('\tCW-C-9108\twatch\t\t\tjarm\n') && f['tls-fingerprints.txt'].split('\n')[0].includes('<TAB>kind'));
  assert.ok(f['host-artifacts.txt'].includes('FixtureMutex\tCW-C-9108\twatch\t\t\tmutex\n'));
  assert.ok(f['markers.txt'].includes('fixture_marker\tCW-C-9108\twatch\t\t\n'));
});
// ---- scope, targets, attack_techniques, cve, detections ----
t('attack_techniques, cve and detections reach STIX (attack patterns, vulnerability, references), MISP and the site', () => {
  const cve = { id: 'CVE-2024-12345', patched: true, advisory: 'https://vendor.test/advisory/12' };
  const det = { kind: 'sigma', url: 'https://detections.test/loader', retrieved: '2027-01-16', quote: 'Rule title: fixture loader' };
  const c = { ...campaigns[0], id: 'CW-C-9109', scope: ['endpoint'], targets: ['windows', 'entra'], attack: [{ id: 'T1059.007', name: 'JavaScript' }], attack_techniques: ['T1059.007', 'T1566'], cve: [cve], detections: [det] };
  const b = buildStix([c, { ...c, id: 'CW-C-9110' }]);
  const aps = b.objects.filter((o) => o.type === 'attack-pattern').map((o) => o.external_references[0].external_id).sort();
  assert.ok(aps.includes('T1566') && aps.filter((x) => x === 'T1059.007').length === 1, 'techniques are not duplicated');
  assert.equal(b.objects.filter((o) => o.type === 'relationship' && o.relationship_type === 'uses' && o.source_ref.includes(b.objects.find((x) => x.type === 'campaign' && x.external_references[0].external_id === 'CW-C-9109').id.slice(10))).length, 2);
  assert.equal(b.objects.filter((o) => o.type === 'vulnerability').length, 1, 'one vulnerability for the same CVE in two campaigns');
  assert.equal(b.objects.filter((o) => o.type === 'relationship' && o.relationship_type === 'targets').length, 2);
  const camp = b.objects.find((o) => o.type === 'campaign');
  assert.ok(camp.external_references.some((r) => r.source_name === 'sigma detection' && r.url === det.url && r.description === det.quote));
  const ext = Object.values(camp.extensions)[0];
  assert.deepEqual([ext.scope, ext.targets], [['endpoint'], ['windows', 'entra']]);
  const ev = Object.values(buildMisp([c]).events)[0].Event;
  assert.ok(ev.Attribute.some((a) => a.type === 'vulnerability' && a.value === cve.id && a.to_ids === false));
  assert.ok(ev.Attribute.some((a) => a.type === 'link' && a.value === det.url));
  for (const tag of ['cairnwatch:scope="endpoint"', 'cairnwatch:target="entra"', 'cairnwatch:attack-technique="T1566"']) assert.ok(ev.Tag.some((x) => x.name === tag), tag);
  const html = buildSite([c])[`campaigns/${c.id}.html`];
  assert.ok(html.includes('CVE-2024-12345') && html.includes('href="https://vendor.test/advisory/12"') && html.includes('attack.mitre.org/techniques/T1566/') && html.includes('Links only. The rules belong to their authors.'));
  const bad = buildSite([{ ...c, detections: [{ ...det, quote: '<img src=x>' }] }])[`campaigns/${c.id}.html`];
  assert.ok(!bad.includes('<img src=x>'));
});
t('the site has a packages page, a package indicator page with ecosystem and versions, and no page name clash', () => {
  const c = withPkg({ version_range: '>=1.0.0' });
  c.indicators.push({ ...c.indicators[0], value: 'npm:fixture-loader' }, { ...c.indicators[0], value: 'npm:@fixture-loader' });
  const site = buildSite([c]);
  assert.ok(site['packages.html'].includes('@fixture/loader') && site['packages.html'].includes('&gt;=1.0.0'));
  const pages = Object.keys(site).filter((f) => f.startsWith('i/'));
  assert.equal(pages.length, 3);
  assert.equal(new Set(pages).size, 3);
  const html = Object.values(site).join('\n');
  assert.ok(html.includes('<b>Ecosystem:</b> npm'));
  assert.ok(html.includes('Do not install or run this package'));
  assert.ok(!buildSite([campaigns[0]])['packages.html'], 'no packages page when there is no package');
});
t('the MISP feed has one event per campaign with indicators, TLP:CLEAR, critical values marked for IDS', () => {
  const m = buildMisp(campaigns);
  const withInd = campaigns.filter((c) => c.status !== 'retired' && c.indicators.length);
  assert.equal(Object.keys(m.manifest).length, withInd.length);
  for (const e of Object.values(m.events)) {
    assert.deepEqual(e.Event.Tag[0], { name: 'tlp:clear' });
    assert.ok(e.Event.Tag.slice(1).every((g) => g.name.startsWith('cairnwatch:')), 'other tags are cairnwatch: tags (scope, target, technique, automation)');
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
  const committed = fs.readFileSync(path.join(ROOT, 'feeds', 'stix-2.1', 'cairnwatch.json'), 'utf8');
  assert.equal(committed, JSON.stringify(buildStix(campaigns, removals), null, 1) + '\n', 'run: node tools/build-exports.mjs');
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
// ---- lifecycle: last_seen and valid_until ----
const sample = (extra) => ({ ...campaigns[0], indicators: [{ ...campaigns[0].indicators[0], ...extra }] });
const stixInd = (c, rem = []) => buildStix([c], rem).objects.find((o) => o.type === 'indicator');
t('no date is invented: an indicator with no last_seen has no valid_until in STIX', () => {
  const o = stixInd(sample({ last_seen: undefined, valid_until: undefined }));
  assert.equal(o.valid_until, undefined);
  assert.ok(o.valid_from && o.confidence);
});
t('an explicit last_seen gives valid_until 180 days later, and valid_from and confidence stay', () => {
  const o = stixInd(sample({ last_seen: '2027-01-10', valid_until: undefined }));
  assert.equal(o.valid_until, '2027-07-09T00:00:00.000Z');
  assert.ok(o.valid_from < o.valid_until);
  assert.ok([50, 85].includes(o.confidence));
  assert.match(o.description, /Last seen 2027-01-10/);
});
t('an explicit valid_until wins over the 180 day rule', () => {
  assert.equal(stixInd(sample({ last_seen: '2027-01-10', valid_until: '2027-03-01' })).valid_until, '2027-03-01T00:00:00.000Z');
});
t('removal checker data: a kept request re-verified on a date sets last_seen', () => {
  const ind = campaigns[0].indicators[0];
  const rm = { schema_version: 1, id: 'RM-0001', type: ind.type, value: ind.value, reason: 'not_malicious', requested: '2027-01-01', status: 'kept', status_date: '2027-02-01', kept_basis: 're_verified_attacker_infrastructure' };
  assert.equal(stixInd(sample({ last_seen: undefined }), [rm]).valid_until, '2027-07-31T00:00:00.000Z');
  const other = { ...rm, kept_basis: 'two_independent_publishers_and_no_ownership_proof' };
  assert.equal(stixInd(sample({ last_seen: undefined }), [other]).valid_until, undefined, 'only a re-verification counts as seen');
});
t('MISP attributes carry last_seen only when known', () => {
  const a = Object.values(buildMisp([sample({ last_seen: '2027-01-10' })]).events)[0].Event.Attribute[0];
  assert.equal(a.last_seen, '2027-01-10T00:00:00.000Z');
  assert.equal(Object.values(buildMisp([sample({ last_seen: undefined })]).events)[0].Event.Attribute[0].last_seen, undefined);
});
t('the site shows last seen and review by dates, and says so when they are not recorded', () => {
  const withDate = Object.values(buildSite([sample({ last_seen: '2027-01-10' })])).join('\n');
  assert.ok(withDate.includes('2027-01-10') && withDate.includes('2027-07-09'));
  assert.ok(Object.values(buildSite([sample({ last_seen: undefined })])).join('\n').includes('not recorded'));
});
// ---- CSV and static TAXII ----
const rowsOf = (cs) => deriveOutputs(cs.map((data) => ({ data })), [], new Set()).rows;
t('CSV: one file per type, header first, CRLF, every row present, committed files up to date', () => {
  const rows = rowsOf(campaigns);
  const csv = buildCsv(rows);
  assert.deepEqual(Object.keys(csv), Object.keys(CSV_FILES));
  let total = 0;
  for (const [name, text] of Object.entries(csv)) {
    const lines = text.split('\r\n');
    assert.equal(lines.at(-1), '');
    assert.ok(lines[0].startsWith('value,type,role,campaign,confidence_level,last_seen,valid_until,publishers,source_urls'));
    total += lines.length - 2;
    for (const l of lines.slice(1, -1)) assert.ok(l.split(',')[1] === CSV_FILES[name], `${name}: ${l}`);
    assert.equal(fs.readFileSync(path.join(ROOT, 'feeds', 'csv', name), 'utf8'), text, `run: node tools/build-exports.mjs (${name})`);
  }
  assert.equal(total, rows.length);
});
t('CSV quotes commas and quotes, and guards formula starts', () => {
  const row = { type: 'marker', value: '=cmd', role: 'kit', campaign: 'CW-C-1', confidence_level: 'watch', last_seen: '2027-01-10', valid_until: null, sources: [{ publisher: 'A, "B"', url: null }] };
  const line = buildCsv([row])['markers.csv'].split('\r\n')[1];
  assert.equal(line, "'=cmd,marker,kit,CW-C-1,watch,2027-01-10,,\"A, \"\"B\"\"\",,");
});
t('static TAXII 2.1: discovery, API root, collections, manifest and objects agree with the STIX bundle', () => {
  const bundle = buildStix(campaigns, removals);
  const f = buildTaxii(bundle, 'https://example.test/site');
  const j = (p) => JSON.parse(f[p]);
  const disc = j('taxii2/index.json');
  assert.equal(disc.default, 'https://example.test/site/taxii2/api/');
  assert.deepEqual(disc.api_roots, [disc.default]);
  assert.deepEqual(j('taxii2/api/index.json').versions, ['application/taxii+json;version=2.1']);
  const cols = j('taxii2/api/collections/index.json').collections;
  assert.equal(cols.length, 1);
  assert.equal(cols[0].id, TAXII_COLLECTION_ID);
  assert.equal(cols[0].can_read, true);
  assert.equal(cols[0].can_write, false);
  assert.deepEqual(j(`taxii2/api/collections/${TAXII_COLLECTION_ID}/index.json`), cols[0]);
  const objs = j(`taxii2/api/collections/${TAXII_COLLECTION_ID}/objects/index.json`);
  assert.equal(objs.more, false);
  assert.deepEqual(objs.objects, bundle.objects);
  const man = j(`taxii2/api/collections/${TAXII_COLLECTION_ID}/manifest/index.json`);
  assert.deepEqual(man.objects.map((o) => o.id), bundle.objects.map((o) => o.id));
  for (const o of man.objects) { assert.match(o.date_added, /^\d{4}-\d{2}-\d{2}T/); assert.equal(o.media_type, 'application/stix+json;version=2.1'); }
  for (const p of Object.keys(f).filter((x) => x.endsWith('index.json'))) assert.equal(f[p], f[p.replace(/json$/, 'html')], 'trailing-slash copy matches');
  assert.equal(Object.keys(f).length, 12);
});
// ---- survives_file_restore ----
t('every campaign states survives_file_restore, and true or false always has a source from its references', () => {
  for (const c of campaigns) {
    const sr = c.survives_file_restore;
    assert.ok(sr && [true, false, 'unknown'].includes(sr.value), c.id);
    if (sr.value !== 'unknown') assert.ok(c.references.some((r) => r.url === sr.source), c.id);
  }
});
t('the campaign page and the STIX extension carry survives_file_restore', () => {
  const c = { ...campaigns[0], survives_file_restore: { value: true, note: 'The loader sits in a database setting.', source: campaigns[0].references[0].url } };
  const html = buildSite([c])[`campaigns/${c.id}.html`];
  assert.ok(html.includes('Survives a file restore:</b> yes. The loader sits in a database setting.'));
  assert.ok(buildSite([{ ...c, survives_file_restore: undefined }])[`campaigns/${c.id}.html`].includes('Survives a file restore:</b> unknown.'));
  const ext = Object.values(buildStix([c]).objects.find((o) => o.type === 'campaign').extensions)[0];
  assert.equal(ext.survives_file_restore, true);
  assert.equal(ext.survives_file_restore_note, 'The loader sits in a database setting.');
});
t('the OpenCart guide shows the same survives_file_restore answer as each OpenCart campaign record', () => {
  const guide = fs.readFileSync(path.join(ROOT, 'guides', 'opencart-check-and-fix.md'), 'utf8');
  for (const c of campaigns.filter((x) => x.platforms.includes('opencart') && guide.includes(`\`${x.id}\``))) {
    const word = { true: 'yes', false: 'no' }[String(c.survives_file_restore.value)] ?? 'unknown';
    const line = guide.split('\n').find((l) => l.startsWith(`- \`${c.id}\``));
    assert.ok(line && line.includes(`Survives a file restore: ${word}.`), c.id);
  }
});
t('the site lists the detection packs and blocklist as links only, when there are any', () => {
  assert.ok(!('exports.html' in buildSite(campaigns)));
  const site = buildSite(campaigns, [], removals, ['detections/sigma/a.yml', 'blocklists/<x>.txt']);
  assert.ok(site['exports.html'].includes('href="https://github.com/ksharlandjiev/cairnwatch/blob/main/feeds/detections/sigma/a.yml"'));
  assert.ok(site['exports.html'].includes('blocklists/&lt;x&gt;.txt') && !site['exports.html'].includes('<x>'));
  assert.ok(site['index.html'].includes('href="exports.html"'));
});
console.log(`all ${n} export and site tests passed`);
