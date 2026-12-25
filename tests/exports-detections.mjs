#!/usr/bin/env node
// Tests for the generated detection packs and the domain blocklist. Node 20+, no dependencies, no network.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDetections, suricataContent } from '../tools/build-exports-detections.mjs';
import { deriveOutputs, loadRoot, readLines } from '../tools/lib/common.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ALLOW = path.join(ROOT, 'tools', 'allowlist.txt');
const src = [{ publisher: 'P', url: null }];
let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`ok - ${name}`); };
const row = (type, value, extra = {}) => ({ type, value, role: 'attacker_infra', campaign: 'CW-C-9301', confidence_level: 'watch', last_seen: null, valid_until: null, sources: src, ...extra });
const camp = (extra = {}) => ({ id: 'CW-C-9301', attack_techniques: ['T1059.007'], ...extra });
const ASOF = '2027-01-10';
const build = (rows, asOf = ASOF) => buildDetections(rows, [camp()], asOf, ALLOW);
const IPV4 = /\b\d{1,3}(\.\d{1,3}){3}\b/;

const full = [
  row('domain', 'live-one.test', { valid_until: '2027-06-01', last_seen: '2026-12-20' }),
  row('domain', 'live-two.test', { confidence_level: 'critical' }),
  row('domain', 'gone.test', { valid_until: '2027-01-09' }),
  row('domain', 'edge.test', { valid_until: '2027-01-10' }),
  row('domain', 'sample-role.test', { role: 'kit' }),
  row('domain', 'cdn.jsdelivr.net'),
  row('sha256', 'a'.repeat(64), { role: 'sample' }),
  row('sha256', 'b'.repeat(64), { role: 'sample', valid_until: '2020-01-01' }),
  row('package', 'npm:@fixture/loader', { role: 'attacker_infra' }),
  row('cmdline_pattern', "powershell -enc 'quoted' and \\back"),
  row('host_artifact', 'bad.exe', { kind: 'process' }),
  row('host_artifact', 'C:\\ProgramData\\evil\\a.dll', { kind: 'file_path' }),
  row('host_artifact', 'HKLM\\Software\\Evil\\Run', { kind: 'registry_key' }),
  row('host_artifact', 'EvilMutex', { kind: 'mutex' }),
  row('user_agent', 'Evil/1.0 (x; y) "q" | z'),
  row('tls_fingerprint', 'c'.repeat(32), { kind: 'ja3' }),
  row('tls_fingerprint', 'd'.repeat(32), { kind: 'ja3s' }),
  row('tls_fingerprint', 'e'.repeat(62), { kind: 'jarm' }),
];
const files = build(full);
const text = (rel) => files[rel];
const all = Object.entries(files);

t('every generated file starts with a header that says generated and a starting point', () => {
  for (const [rel, body] of all) {
    const head = body.split('\n').slice(0, 3).join('\n').toLowerCase();
    assert.ok(head.includes('generated'), rel);
    assert.ok(/starting point/.test(body.split('\n').slice(0, 8).join(' ')), rel);
  }
});
t('campaign, confidence, last_seen and valid_until are in the header of every pack file', () => {
  for (const [rel, body] of all.filter(([r]) => /^detections\/(sigma|suricata|kql|spl)\//.test(r))) {
    const head = body.split('\n').slice(0, 10).join('\n');
    for (const key of ['campaign: CW-C-9301', 'confidence:', 'last_seen:', 'valid_until:']) assert.ok(head.includes(key), `${rel} ${key}`);
  }
  assert.match(text('detections/suricata/CW-C-9301.rules'), /last_seen: 2026-12-20 /);
  assert.match(text('detections/suricata/CW-C-9301.rules'), /valid_until: 2027-01-10 /);
});
t('expired values never appear in any file; a value expiring on the as-of date is kept', () => {
  for (const [rel, body] of all) {
    assert.ok(!body.includes('gone.test'), rel);
    assert.ok(!body.includes('b'.repeat(64)), rel);
  }
  assert.ok(text('blocklist/domains.txt').includes('edge.test'));
  const later = build(full, '2027-01-11');
  for (const [rel, body] of Object.entries(later)) assert.ok(!body.includes('edge.test'), rel);
});
t('no IP address appears in any file', () => {
  for (const [rel, body] of all) assert.ok(!IPV4.test(body.replace(/\b\d{4}-\d{2}-\d{2}\b/g, '')), rel);
  assert.throws(() => build([row('user_agent', 'Bot 10.0.0.1')]), /IP address/);
});
t('Sigma rules cover DNS, network connection, process, file and registry events', () => {
  const names = Object.keys(files).filter((r) => r.startsWith('detections/sigma/'));
  for (const cat of ['dns_query', 'network_connection', 'process_creation', 'file_event', 'registry_event']) assert.ok(names.some((r) => r.includes(`-${cat}-`)), cat);
  const dns = text('detections/sigma/CW-C-9301-dns_query-watch.yml');
  assert.ok(dns.includes("    QueryName:\n      - ") && dns.includes("      - 'live-one.test'\n"));
  assert.ok(dns.includes("    QueryName|endswith:\n      - ") && dns.includes("      - '.live-one.test'\n"));
  assert.ok(!dns.includes('live-two.test'), 'critical values are in their own file');
  assert.match(text('detections/sigma/CW-C-9301-dns_query-critical.yml'), /level: high/);
  const proc = text('detections/sigma/CW-C-9301-process_creation-watch.yml');
  assert.ok(proc.includes("CommandLine|contains:") && proc.includes("'powershell -enc ''quoted'' and \\back'") && proc.includes("'\\bad.exe'") && proc.includes("'/bad.exe'"));
  assert.ok(text('detections/sigma/CW-C-9301-file_event-watch.yml').includes("'C:\\ProgramData\\evil\\a.dll'"));
  assert.ok(!Object.values(files).some((b) => b.includes('EvilMutex') && b.includes('selection_')), 'a mutex has no Sigma category here');
  assert.ok(dns.includes('attack.t1059.007'));
});
t('Sigma files are well formed in the subset the generator writes', () => {
  for (const [rel, body] of all.filter(([r]) => r.endsWith('.yml'))) {
    const lines = body.split('\n').filter((l) => l && !l.startsWith('#'));
    for (const key of ['title:', 'id:', 'status:', 'logsource:', 'detection:', 'level:']) assert.ok(lines.some((l) => l.startsWith(key)), `${rel} ${key}`);
    assert.ok(lines.some((l) => l === '  condition: 1 of selection_*'), rel);
    for (const l of lines) {
      assert.ok(!l.includes('\t'), rel);
      assert.match(l, /^( {0,6})(- '(?:[^']|'')*'|- attack\.t\d{4}(\.\d{3})?|[A-Za-z_|]+:.*|- [^']+)$/, `${rel}: ${l}`);
      assert.equal((l.match(/'/g) ?? []).length % 2, 0, `${rel}: ${l}`);
    }
    assert.match(body, /\nid: [0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n/, rel);
  }
});
t('Suricata rules are well formed, use the right keywords and have unique sids', () => {
  const rules = text('detections/suricata/CW-C-9301.rules').split('\n').filter((l) => l.startsWith('alert '));
  assert.ok(rules.length >= 8);
  const sids = new Set();
  for (const r of rules) {
    assert.match(r, /^alert (dns|tls|http) .* \(msg:"CAIRNWATCH CW-C-9301 (critical|watch) [^";]+"; .*sid:\d+; rev:1; metadata:cairnwatch_campaign CW-C-9301, confidence (critical|watch), last_seen \S+, valid_until \S+;\)$/, r);
    assert.equal((r.match(/(?<!\\)"/g) ?? []).length % 2, 0, r);
    sids.add(r.match(/sid:(\d+)/)[1]);
  }
  assert.equal(sids.size, rules.length);
  const joined = rules.join('\n');
  for (const k of ['dns.query; dotprefix; content:".live-one.test"; nocase; endswith;', 'tls.sni; dotprefix;', 'http.user_agent; content:"Evil/1.0 (x|3B| y) |22|q|22| |7C| z"', `ja3.hash; content:"${'c'.repeat(32)}"`, `ja3s.hash; content:"${'d'.repeat(32)}"`]) assert.ok(joined.includes(k), k);
  assert.ok(!joined.includes('e'.repeat(62)), 'jarm has no Suricata keyword');
  assert.equal(suricataContent('a;b"c\\d|e'), 'a|3B|b|22|c|5C|d|7C|e');
});
t('KQL and SPL files have the queries for each type and balanced quoting', () => {
  const kql = text('detections/kql/CW-C-9301.kql');
  for (const k of ['DnsEvents', 'DeviceNetworkEvents', 'W3CIISLog', 'DeviceProcessEvents', 'DeviceFileEvents', 'DeviceRegistryEvents', 'let cw_domains = dynamic(["cdn.jsdelivr.net", "edge.test", "live-one.test", "live-two.test", "sample-role.test"]);']) assert.ok(kql.includes(k), k);
  const spl = text('detections/spl/CW-C-9301.spl');
  for (const k of ['datamodel=Network_Resolution', 'datamodel=Web', 'datamodel=Endpoint.Processes', 'datamodel=Endpoint.Filesystem', 'datamodel=Endpoint.Registry', '"*.live-one.test"', '"*powershell -enc']) assert.ok(spl.includes(k), k);
  assert.ok(spl.includes('\\\\back') && spl.includes('\\"q\\"'));
  for (const body of [kql, spl]) for (const l of body.split('\n').filter((x) => x && !/^(\/\/|#)/.test(x))) {
    assert.equal((l.replace(/\\\\/g, '').match(/(?<!\\)"/g) ?? []).length % 2, 0, l);
    assert.equal((l.match(/\(/g) ?? []).length, (l.match(/\)/g) ?? []).length, l);
  }
});
t('sha256 and package lists are plain lookup files with a header and only active values', () => {
  const sha = text('detections/lookups/sha256.txt');
  assert.ok(sha.startsWith('# Generated') && sha.includes(`${'a'.repeat(64)}\tCW-C-9301\twatch\t\t`));
  const pkg = text('detections/lookups/packages.txt');
  assert.ok(pkg.includes('npm:@fixture/loader\tCW-C-9301\twatch'));
});
t('the blocklist has only active attacker_infra domains and never a shared service', () => {
  const plain = text('blocklist/domains.txt').split('\n').filter((l) => l && !l.startsWith('#'));
  assert.deepEqual(plain, ['edge.test', 'live-one.test', 'live-two.test']);
  assert.deepEqual(text('blocklist/domains-critical.txt').split('\n').filter((l) => l && !l.startsWith('#')), ['live-two.test']);
  const zone = text('blocklist/rpz.zone').split('\n').filter((l) => l && !l.startsWith(';'));
  assert.ok(zone[0].startsWith('$TTL') && zone[1].includes('SOA') && zone[2].includes(' NS '));
  assert.deepEqual(zone.slice(3), ['edge.test CNAME .', '*.edge.test CNAME .', 'live-one.test CNAME .', '*.live-one.test CNAME .', 'live-two.test CNAME .', '*.live-two.test CNAME .']);
  assert.ok(!text('blocklist/domains.txt').includes('jsdelivr') && !text('blocklist/domains.txt').includes('sample-role'));
});
t('a campaign with nothing usable gets no pack file, and the output is deterministic', () => {
  const some = build([row('domain', 'x.test', { valid_until: '2020-01-01' })]);
  assert.deepEqual(Object.keys(some).filter((r) => /sigma|suricata|kql|spl/.test(r) && !r.endsWith('README.md')), []);
  assert.equal(JSON.stringify(build(full)), JSON.stringify(build(full)));
});
// ---- committed files ----
const asOfFile = path.join(ROOT, 'exports', 'as-of.txt');
t('the committed packs match a rebuild for the date in exports/as-of.txt', () => {
  const asOf = fs.readFileSync(asOfFile, 'utf8').trim();
  const { campaigns, removals } = loadRoot(ROOT);
  const held = new Set(readLines(path.join(ROOT, 'tools', 'held-samples.txt')).map((l) => l.toLowerCase()));
  const built = buildDetections(deriveOutputs(campaigns, removals, held).rows, campaigns.map((c) => c.data), asOf, ALLOW);
  for (const [rel, body] of Object.entries(built)) assert.equal(fs.readFileSync(path.join(ROOT, 'exports', rel), 'utf8'), body, rel);
  const onDisk = [];
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).forEach((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : onDisk.push(path.relative(path.join(ROOT, 'exports'), path.join(d, e.name)))));
  walk(path.join(ROOT, 'exports', 'detections')); walk(path.join(ROOT, 'exports', 'blocklist'));
  assert.deepEqual(onDisk.sort(), Object.keys(built).sort());
});
t('no committed pack or blocklist holds a value that has expired as of today', () => {
  const today = new Date().toISOString().slice(0, 10);
  const { campaigns, removals } = loadRoot(ROOT);
  const rows = deriveOutputs(campaigns, removals, new Set()).rows.filter((r) => r.valid_until && r.valid_until < today);
  const dir = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? dir(path.join(d, e.name)) : [path.join(d, e.name)]));
  const bodies = [...dir(path.join(ROOT, 'exports', 'detections')), ...dir(path.join(ROOT, 'exports', 'blocklist'))].map((f) => [f, fs.readFileSync(f, 'utf8')]);
  for (const r of rows) for (const [f, b] of bodies) assert.ok(!b.toLowerCase().includes(r.value.toLowerCase()), `${r.value} expired ${r.valid_until} but is in ${f}; rebuild with node tools/build-exports.mjs`);
});
t('the real data builds all pack types without an IP address', () => {
  const { campaigns, removals } = loadRoot(ROOT);
  const built = buildDetections(deriveOutputs(campaigns, removals, new Set()).rows, campaigns.map((c) => c.data), ASOF, ALLOW);
  for (const dir of ['sigma', 'suricata', 'kql', 'spl', 'lookups']) assert.ok(Object.keys(built).some((r) => r.startsWith(`detections/${dir}/`)), dir);
});
console.log(`all ${n} detection pack tests passed`);
