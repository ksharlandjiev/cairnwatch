#!/usr/bin/env node
// Example: build Splunk lookup files from the Cairnwatch indicator list.
//   node connectors/splunk/build-lookup.mjs --dry-run                  print what would be written, write nothing
//   node connectors/splunk/build-lookup.mjs --out <dir>                write the CSV lookups into <dir>
// Options: --file <indicators.json> (default feeds/indicators/indicators.json)  --as-of YYYY-MM-DD (default today)
// Writes cairnwatch_domains.csv (each domain and a *.domain row, for a WILDCARD(domain) lookup), cairnwatch_sha256.csv and
// cairnwatch_user_agents.csv. Columns: the value, then campaign, confidence_level, last_seen, valid_until. Expired values
// (valid_until before the as-of date) are left out, so rebuild the files on a schedule. No network, no credentials.
// Copy the CSV files into the lookups folder of your Splunk app, then add transforms.conf and savedsearches.conf from this folder.
// Node 20+, no dependencies.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertNoIp, expiredOn, isDate, today } from '../lib/active.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const cell = (v) => { const t = v === null || v === undefined ? '' : String(v); return /[",\r\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; };
const COLUMNS = ['campaign', 'confidence_level', 'last_seen', 'valid_until'];

export function buildLookups(indicators, asOf) {
  const active = indicators.filter((r) => ['critical', 'watch'].includes(r.confidence_level) && !expiredOn(r.valid_until, asOf));
  const tail = (r) => [r.campaign, r.confidence_level, r.last_seen ?? '', r.valid_until ?? ''];
  const file = (field, rows) => [[field, ...COLUMNS].join(','), ...rows.map((r) => r.join(','))].join('\r\n') + '\r\n';
  const sort = (rows) => rows.sort((a, b) => a[0].localeCompare(b[0]));
  const dom = active.filter((r) => r.type === 'domain').flatMap((r) => [[r.value.toLowerCase(), ...tail(r)], [`*.${r.value.toLowerCase()}`, ...tail(r)]].map((x) => x.map(cell)));
  const sha = active.filter((r) => r.type === 'sha256').map((r) => [r.value.toLowerCase(), ...tail(r)].map(cell));
  const ua = active.filter((r) => r.type === 'user_agent').map((r) => [r.value, ...tail(r)].map(cell));
  const out = {
    'cairnwatch_domains.csv': file('domain', sort(dom)),
    'cairnwatch_sha256.csv': file('sha256', sort(sha)),
    'cairnwatch_user_agents.csv': file('user_agent', sort(ua)),
  };
  for (const [name, text] of Object.entries(out)) assertNoIp(text, name);
  return { files: out, counts: { domains: dom.length / 2, sha256: sha.length, user_agents: ua.length } };
}

export function run(argv, log = console.log) {
  const opt = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
  const asOf = opt('--as-of') ?? today();
  if (!isDate(asOf)) throw new Error('--as-of must be a date YYYY-MM-DD');
  const dry = argv.includes('--dry-run');
  if (!dry && !opt('--out')) throw new Error('give --out <dir> to write the files, or --dry-run');
  const file = path.resolve(opt('--file') ?? path.join(ROOT, 'feeds', 'indicators', 'indicators.json'));
  const { files, counts } = buildLookups(JSON.parse(fs.readFileSync(file, 'utf8')).indicators, asOf);
  log(`${dry ? 'dry run' : 'write'}: ${counts.domains} domains, ${counts.sha256} sha256 values, ${counts.user_agents} user agents; as of ${asOf}`);
  if (!dry) {
    const dir = path.resolve(opt('--out'));
    fs.mkdirSync(dir, { recursive: true });
    for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
  }
  return { files, counts };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try { run(process.argv.slice(2)); } catch (e) { console.error(`error: ${e.message}`); process.exit(1); }
}
