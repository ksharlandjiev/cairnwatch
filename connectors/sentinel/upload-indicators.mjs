#!/usr/bin/env node
// Example: upload Cairnwatch indicators to Microsoft Sentinel threat intelligence with the Upload Indicators (STIX objects) API.
//   node connectors/sentinel/upload-indicators.mjs                     dry run (the default): no network, no credentials needed
//   node connectors/sentinel/upload-indicators.mjs --send              send the batches
// Options: --file <stix bundle> (default exports/stix-2.1/cairnwatch.json)  --as-of YYYY-MM-DD (default today)  --out <file> write the first batch as JSON
// Environment for --send (nothing is stored in this file):
//   SENTINEL_WORKSPACE_ID    the Log Analytics workspace id (a GUID)
//   SENTINEL_ACCESS_TOKEN    a Microsoft Entra bearer token for the audience https://management.azure.com (scope https://management.azure.com/.default).
//                            The calling app needs the Microsoft Sentinel Contributor role on the workspace.
// What is sent: indicator objects only, with a pattern that Sentinel can match (domain, file hash, URL, file, process, registry key,
// user agent). Indicators whose pattern uses a Cairnwatch custom type (x-cairnwatch-...) are skipped, because Sentinel cannot match
// them. Expired indicators (valid_until before the as-of date) are skipped. created_by_ref is removed because the identity
// object is not uploaded. At most 100 objects go in one request.
// API: https://learn.microsoft.com/azure/sentinel/stix-objects-api (api-version 2024-02-01-preview, a preview API: check it before
// you rely on it). Not tested against a live workspace; the tests use a fake HTTP function.
// Node 20+, no dependencies.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertNoIp, expiredOn, isDate, stixDate, today } from '../lib/active.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const API_VERSION = '2024-02-01-preview';
export const BATCH = 100;
export const SOURCE_SYSTEM = 'Cairnwatch';
export const endpoint = (workspaceId) => `https://api.ti.sentinel.azure.com/workspaces/${workspaceId}/threat-intelligence-stix-objects:upload?api-version=${API_VERSION}`;

export function selectIndicators(bundle, asOf) {
  const kept = [];
  const skipped = { expired: 0, custom_pattern: 0 };
  for (const o of bundle.objects ?? []) {
    if (o.type !== 'indicator') continue;
    if (expiredOn(stixDate(o.valid_until), asOf)) { skipped.expired++; continue; }
    if (/x-cairnwatch-/.test(o.pattern ?? '')) { skipped.custom_pattern++; continue; }
    const { created_by_ref, ...rest } = o; // eslint-disable-line no-unused-vars
    kept.push(rest);
  }
  assertNoIp(JSON.stringify(kept), 'the indicators');
  return { kept, skipped };
}
export const batches = (items, size = BATCH) => Array.from({ length: Math.ceil(items.length / size) }, (_, i) => items.slice(i * size, (i + 1) * size));

// run(argv, env, fetchFn, log): fetchFn is only called with --send.
export async function run(argv, env = {}, fetchFn = globalThis.fetch, log = console.log) {
  const opt = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
  const send = argv.includes('--send');
  const asOf = opt('--as-of') ?? today();
  if (!isDate(asOf)) throw new Error('--as-of must be a date YYYY-MM-DD');
  const file = path.resolve(opt('--file') ?? path.join(ROOT, 'exports', 'stix-2.1', 'cairnwatch.json'));
  const { kept, skipped } = selectIndicators(JSON.parse(fs.readFileSync(file, 'utf8')), asOf);
  const parts = batches(kept);
  log(`${send ? 'send' : 'dry run'}: ${kept.length} indicators in ${parts.length} request(s); skipped ${skipped.expired} expired and ${skipped.custom_pattern} with a Cairnwatch custom pattern; as of ${asOf}`);
  if (opt('--out') && parts[0]) fs.writeFileSync(path.resolve(opt('--out')), JSON.stringify({ sourcesystem: SOURCE_SYSTEM, stixobjects: parts[0] }, null, 1) + '\n');
  if (!send) {
    log(`would POST to ${endpoint('<workspace id>')} with the header Authorization: Bearer <from SENTINEL_ACCESS_TOKEN>`);
    return { sent: 0, indicators: kept.length, requests: parts.length, skipped };
  }
  const workspace = env.SENTINEL_WORKSPACE_ID;
  const bearer = env.SENTINEL_ACCESS_TOKEN;
  if (!workspace || !bearer) throw new Error('set SENTINEL_WORKSPACE_ID and SENTINEL_ACCESS_TOKEN in the environment to use --send');
  if (!/^[0-9a-fA-F-]{36}$/.test(workspace)) throw new Error('SENTINEL_WORKSPACE_ID must be a GUID');
  let sent = 0;
  for (const [i, stixobjects] of parts.entries()) {
    const res = await fetchFn(endpoint(workspace), { method: 'POST', headers: { Authorization: `Bearer ${bearer}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ sourcesystem: SOURCE_SYSTEM, stixobjects }) });
    if (!res.ok) throw new Error(`request ${i + 1} of ${parts.length} failed with HTTP ${res.status}`);
    sent += stixobjects.length;
    log(`request ${i + 1} of ${parts.length}: HTTP ${res.status}`);
  }
  return { sent, indicators: kept.length, requests: parts.length, skipped };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  run(process.argv.slice(2), process.env).catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
}
