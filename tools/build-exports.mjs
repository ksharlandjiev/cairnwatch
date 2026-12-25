#!/usr/bin/env node
// Generates standard exports from data/campaigns/. Never edit feeds/ by hand; CI checks they are up to date.
//   feeds/stix-2.1/cairnwatch.json   STIX 2.1 bundle (OASIS): identity, TLP marking, campaigns, indicators,
//                                     attack patterns (MITRE ATT&CK), relationships
//   feeds/misp/manifest.json        MISP feed: one event per campaign
//   feeds/misp/<uuid>.json
//   feeds/csv/<type>.csv            plain CSV, one file per indicator type
//   feeds/detections/, feeds/blocklists/   generated Sigma, Suricata, KQL and SPL packs, lookups, domain blocklist (tools/build-exports-detections.mjs)
//   feeds/as-of.txt                 the date used to decide what has expired; rebuild with --as-of <that date> for a repeatable result
// The static TAXII 2.1 layout is built from the STIX bundle by buildTaxii() and written into the website by tools/build-site.mjs.
// Ids are UUIDv5 from fixed names and timestamps come from the records, so the output only changes when the data does.
// Node 20+, no dependencies.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { attackName } from './lib/attack-names.mjs';
import { buildDetections } from './build-exports-detections.mjs';
import { CASE_KEPT_TYPES, DEFAULT_ROOT, escapeRegex, isDate, TOOLS_DIR, deriveOutputs, lifecycleIndex, listJson, loadRoot, withoutSuspended, parseArgs, readJson, readLines } from './lib/common.mjs';

const args = parseArgs(process.argv.slice(2));
const ROOT = path.resolve(args.root ?? DEFAULT_ROOT);
const OUT = path.resolve(args.out ?? path.join(ROOT, 'feeds'));
const PROJECT_URL = 'https://github.com/ksharlandjiev/cairnwatch';

// Stable ids: a hash of a fixed name in a project namespace, formatted as a UUID version 4, which STIX 2.1 recommends
// for objects. The same record always gets the same id, so exports only change when the data does.
const NS = '6d0c9a1e-4b7f-5c2a-9e43-0f6a1c7b2e10';
export function uuid5(name, ns = NS) {
  const nsb = Buffer.from(ns.replace(/-/g, ''), 'hex');
  const h = crypto.createHash('sha1').update(Buffer.concat([nsb, Buffer.from(name, 'utf8')])).digest();
  h[6] = (h[6] & 0x0f) | 0x40;
  h[8] = (h[8] & 0x3f) | 0x80;
  const x = h.subarray(0, 16).toString('hex');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

const ts = (d) => `${d}T00:00:00.000Z`;
const esc = (v) => String(v).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
// TLP:WHITE in TLP 1.0 has a fixed STIX 2.1 id; it means the same as TLP:CLEAR in TLP 2.0.
const TLP = {
  type: 'marking-definition', spec_version: '2.1', id: 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
  created: '2017-01-20T00:00:00.000Z', definition_type: 'tlp', name: 'TLP:WHITE', definition: { tlp: 'white' },
};
const IDENTITY_ID = `identity--${uuid5('identity:cairnwatch')}`;
// Our extra campaign fields (platforms, check and fix steps) travel in a STIX 2.1 property extension.
const EXT_ID = `extension-definition--${uuid5('extension:cairnwatch-campaign:1')}`;
const EXTENSION = {
  type: 'extension-definition', spec_version: '2.1', id: EXT_ID, created: '2026-12-23T00:00:00.000Z', modified: '2026-12-23T00:00:00.000Z',
  created_by_ref: IDENTITY_ID, name: 'Cairnwatch campaign details', description: 'Platforms affected, plain check steps and fix steps for site owners, whether the code survives a file restore (true, false or unknown), and, when a public source states them, how far AI automates the campaign (none, llm_assisted, agentic) and the agent frameworks or tools it uses.',
  schema: `${PROJECT_URL}/blob/main/schema/campaign.schema.json`, version: '1.1.0', extension_types: ['property-extension'], object_marking_refs: [TLP.id],
};

// STIX has objects for most host artifacts. A scheduled task has none, so it is a custom type.
function hostArtifactPattern(ind) {
  const v = ind.value;
  switch (ind.kind) {
    case 'mutex': return `[mutex:name = '${esc(v)}']`;
    case 'process': return `[process:image_ref.name = '${esc(v)}']`;
    case 'registry_key': return `[windows-registry-key:key = '${esc(v)}']`;
    case 'service': return `[process:extensions.'windows-service-ext'.service_name = '${esc(v)}']`;
    case 'scheduled_task': return `[x-cairnwatch-scheduled-task:value = '${esc(v)}']`;
    case 'file_path': {
      const cut = Math.max(v.lastIndexOf('\\'), v.lastIndexOf('/'));
      const dir = cut > 0 ? v.slice(0, cut) : '';
      return `[file:name = '${esc(v.slice(cut + 1))}'${dir ? ` AND file:parent_directory_ref.path = '${esc(dir)}'` : ''}]`;
    }
    default: throw new Error(`no STIX pattern for host_artifact kind ${ind.kind}`);
  }
}

export function stixPattern(ind) {
  switch (ind.type) {
    case 'domain': return `[domain-name:value = '${esc(ind.value)}']`;
    case 'sha256': return `[file:hashes.'SHA-256' = '${esc(ind.value.toLowerCase())}']`;
    // No STIX cyber-observable for smart-contract addresses or code markers: custom x- types, documented in docs/REFERENCE.md.
    case 'md5': return `[file:hashes.MD5 = '${esc(ind.value.toLowerCase())}']`;
    case 'sha1': return `[file:hashes.'SHA-1' = '${esc(ind.value.toLowerCase())}']`;
    case 'eth_address': return `[x-cairnwatch-eth-address:value = '${esc(ind.value)}']`;
    case 'key_sha256': return `[x-cairnwatch-key-sha256:value = '${esc(ind.value.toLowerCase())}']`;
    case 'marker': return `[x-cairnwatch-code-marker:value = '${esc(ind.value)}']`;
    // A package is a STIX software object (name) plus one custom property for the ecosystem.
    case 'host_artifact': return hostArtifactPattern(ind);
    // A command line pattern is a literal piece of a command line: escaped, then matched anywhere in it.
    case 'cmdline_pattern': return `[process:command_line MATCHES '${esc(`.*${escapeRegex(ind.value)}.*`)}']`;
    case 'tls_fingerprint': return ind.kind === 'cert_sha256' ? `[x509-certificate:hashes.'SHA-256' = '${esc(ind.value.toLowerCase())}']` : `[x-cairnwatch-tls-${ind.kind}:value = '${esc(ind.value.toLowerCase())}']`;
    case 'user_agent': return `[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '${esc(ind.value)}']`;
    case 'url': return `[url:value = '${esc(ind.value)}']`;
    case 'prompt_sha256': return `[x-cairnwatch-prompt-sha256:value = '${esc(ind.value.toLowerCase())}']`;
    case 'package': { const [eco, ...name] = ind.value.split(':'); return `[software:name = '${esc(name.join(':'))}' AND software:x_cairnwatch_ecosystem = '${esc(eco)}']`; }
    default: throw new Error(`no STIX pattern for type ${ind.type}`);
  }
}

const srcRefs = (sources) => sources.map((s) => ({ source_name: s.publisher, ...(s.url ? { url: s.url } : {}), description: `retrieved ${s.retrieved}` }));
const recordDate = (c) => [...c.references.map((r) => r.retrieved), ...c.indicators.flatMap((i) => i.sources.map((s) => s.retrieved))].filter(Boolean).sort().at(-1) ?? c.last_seen ?? c.first_seen;
const active = (c) => c.status !== 'retired';

export function buildStix(allCampaigns, removals = []) {
  const campaigns = withoutSuspended(allCampaigns, removals);
  const life = lifecycleIndex(removals);
  const objects = [TLP, {
    type: 'identity', spec_version: '2.1', id: IDENTITY_ID, created: '2026-12-23T00:00:00.000Z', modified: '2026-12-23T00:00:00.000Z',
    name: 'Cairnwatch', identity_class: 'organization', description: 'Open database of compromise campaigns against any system.', contact_information: PROJECT_URL,
    object_marking_refs: [TLP.id],
  }, EXTENSION];
  const patterns = new Map();
  const vulns = new Map();
  for (const c of campaigns.filter(active)) {
    const t = ts(recordDate(c));
    const cid = `campaign--${uuid5(`campaign:${c.id}`)}`;
    objects.push({
      type: 'campaign', spec_version: '2.1', id: cid, created: t, modified: t, created_by_ref: IDENTITY_ID, object_marking_refs: [TLP.id],
      name: c.name, description: c.summary, ...(c.aliases?.length ? { aliases: c.aliases } : {}),
      ...(c.first_seen ? { first_seen: ts(c.first_seen.length === 7 ? `${c.first_seen}-01` : c.first_seen) } : {}),
      ...(c.last_seen ? { last_seen: ts(c.last_seen.length === 7 ? `${c.last_seen}-01` : c.last_seen) } : {}),
      external_references: [{ source_name: 'cairnwatch', external_id: c.id, url: `${PROJECT_URL}/blob/main/data/campaigns/${c.id}.json` }, ...c.references.map((r) => ({ source_name: r.publisher, ...(r.url ? { url: r.url } : {}) })), ...(c.detections ?? []).map((d) => ({ source_name: `${d.kind} detection`, url: d.url, description: d.quote }))],
      extensions: { [EXT_ID]: { extension_type: 'property-extension', platforms: c.platforms, check_steps: c.check_steps, fix_steps: c.fix_steps, ...(c.survives_file_restore ? { survives_file_restore: c.survives_file_restore.value, survives_file_restore_note: c.survives_file_restore.note } : {}), ...(c.automation ? { automation: c.automation } : {}), ...(c.scope?.length ? { scope: c.scope } : {}), ...(c.targets?.length ? { targets: c.targets } : {}), ...(c.tooling?.length ? { tooling: c.tooling } : {}) } },
    });
    // related campaigns: a STIX related-to relationship, only when the other record is in the same bundle
    for (const other of c.related ?? []) {
      if (!campaigns.some((x) => x.id === other && active(x))) continue;
      // The link is symmetric: when both records name each other, one relationship is written (from the lower id).
      if (other < c.id && campaigns.some((x) => x.id === other && active(x) && (x.related ?? []).includes(c.id))) continue;
      objects.push({ type: 'relationship', spec_version: '2.1', id: `relationship--${uuid5(`related:${c.id}:${other}`)}`, created: t, modified: t, created_by_ref: IDENTITY_ID, object_marking_refs: [TLP.id], relationship_type: 'related-to', source_ref: cid, target_ref: `campaign--${uuid5(`campaign:${other}`)}` });
    }
    for (const a of [...(c.attack ?? []), ...(c.attack_techniques ?? []).filter((id) => !(c.attack ?? []).some((x) => x.id === id)).map((id) => ({ id, name: attackName(id) }))]) {
      const aid = `attack-pattern--${uuid5(`attack:${a.id}`)}`;
      if (!patterns.has(aid)) {
        patterns.set(aid, true);
        objects.push({
          type: 'attack-pattern', spec_version: '2.1', id: aid, created: '2026-12-23T00:00:00.000Z', modified: '2026-12-23T00:00:00.000Z', created_by_ref: IDENTITY_ID, object_marking_refs: [TLP.id],
          name: a.name, description: `MITRE ATT&CK technique ${a.id}. A reference object: the definition is on the ATT&CK page.`, external_references: [{ source_name: 'mitre-attack', external_id: a.id, url: `https://attack.mitre.org/techniques/${a.id.replace('.', '/')}/` }],
        });
      }
      objects.push({ type: 'relationship', spec_version: '2.1', id: `relationship--${uuid5(`uses:${c.id}:${a.id}`)}`, created: t, modified: t, created_by_ref: IDENTITY_ID, object_marking_refs: [TLP.id], relationship_type: 'uses', source_ref: cid, target_ref: aid });
    }
    // patched vulnerabilities: one STIX vulnerability per CVE id, and campaign targets vulnerability
    for (const v of c.cve ?? []) {
      const vid = `vulnerability--${uuid5(`vulnerability:${v.id}`)}`;
      if (!vulns.has(vid)) {
        vulns.set(vid, true);
        objects.push({
          type: 'vulnerability', spec_version: '2.1', id: vid, created: t, modified: t, created_by_ref: IDENTITY_ID, object_marking_refs: [TLP.id], name: v.id,
          description: 'A vulnerability that has a fix and a public advisory. Cairnwatch records no exploit details.',
          external_references: [{ source_name: 'cve', external_id: v.id }, { source_name: 'advisory', url: v.advisory }],
        });
      }
      objects.push({ type: 'relationship', spec_version: '2.1', id: `relationship--${uuid5(`targets:${c.id}:${v.id}`)}`, created: t, modified: t, created_by_ref: IDENTITY_ID, object_marking_refs: [TLP.id], relationship_type: 'targets', source_ref: cid, target_ref: vid });
    }
    for (const ind of c.indicators) {
      const first = ind.sources.map((s) => s.retrieved).sort()[0] ?? recordDate(c);
      const iid = `indicator--${uuid5(`indicator:${c.id}:${ind.type}:${ind.value}`)}`;
      const { last_seen, valid_until } = life(ind);
      // STIX needs valid_until to be later than valid_from; a date that is not later is left out rather than changed.
      const until = valid_until && ts(valid_until) > ts(first) ? { valid_until: ts(valid_until) } : {};
      objects.push({
        type: 'indicator', spec_version: '2.1', id: iid, created: ts(first), modified: ts(first), created_by_ref: IDENTITY_ID, object_marking_refs: [TLP.id],
        name: `${ind.type} ${ind.value}`,
        description: `${ind.role.replace(/_/g, ' ')} of campaign ${c.id} (${c.name}). Confidence ${ind.confidence_level}: ${ind.confidence_level === 'critical' ? 'two or more independent publishers or a held sample' : 'one public source'}.${ind.version_range ? ` Affected versions: ${ind.version_range}.` : ''}${ind.description ? ` Prompt: ${ind.description}${/[.!?]$/.test(ind.description) ? '' : '.'}` : ''}${last_seen ? ` Last seen ${last_seen}.` : ''}`,
        indicator_types: ['malicious-activity'], pattern: stixPattern(ind), pattern_type: 'stix', valid_from: ts(first), ...until,
        confidence: ind.confidence_level === 'critical' ? 85 : 50, labels: [`cairnwatch-${ind.confidence_level}`, `role-${ind.role}`, ...(ind.kind ? [`${ind.type === 'marker' ? 'marker' : ind.type.replace(/_/g, '-')}-kind-${ind.kind.replace(/_/g, '-')}`] : [])],
        external_references: srcRefs(ind.sources),
      });
      objects.push({ type: 'relationship', spec_version: '2.1', id: `relationship--${uuid5(`indicates:${c.id}:${ind.type}:${ind.value}`)}`, created: ts(first), modified: ts(first), created_by_ref: IDENTITY_ID, object_marking_refs: [TLP.id], relationship_type: 'indicates', source_ref: iid, target_ref: cid });
    }
  }
  return { type: 'bundle', id: `bundle--${uuid5(`bundle:${objects.map((o) => o.id + (o.modified ?? '')).join(',')}`)}`, objects };
}

const MISP_TYPE = {
  domain: { type: 'domain', category: 'Network activity' },
  sha256: { type: 'sha256', category: 'Payload delivery' },
  md5: { type: 'md5', category: 'Payload delivery', comment: 'Weak hash: a match is a lead, not proof.' },
  sha1: { type: 'sha1', category: 'Payload delivery', comment: 'Weak hash: a match is a lead, not proof.' },
  eth_address: { type: 'text', category: 'Other', comment: 'Smart-contract or wallet address used by the campaign (Ethereum or BNB chain).' },
  key_sha256: { type: 'text', category: 'Other', comment: 'SHA-256 of the DER encoding of an RSA public key the skimmer uses to encrypt stolen data.' },
  marker: { type: 'pattern-in-file', category: 'Artifacts dropped', comment: 'Text found inside the malicious code.' },
  cmdline_pattern: { type: 'text', category: 'Artifacts dropped', comment: 'Literal part of a command line the campaign runs.' },
  user_agent: { type: 'user-agent', category: 'Network activity', comment: 'User agent string the campaign sends.' },
  url: { type: 'url', category: 'Network activity', comment: 'Path level URL on a host the attacker controls.' },
  prompt_sha256: { type: 'text', category: 'Other', comment: 'SHA-256 of a normalised prompt string used by the campaign (NFKC, lower case, white space collapsed). The prompt text is never stored.' },
  package: { type: 'text', category: 'Payload delivery', comment: 'Malicious or abused software package, written ecosystem:name (for example npm:name).' },
};
// MISP attribute for a marker, by kind. code_string (the default) keeps the type used since the first release.
const MISP_HOST_KIND = {
  mutex: { type: 'mutex', category: 'Artifacts dropped', comment: 'Mutex name.' },
  process: { type: 'text', category: 'Artifacts dropped', comment: 'Process name.' },
  registry_key: { type: 'regkey', category: 'Persistence mechanism', comment: 'Windows registry key.' },
  scheduled_task: { type: 'windows-scheduled-task', category: 'Persistence mechanism', comment: 'Scheduled task name.' },
  service: { type: 'windows-service-name', category: 'Persistence mechanism', comment: 'Windows service name.' },
  file_path: { type: 'filename', category: 'Artifacts dropped', comment: 'File path on the host.' },
};
const MISP_TLS_KIND = {
  ja3: { type: 'ja3-fingerprint-md5', category: 'Network activity', comment: 'JA3 client fingerprint. Weak: many clients share one.' },
  ja3s: { type: 'text', category: 'Network activity', comment: 'JA3S server fingerprint. Weak: many servers share one.' },
  jarm: { type: 'jarm-fingerprint', category: 'Network activity', comment: 'JARM server fingerprint. Weak: many servers share one.' },
  cert_sha256: { type: 'x509-fingerprint-sha256', category: 'Network activity', comment: 'SHA-256 of a TLS certificate.' },
};
const MISP_MARKER_KIND = {
  path: { type: 'filename', category: 'Artifacts dropped', comment: 'File path on the host.' },
  host_artifact: { type: 'filename', category: 'Artifacts dropped', comment: 'File, service or account name on the host.' },
  option_or_cron: { type: 'text', category: 'Persistence mechanism', comment: 'Database option name or scheduled task name.' },
  http_marker: { type: 'text', category: 'Network activity', comment: 'HTTP header or similar request or response marker.' },
};
export const mispTypeOf = (i) => (i.type === 'marker' && MISP_MARKER_KIND[i.kind]) || (i.type === 'host_artifact' && MISP_HOST_KIND[i.kind]) || (i.type === 'tls_fingerprint' && MISP_TLS_KIND[i.kind]) || MISP_TYPE[i.type];
const ORGC = { name: 'Cairnwatch', uuid: uuid5('org:cairnwatch') };

export function buildMisp(allCampaigns, removals = []) {
  const campaigns = withoutSuspended(allCampaigns, removals);
  const life = lifecycleIndex(removals);
  const manifest = {};
  const events = {};
  // MISP events carry attributes; a campaign with no indicators (behaviour hints only) has nothing to put there.
  for (const c of campaigns.filter(active).filter((x) => x.indicators.length)) {
    const uuid = uuid5(`misp-event:${c.id}`);
    const epoch = String(Math.floor(Date.parse(ts(recordDate(c))) / 1000));
    const critical = c.indicators.some((i) => i.confidence_level === 'critical');
    const date = (c.first_seen?.length === 7 ? `${c.first_seen}-01` : c.first_seen) ?? recordDate(c);
    const head = { info: `${c.id}: ${c.name}`, Orgc: ORGC, analysis: '2', threat_level_id: critical ? '1' : '2', timestamp: epoch, date, published: true, Tag: [{ name: 'tlp:clear' }, ...(c.automation ? [{ name: `cairnwatch:automation="${c.automation}"` }] : []), ...(c.scope ?? []).map((x) => ({ name: `cairnwatch:scope="${x}"` })), ...(c.targets ?? []).map((x) => ({ name: `cairnwatch:target="${x}"` })), ...(c.attack_techniques ?? []).map((x) => ({ name: `cairnwatch:attack-technique="${x}"` }))] };
    manifest[uuid] = head;
    events[uuid] = {
      Event: {
        uuid, ...head,
        Attribute: [...c.indicators.map((i) => ({
          uuid: uuid5(`misp-attr:${c.id}:${i.type}:${i.value}`), ...mispTypeOf(i), value: i.value, to_ids: i.confidence_level === 'critical',
          ...(life(i).last_seen ? { last_seen: ts(life(i).last_seen) } : {}), timestamp: epoch, comment: [mispTypeOf(i).comment, i.role === 'persistence' ? 'Used to stay on the host.' : '', i.version_range ? `Affected versions: ${i.version_range}.` : '', i.description ?? '', `${i.confidence_level}; sources: ${i.sources.map((s) => s.publisher).join(', ')}`].filter(Boolean).join(' '),
        })),
        // patched vulnerabilities and detection links are attributes without IDS flag
        ...(c.cve ?? []).map((v) => ({ uuid: uuid5(`misp-attr:${c.id}:cve:${v.id}`), type: 'vulnerability', category: 'External analysis', value: v.id, to_ids: false, timestamp: epoch, comment: `Patched. Advisory: ${v.advisory}` })),
        ...(c.detections ?? []).map((d) => ({ uuid: uuid5(`misp-attr:${c.id}:detection:${d.url}`), type: 'link', category: 'External analysis', value: d.url, to_ids: false, timestamp: epoch, comment: `${d.kind} detection content, read ${d.retrieved}. ${d.quote}` })),
        ],
      },
    };
  }
  return { manifest, events };
}

// ---------- CSV, one file per indicator type ----------
export const CSV_FILES = { 'domains.csv': 'domain', 'contracts.csv': 'eth_address', 'hashes.csv': 'sha256', 'md5.csv': 'md5', 'sha1.csv': 'sha1', 'keys.csv': 'key_sha256', 'markers.csv': 'marker', 'packages.csv': 'package', 'prompt-hashes.csv': 'prompt_sha256', 'urls.csv': 'url', 'host-artifacts.csv': 'host_artifact', 'cmdline-patterns.csv': 'cmdline_pattern', 'user-agents.csv': 'user_agent', 'tls-fingerprints.csv': 'tls_fingerprint' };
// Columns after the common ones, for the types that carry more. Added at the end so existing readers keep working.
const CSV_EXTRA = { package: ['version_range'], marker: ['kind'], host_artifact: ['kind'], tls_fingerprint: ['kind'], prompt_sha256: ['description'] };
const CSV_HEADER = ['value', 'type', 'role', 'campaign', 'confidence_level', 'last_seen', 'valid_until', 'publishers', 'source_urls'];
// RFC 4180 quoting. A cell that starts with = + - @ or a control character gets a leading apostrophe so a spreadsheet does
// not read it as a formula. The validator already limits values to safe characters; the guard is a second layer.
const cell = (v) => {
  let t = v === null || v === undefined ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(t)) t = `'${t}`;
  return /[",\r\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
};
export function buildCsv(rows) {
  const out = {};
  for (const [name, type] of Object.entries(CSV_FILES)) {
    const extra = CSV_EXTRA[type] ?? [];
    const lines = rows.filter((r) => r.type === type).map((r) => [
      CASE_KEPT_TYPES.has(type) ? r.value : r.value.toLowerCase(), r.type, r.role, r.campaign, r.confidence_level, r.last_seen, r.valid_until,
      r.sources.map((x) => x.publisher).join(';'), r.sources.map((x) => x.url).filter(Boolean).join(';'), ...extra.map((k) => r[k]),
    ].map(cell).join(','));
    out[name] = [[...CSV_HEADER, ...extra].join(','), ...lines].join('\r\n') + '\r\n';
  }
  return out;
}

// ---------- static TAXII 2.1 layout ----------
// Plain JSON files, no server. A TAXII 2.1 client reads: discovery -> API root -> collections -> collection -> objects.
// Every endpoint is written twice, as <path>/index.json and <path>/index.html with the same JSON body, so that the URL with a
// trailing slash works on GitHub Pages. Pages ignores query strings, so filters (match[], added_after, limit) have no effect and
// the whole collection is returned. Pages also sends application/json, not application/taxii+json;version=2.1, so a client that
// checks the media type strictly will refuse it; see guides/taxii-media-type.md for the workarounds.
export const SITE_URL = 'https://ksharlandjiev.github.io/cairnwatch';
export const TAXII_COLLECTION_ID = uuid5('taxii-collection:cairnwatch');
export function buildTaxii(bundle, base = SITE_URL) {
  const root = `${base}/taxii2/api/`;
  const collection = {
    id: TAXII_COLLECTION_ID, title: 'Cairnwatch indicators and campaigns',
    description: 'Campaigns, indicators and ATT&CK links from the Cairnwatch open database. TLP:CLEAR. Read only.',
    can_read: true, can_write: false, media_types: ['application/stix+json;version=2.1'],
  };
  const dateAdded = (o) => o.created ?? '2026-12-23T00:00:00.000Z';
  const files = {
    'taxii2': { title: 'Cairnwatch', description: 'Static TAXII 2.1 files for the Cairnwatch open database. No server; see the project README.', contact: PROJECT_URL, default: root, api_roots: [root] },
    'taxii2/api': { title: 'Cairnwatch API root', description: 'One read-only collection.', versions: ['application/taxii+json;version=2.1'], max_content_length: 104857600 },
    'taxii2/api/collections': { collections: [collection] },
    [`taxii2/api/collections/${TAXII_COLLECTION_ID}`]: collection,
    [`taxii2/api/collections/${TAXII_COLLECTION_ID}/manifest`]: {
      more: false, objects: bundle.objects.map((o) => ({ id: o.id, date_added: dateAdded(o), version: o.modified ?? o.created ?? '2017-01-20T00:00:00.000Z', media_type: 'application/stix+json;version=2.1' })),
    },
    [`taxii2/api/collections/${TAXII_COLLECTION_ID}/objects`]: { more: false, objects: bundle.objects },
  };
  const out = {};
  for (const [dir, body] of Object.entries(files)) {
    const text = JSON.stringify(body, null, 1) + '\n';
    out[`${dir}/index.json`] = text;
    out[`${dir}/index.html`] = text;
  }
  return out;
}

function write(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 1) + '\n');
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const campaigns = listJson(path.join(ROOT, 'data', 'campaigns')).map(readJson);
  const removals = listJson(path.join(ROOT, 'data', 'removals')).map(readJson);
  const stix = buildStix(campaigns, removals);
  write(path.join(OUT, 'stix-2.1', 'cairnwatch.json'), stix);
  const misp = buildMisp(campaigns, removals);
  fs.rmSync(path.join(OUT, 'misp'), { recursive: true, force: true });
  write(path.join(OUT, 'misp', 'manifest.json'), misp.manifest);
  for (const [u, e] of Object.entries(misp.events)) write(path.join(OUT, 'misp', `${u}.json`), e);
  const held = new Set(readLines(path.join(TOOLS_DIR, 'held-samples.txt')).map((l) => l.toLowerCase()));
  const { campaigns: loaded, removals: loadedRemovals } = loadRoot(ROOT);
  fs.rmSync(path.join(OUT, 'csv'), { recursive: true, force: true });
  for (const [name, text] of Object.entries(buildCsv(deriveOutputs(loaded, loadedRemovals, held).rows))) {
    fs.mkdirSync(path.join(OUT, 'csv'), { recursive: true });
    fs.writeFileSync(path.join(OUT, 'csv', name), text);
  }
  // Generated detection packs and the domain blocklist. The as-of date decides what has expired. It defaults to today (UTC) and is
  // written to feeds/as-of.txt; CI rebuilds with the date in that file, so the check does not change from one day to the next.
  const asOf = typeof args['as-of'] === 'string' ? args['as-of'] : new Date().toISOString().slice(0, 10);
  if (!isDate(asOf)) throw new Error(`--as-of must be a date YYYY-MM-DD, got ${asOf}`);
  fs.rmSync(path.join(OUT, 'detections'), { recursive: true, force: true });
  fs.rmSync(path.join(OUT, 'blocklists'), { recursive: true, force: true });
  const packs = buildDetections(deriveOutputs(loaded, loadedRemovals, held).rows, campaigns, asOf, path.join(TOOLS_DIR, 'allowlist.txt'));
  for (const [rel, text] of Object.entries(packs)) {
    fs.mkdirSync(path.dirname(path.join(OUT, rel)), { recursive: true });
    fs.writeFileSync(path.join(OUT, rel), text);
  }
  fs.writeFileSync(path.join(OUT, 'as-of.txt'), `${asOf}\n`);
  console.log(`exports: STIX ${stix.objects.length} objects, MISP ${Object.keys(misp.events).length} events -> ${path.relative(ROOT, OUT) || '.'}`);
}
