// Shared helpers for the Cairnwatch tools. No dependencies. Node 20+.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const TOOLS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DEFAULT_ROOT = path.resolve(TOOLS_DIR, '..');

export function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) out[key] = true;
      else { out[key] = next; i++; }
    } else out._.push(a);
  }
  return out;
}

export function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

export function listJson(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort().map((f) => path.join(dir, f));
}

// A prompt is never stored. Its fingerprint is the SHA-256 of the prompt after this normalisation, so the same prompt gives
// the same value however it was spaced or capitalised: Unicode NFKC, lower case, every run of white space (including line
// breaks) becomes one space, leading and trailing white space removed, then UTF-8. tools/hash-prompt.mjs applies it.
export function normalisePrompt(text) {
  return String(text).normalize('NFKC').toLowerCase().replace(/\s+/g, ' ').trim();
}

export function readLines(file) {
  if (!file || !fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
}

// Defanged forms such as example[.]com, example(.)com, hxxps://, [:] become normal text.
export function refang(s) {
  return String(s)
    .replace(/\[\.\]|\(\.\)|\[dot\]|\{\.\}/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\bhxxp/gi, 'http')
    .replace(/\[at\]|\(at\)/gi, '@');
}

export const hasDefang = (s) => refang(s) !== String(s);

// Types whose values are compared in lower case.
const LOWER_TYPES = new Set(['domain', 'eth_address', 'sha256', 'md5', 'sha1', 'key_sha256', 'package', 'prompt_sha256', 'tls_fingerprint']);

export function keyOf(type, value) {
  const v = String(value);
  if (LOWER_TYPES.has(type)) return `${type}:${v.toLowerCase()}`;
  return `${type}:${v}`;
}

// Two sources are the same publisher if they share a publisher name or a URL host.
export function independentPublisherCount(sources) {
  const n = sources.length;
  const parent = [...Array(n).keys()];
  const find = (x) => (parent[x] === x ? x : (parent[x] = find(parent[x])));
  const union = (a, b) => { parent[find(a)] = find(b); };
  const keyIndex = new Map();
  sources.forEach((s, i) => {
    const keys = [];
    if (s.publisher) keys.push('p:' + String(s.publisher).trim().toLowerCase());
    if (s.url) {
      try { keys.push('h:' + new URL(s.url).hostname.toLowerCase().replace(/^www\./, '')); } catch { /* bad url is reported elsewhere */ }
    }
    for (const k of keys) {
      if (keyIndex.has(k)) union(i, keyIndex.get(k)); else keyIndex.set(k, i);
    }
  });
  return new Set(sources.map((_, i) => find(i))).size;
}

// md5 and sha1 are weak: different files can share a value, so a match is a lead, never proof. They never rise above watch,
// however many publishers list them. sha256 is the preferred hash type.
export const WEAK_HASH_TYPES = new Set(['md5', 'sha1']);
// JA3, JA3S and JARM values are shared by many unrelated clients and servers that use the same TLS library, so they are leads too.
// A certificate hash (cert_sha256) identifies one certificate and can reach critical like any other hash.
export const isCappedAtWatch = (ind) => WEAK_HASH_TYPES.has(ind.type) || (ind.type === 'tls_fingerprint' && ind.kind !== 'cert_sha256');

// Registry hosts for package removal proofs (tools/registry-hosts.txt): ecosystem -> allowed hosts.
export const REGISTRY_FILE = path.join(TOOLS_DIR, 'registry-hosts.txt');
export function registryHosts(file = REGISTRY_FILE) {
  const map = new Map();
  for (const l of readLines(file)) {
    const [eco, host] = l.split(/\s+/);
    if (eco && host) map.set(eco, [...(map.get(eco) ?? []), host.toLowerCase()]);
  }
  return map;
}
// ecosystem and package name of a package value (ecosystem:name).
export const splitPackage = (value) => { const i = String(value).indexOf(':'); return { ecosystem: String(value).slice(0, i), name: String(value).slice(i + 1).toLowerCase() }; };
// Checks a registry proof URL for a package value. Returns null when fine, else a short reason.
export function registryUrlProblem(value, url, hosts = registryHosts()) {
  const { ecosystem, name } = splitPackage(value);
  const allowed = hosts.get(ecosystem);
  if (!allowed) return `ecosystem ${ecosystem} has no registry domain in tools/registry-hosts.txt, so it has no registry proof`;
  let u;
  try { u = new URL(url); } catch { return 'proof.url is not a valid URL'; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return 'proof.url must be a plain https URL on the default port, without credentials';
  if (!allowed.includes(u.hostname.toLowerCase())) return `proof.url host ${u.hostname} is not a registry host for ${ecosystem} (allowed: ${allowed.join(', ')})`;
  if (!decodeURIComponent(u.pathname + u.search).toLowerCase().includes(name)) return 'proof.url must name the package in its path or query';
  return null;
}

// Source tiers (docs/SOURCE-TIERS.md). 1 = government and CERT advisories, primary vendor reports about their own product;
// 2 = established security vendor and research blogs, registry security notices; 3 = community and press that cite a primary
// source (the default for a host that is not listed); 4 = forums, social posts, unattributed pages.
export const DEFAULT_TIER = 3;
export const TIERS = [1, 2, 3, 4];
export const TIER_FILE = path.join(TOOLS_DIR, 'source-tiers.txt');

// Parses the host list (host<TAB>tier per line). Returns a function host -> tier; the longest matching host entry wins.
export function makeTierTable(lines) {
  const entries = new Map();
  for (const l of lines) {
    const [host, tier] = l.split(/\s+/);
    if (host && TIERS.includes(Number(tier))) entries.set(host.toLowerCase(), Number(tier));
  }
  return (host) => {
    let h = String(host || '').toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
    while (h) {
      if (entries.has(h)) return entries.get(h);
      const dot = h.indexOf('.');
      if (dot < 0) break;
      h = h.slice(dot + 1);
    }
    return DEFAULT_TIER;
  };
}
let defaultTierTable = null;
export const loadTierTable = (file = TIER_FILE) => makeTierTable(readLines(file));
const tierTable = () => (defaultTierTable ??= loadTierTable());

export function sourceHost(source) {
  try { return new URL(source.url).hostname.toLowerCase().replace(/^www\./, ''); } catch { return ''; }
}
// The tier the host list gives a source (a source without a usable URL is tier 3).
export const derivedTier = (source, table = tierTable()) => (sourceHost(source) ? table(sourceHost(source)) : DEFAULT_TIER);
// The tier that counts. A source may lower its own trust with "tier" but can never raise it above the host list.
export const effectiveTier = (source, table = tierTable()) => Math.max(derivedTier(source, table), TIERS.includes(source.tier) ? source.tier : 0);

// Confidence is computed, never claimed.
//   critical: two independent publishers among the sources of tier 1 to 3, and at least one source of tier 1 or 2.
//   A tier 4 source never counts as a publisher for corroboration. Tier 3 alone is watch at most.
//   A sample the project holds is critical on its own.
export function deriveLevel(indicator, heldSamples, table = tierTable()) {
  const sources = indicator.sources || [];
  if (isCappedAtWatch(indicator)) return 'watch';
  const counted = sources.filter((s) => effectiveTier(s, table) <= 3);
  if (independentPublisherCount(counted) >= 2 && counted.some((s) => effectiveTier(s, table) <= 2)) return 'critical';
  if (indicator.type === 'sha256' && indicator.role === 'sample' && heldSamples.has(String(indicator.value).toLowerCase())) return 'critical';
  return 'watch';
}

export function loadRoot(root) {
  const campaigns = listJson(path.join(root, 'data', 'campaigns')).map((file) => ({ file, data: readJson(file) }));
  const removals = listJson(path.join(root, 'data', 'removals')).map((file) => ({ file, data: readJson(file) }));
  const submissions = listJson(path.join(root, 'data', 'submissions')).map((file) => ({ file, data: readJson(file) }));
  return { campaigns, removals, submissions };
}

// A removal request takes effect at once (open, suspended) and stays in effect (removed).
// Only "kept" puts the indicator back. Unknown means hold.
export const ACTIVE_REMOVAL_STATUS = new Set(['open', 'suspended', 'removed']);

export function suspendedKeys(removals) {
  const keys = new Set();
  for (const { data } of removals) {
    if (data && ACTIVE_REMOVAL_STATUS.has(data.status)) keys.add(keyOf(data.type, data.value));
  }
  return keys;
}

// Campaign records with every value that a removal request holds back (open, suspended or removed, which includes the
// values flagged by tools/expire.mjs) taken out. Used by the exports that read campaigns directly, so no export lists a held value.
export function withoutSuspended(campaigns, removals = []) {
  const held = suspendedKeys(removals.map((r) => (r?.data ? r : { data: r })));
  if (!held.size) return campaigns;
  return campaigns.map((c) => ({ ...c, indicators: (c.indicators || []).filter((i) => !held.has(keyOf(i.type, i.value))) }));
}

// Indicator lifecycle. last_seen and valid_until are never guessed.
//   last_seen: the indicator's own last_seen when a contributor set it from a public source, else the status_date of a
//   removal request settled as "kept" with kept_basis re_verified_attacker_infrastructure (the removal checker's data).
//   Otherwise null.
//   valid_until: the indicator's own valid_until when set, else last_seen plus STALE_DAYS (the project's 6 month data
//   freshness rule), else null. A null value means "not known", never "does not expire".
export const STALE_DAYS = 180;
export const isDate = (s) => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && new Date(`${s}T00:00:00Z`).toISOString().slice(0, 10) === s;
export const addDays = (d, n) => new Date(Date.parse(`${d}T00:00:00Z`) + n * 86400000).toISOString().slice(0, 10);

export function lifecycleIndex(removals = []) {
  const seen = new Map();
  for (const r of removals) {
    const d = r?.data ?? r;
    if (d?.status !== 'kept' || d.kept_basis !== 're_verified_attacker_infrastructure' || !isDate(d.status_date)) continue;
    const k = keyOf(d.type, d.value);
    if (!seen.has(k) || seen.get(k) < d.status_date) seen.set(k, d.status_date);
  }
  return (ind) => {
    const last_seen = ind.last_seen ?? seen.get(keyOf(ind.type, ind.value)) ?? null;
    const valid_until = ind.valid_until ?? (last_seen ? addDays(last_seen, STALE_DAYS) : null);
    return { last_seen, valid_until };
  };
}

const FILES = {
  'domains.txt': (r) => r.type === 'domain',
  'contracts.txt': (r) => r.type === 'eth_address',
  'hashes.txt': (r) => r.type === 'sha256',
  'md5.txt': (r) => r.type === 'md5',
  'sha1.txt': (r) => r.type === 'sha1',
  'keys.txt': (r) => r.type === 'key_sha256',
  'markers.txt': (r) => r.type === 'marker',
  'packages.txt': (r) => r.type === 'package',
  'prompt-hashes.txt': (r) => r.type === 'prompt_sha256',
  'urls.txt': (r) => r.type === 'url',
  'host-artifacts.txt': (r) => r.type === 'host_artifact',
  'cmdline-patterns.txt': (r) => r.type === 'cmdline_pattern',
  'user-agents.txt': (r) => r.type === 'user_agent',
  'tls-fingerprints.txt': (r) => r.type === 'tls_fingerprint',
};
// Types whose value is kept exactly as written (the path of a URL, a marker, a command line are case sensitive).
export const CASE_KEPT_TYPES = new Set(['marker', 'url', 'host_artifact', 'cmdline_pattern', 'user_agent']);
// Lists whose lines carry the kind as a sixth column, because the same value means different things by kind.
const KIND_LISTS = new Set(['host-artifacts.txt', 'tls-fingerprints.txt']);
const FLAT_VALUE = (r) => (CASE_KEPT_TYPES.has(r.type) ? r.value : r.value.toLowerCase());

// Pure function: campaigns + removals + held samples -> exact file contents.
export function deriveOutputs(campaigns, removals, heldSamples = new Set()) {
  const suspended = suspendedKeys(removals);
  const life = lifecycleIndex(removals);
  const rows = [];
  for (const { data: c } of campaigns) {
    if (c.status === 'retired') continue;
    for (const ind of c.indicators || []) {
      if (suspended.has(keyOf(ind.type, ind.value))) continue;
      rows.push({
        type: ind.type,
        value: ind.value,
        role: ind.role,
        confidence_level: deriveLevel(ind, heldSamples),
        campaign: c.id,
        ...life(ind),
        ...(ind.kind ? { kind: ind.kind } : {}),
        ...(ind.description ? { description: ind.description } : {}),
        ...(ind.version_range ? { version_range: ind.version_range } : {}),
        sources: (ind.sources || []).map((s) => ({ publisher: s.publisher, url: s.url ?? null })),
      });
    }
  }
  rows.sort((a, b) => (a.type + a.value.toLowerCase()).localeCompare(b.type + b.value.toLowerCase()));
  const out = {};
  for (const [name, pick] of Object.entries(FILES)) {
    const withKind = KIND_LISTS.has(name);
    const lines = rows.filter(pick).map((r) => `${FLAT_VALUE(r)}\t${r.campaign}\t${r.confidence_level}\t${r.last_seen ?? ''}\t${r.valid_until ?? ''}${withKind ? `\t${r.kind ?? ''}` : ''}`);
    out[name] = `# value<TAB>campaign<TAB>confidence_level<TAB>last_seen<TAB>valid_until${withKind ? '<TAB>kind' : ''} (last_seen and valid_until are empty when not known). Generated by tools/build-indicators.mjs. Do not edit.\n` +
      lines.join('\n') + (lines.length ? '\n' : '');
  }
  out['indicators.json'] = JSON.stringify({
    note: 'Generated by tools/build-indicators.mjs from data/campaigns/. Do not edit. Listing is automated, best effort, and not proof that any site is affected.',
    count: rows.length,
    indicators: rows,
  }, null, 2) + '\n';
  return { rows, files: out };
}

export function escapeRegex(s) {
  // Escapes for both JavaScript and Python re (the existing rule packs use Python's escape style).
  return String(s).replace(/[\\^$.*+?()[\]{}|\-]/g, '\\$&');
}
