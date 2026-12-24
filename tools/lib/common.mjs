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

export function keyOf(type, value) {
  const v = String(value);
  if (type === 'domain' || type === 'eth_address' || type === 'sha256' || type === 'key_sha256') return `${type}:${v.toLowerCase()}`;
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

// Confidence is computed, never claimed.
export function deriveLevel(indicator, heldSamples) {
  const sources = indicator.sources || [];
  if (independentPublisherCount(sources) >= 2) return 'critical';
  if (indicator.type === 'sha256' && indicator.role === 'sample' && heldSamples.has(String(indicator.value).toLowerCase())) return 'critical';
  return 'watch';
}

export function loadRoot(root) {
  const campaigns = listJson(path.join(root, 'campaigns')).map((file) => ({ file, data: readJson(file) }));
  const removals = listJson(path.join(root, 'removals')).map((file) => ({ file, data: readJson(file) }));
  const submissions = listJson(path.join(root, 'submissions')).map((file) => ({ file, data: readJson(file) }));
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

const FILES = {
  'domains.txt': (r) => r.type === 'domain',
  'contracts.txt': (r) => r.type === 'eth_address',
  'hashes.txt': (r) => r.type === 'sha256',
  'keys.txt': (r) => r.type === 'key_sha256',
  'markers.txt': (r) => r.type === 'marker',
};
const FLAT_VALUE = (r) => (r.type === 'marker' ? r.value : r.value.toLowerCase());

// Pure function: campaigns + removals + held samples -> exact file contents.
export function deriveOutputs(campaigns, removals, heldSamples = new Set()) {
  const suspended = suspendedKeys(removals);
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
        sources: (ind.sources || []).map((s) => ({ publisher: s.publisher, url: s.url ?? null })),
      });
    }
  }
  rows.sort((a, b) => (a.type + a.value.toLowerCase()).localeCompare(b.type + b.value.toLowerCase()));
  const out = {};
  for (const [name, pick] of Object.entries(FILES)) {
    const lines = rows.filter(pick).map((r) => `${FLAT_VALUE(r)}\t${r.campaign}\t${r.confidence_level}`);
    out[name] = `# value<TAB>campaign<TAB>confidence_level. Generated by tools/build-indicators.mjs. Do not edit.\n` +
      lines.join('\n') + (lines.length ? '\n' : '');
  }
  out['indicators.json'] = JSON.stringify({
    note: 'Generated by tools/build-indicators.mjs from campaigns/. Do not edit. Listing is automated, best effort, and not proof that any site is affected.',
    count: rows.length,
    indicators: rows,
  }, null, 2) + '\n';
  return { rows, files: out };
}

export function escapeRegex(s) {
  // Escapes for both JavaScript and Python re (the existing rule packs use Python's escape style).
  return String(s).replace(/[\\^$.*+?()[\]{}|\-]/g, '\\$&');
}
