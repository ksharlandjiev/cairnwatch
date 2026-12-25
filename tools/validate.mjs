#!/usr/bin/env node
// Validates the Cairnwatch database. Node 20+, no dependencies, no network.
//
//   node tools/validate.mjs [--root <dir>] [--popular <file>] [--allowlist <file>] [--held <file>]
//
// --popular is an OPTIONAL local popularity list (one domain per line, or "rank,domain").
// Nothing is downloaded. Check the Tranco list licence before CI uses it (see docs/REFERENCE.md).
// Exit code 0 = valid. 1 = at least one error. Errors name the file and the rule.
import fs from 'node:fs';
import path from 'node:path';
import {
  parseArgs, readJson, readLines, loadRoot, refang, hasDefang, keyOf, deriveLevel,
  deriveOutputs, isDate, isCappedAtWatch, registryUrlProblem, derivedTier, effectiveTier, DEFAULT_ROOT, TOOLS_DIR, ACTIVE_REMOVAL_STATUS,
} from './lib/common.mjs';
import { validateSchema } from './lib/schema.mjs';
import { scanString, makeAllowlist, makePopular, ipLiterals, INSTRUCTION_PATTERNS } from './lib/rules.mjs';

const args = parseArgs(process.argv.slice(2));
const ROOT = path.resolve(args.root || DEFAULT_ROOT);
const errors = [];
const warnings = [];
const rel = (f) => path.relative(ROOT, f) || f;
const err = (file, msg) => errors.push(`${rel(file)}: ${msg}`);
const warn = (file, msg) => warnings.push(`${rel(file)}: ${msg}`);

const allowFile = args.allowlist ? path.resolve(String(args.allowlist)) : path.join(TOOLS_DIR, 'allowlist.txt');
const heldFile = args.held ? path.resolve(String(args.held)) : path.join(TOOLS_DIR, 'held-samples.txt');
const isAllowlisted = makeAllowlist(readLines(allowFile));
const held = new Set(readLines(heldFile).map((l) => l.toLowerCase()));
let popular = makePopular([]);
if (args.popular) {
  const pf = path.resolve(String(args.popular));
  if (!fs.existsSync(pf)) { console.error(`--popular file not found: ${pf}`); process.exit(2); }
  popular = makePopular(readLines(pf));
}

const schemas = {};
for (const n of ['campaign', 'submission', 'removal']) schemas[n] = readJson(path.join(TOOLS_DIR, '..', 'schema', `${n}.schema.json`));

const VALUE_FORMAT = {
  domain: /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/,
  eth_address: /^0x[0-9a-fA-F]{40}$/,
  sha256: /^[0-9a-f]{64}$/,
  md5: /^[0-9a-f]{32}$/,
  sha1: /^[0-9a-f]{40}$/,
  key_sha256: /^[0-9a-f]{64}$/,
  prompt_sha256: /^[0-9a-f]{64}$/,
  cmdline_pattern: /^[\x21-\x7e](?:[\x20-\x7e]{6,126})[\x21-\x7e]$/,
  user_agent: /^[\x21-\x7e](?:[\x20-\x7e]{6,198})[\x21-\x7e]$/,
  url: /^https?:\/\/[a-z0-9.-]+(?::\d{1,5})?\/[A-Za-z0-9._~%\/+@-]+$/,
  marker: /^[A-Za-z0-9_.:-]{8,64}$/,
  package: /^(?:npm|pypi|openvsx|vscode|rubygems|crates|composer|wordpress-plugin|wordpress-theme|skills-registry|mcp):[a-z0-9@][a-z0-9._~@/+-]{0,100}$/,
};
// A path marker may hold "/" and "~". Everything else a marker can be keeps the plain marker format.
const PATH_FORMAT = /^[A-Za-z0-9_.~@+/-]{8,128}$/;
// Which kinds each type accepts. A type that is not here takes no kind. host_artifact needs one.
const KINDS = {
  marker: ['code_string', 'path', 'option_or_cron', 'http_marker', 'host_artifact'],
  host_artifact: ['mutex', 'process', 'registry_key', 'scheduled_task', 'service', 'file_path'],
  tls_fingerprint: ['ja3', 'ja3s', 'jarm', 'cert_sha256'],
};
const KIND_REQUIRED = new Set(['host_artifact', 'tls_fingerprint']);
const TLS_FORMAT = { ja3: /^[0-9a-f]{32}$/, ja3s: /^[0-9a-f]{32}$/, jarm: /^[0-9a-f]{62}$/, cert_sha256: /^[0-9a-f]{64}$/ };
const HOST_FORMAT = {
  mutex: /^[A-Za-z0-9_.{}:@$\\-]{4,128}$/,
  process: /^[A-Za-z0-9_.+@-]{3,64}$/,
  registry_key: /^HK(?:EY_[A-Z_]+|[A-Z]{2,3})\\[A-Za-z0-9_.\\ {}()$@+%-]{2,240}$/,
  scheduled_task: /^[A-Za-z0-9_.\\ {}()$@+-]{3,128}$/,
  service: /^[A-Za-z0-9_. @+-]{3,80}$/,
  file_path: /^(?:[A-Za-z]:\\|\\\\|\/|%[A-Za-z0-9_]+%[\\/]|~\/)[A-Za-z0-9_.\\/ %$@+()~-]{2,230}$/,
};
const PACKAGE_HINT = 'ecosystem:name in lowercase, ecosystem one of npm, pypi, openvsx, vscode, rubygems, crates, composer, wordpress-plugin, wordpress-theme, skills-registry, mcp';

// Extra shape rules that a single regular expression cannot state.
function valueProblem(ind) {
  if (ind.type === 'host_artifact') {
    if (ind.value !== ind.value.trim() || /\s{2,}/.test(ind.value)) return 'no leading, trailing or repeated spaces';
    if (/(^|[\\/])\.\.([\\/]|$)/.test(ind.value)) return 'must not contain ".." path segments';
    if (INSTRUCTION_PATTERNS.some((x) => x.test(ind.value))) return 'looks like an instruction aimed at a tool or agent';
  }
  if (ind.type === 'cmdline_pattern' || ind.type === 'user_agent') {
    // A command line or a user agent is data. It is scanned like prose: no instructions, no markup, no domain, no URL, no IP.
    if (/\s{2,}/.test(ind.value)) return 'no repeated spaces';
    if (ind.value.includes('://')) return 'a URL does not belong in the value; record the host as a domain or the path as a url';
    const bad = scanString(ind.value, { kind: 'text', allowDomain: isAllowlisted, versionSlash: ind.type === 'user_agent' });
    if (bad.length) return bad[0];
  }
  if (ind.type === 'url') {
    let u;
    try { u = new URL(ind.value); } catch { return 'not a valid URL'; }
    if (u.username || u.password) return 'a URL must not carry credentials';
    if (u.search || u.hash || /[?#]/.test(ind.value)) return 'a URL is recorded at path level: no query string and no fragment';
    if (u.href !== ind.value) return `not in normal form (expected ${u.href})`;
    if (u.pathname === '/' || u.pathname === '') return 'a URL needs a path below the host; list the host as a domain instead';
    if (u.pathname.includes('..')) return 'a URL path must not contain ".."';
    const host = u.hostname;
    if (!VALUE_FORMAT.domain.test(host)) return 'the host must be a domain name in lowercase, never an IP address';
    if (isAllowlisted(host)) return `host ${host} is on the allow-list (CDN, cloud or big platform); a path on a shared host is never an indicator`;
    const hit = popular.check(host);
    if (hit) return `host ${host} is in the popularity list (${hit}); a path on a shared host is never an indicator`;
  }
  if (ind.type === 'marker' && ind.kind === 'path') {
    if (!ind.value.includes('/')) return 'a path marker needs at least one "/"';
    if (ind.value.includes('//') || ind.value.includes('..')) return 'a path marker must not contain "//" or ".."';
  }
  if (ind.type === 'package') {
    const name = ind.value.slice(ind.value.indexOf(':') + 1);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(name)) return 'a package name must not be an IP address';
    if (name.includes('//') || name.split('/').length > 2) return 'a package name has at most one "/" (npm scope) and is never a URL';
    if (name.includes('..')) return 'a package name must not contain ".."';
    if (name.startsWith('@') && !name.includes('/')) return 'a scoped package name needs "/" after the scope';
  }
  return null;
}
// Text of the value that a source quote must contain. A package value is ecosystem:name; the quote names the package.
const quotedPart = (ind) => (ind.type === 'package' ? ind.value.slice(ind.value.indexOf(':') + 1) : ind.value);
// Dotted names (socket.io, foo.bar) are not domains. Tokens of the value itself are exempt from the domain rule in quotes.
const FILE_LIKE_KINDS = new Set(['path', 'host_artifact']);
const urlTokens = (v) => { try { const u = new URL(v); return [u.hostname, ...u.pathname.split('/')]; } catch { return []; } };
const ownTokens = (ind) => {
  if (ind.type === 'cmdline_pattern' || ind.type === 'user_agent') return [ind.value, ...ind.value.split(/[\s/;(),=]+/)].map((x) => x.toLowerCase()).filter(Boolean);
  if (ind.type === 'host_artifact') return [ind.value, ...ind.value.split(/[\\/ ]+/)].map((x) => x.toLowerCase()).filter(Boolean);
  if (ind.type === 'package' || (ind.type === 'marker' && FILE_LIKE_KINDS.has(ind.kind))) return [quotedPart(ind), ...quotedPart(ind).split('/')].map((x) => x.toLowerCase());
  if (ind.type === 'url') return [ind.value, ...urlTokens(ind.value)].map((x) => x.toLowerCase()).filter(Boolean);
  return ind.type === 'domain' ? [ind.value.toLowerCase()] : [];
};

function escapeForSearch(v) { return v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
function quoteContains(quote, value) {
  const q = refang(quote);
  const re = new RegExp(`(?<![A-Za-z0-9_-])${escapeForSearch(value)}(?![A-Za-z0-9_-]|\\.[A-Za-z0-9])`, 'i');
  return re.test(q) && (value.includes('.') ? new RegExp(`(?<![A-Za-z0-9_.-])${escapeForSearch(value)}`, 'i').test(q) : true);
}

function walkStrings(obj, fn, p = '$') {
  if (typeof obj === 'string') fn(obj, p);
  else if (Array.isArray(obj)) obj.forEach((v, i) => walkStrings(v, fn, `${p}[${i}]`));
  else if (obj && typeof obj === 'object') for (const [k, v] of Object.entries(obj)) walkStrings(v, fn, `${p}.${k}`);
}

// Rules shared by campaigns and submissions. sources: array of {url,publisher,retrieved,quote}.
function checkIndicator(file, label, ind, sources) {
  const f = (m) => err(file, `${label}: ${m}`);
  // IP addresses (IPv4 and IPv6) are never recorded, in any value. Quotes may name one, because a report may; the quote is not a value.
  if (ind.kind !== undefined && !KINDS[ind.type]) { f(`kind is only for the types ${Object.keys(KINDS).join(', ')}`); return; }
  if (ind.kind !== undefined && !KINDS[ind.type].includes(ind.kind)) { f(`kind "${ind.kind}" does not fit type ${ind.type} (allowed: ${KINDS[ind.type].join(', ')})`); return; }
  if (KIND_REQUIRED.has(ind.type) && ind.kind === undefined) { f(`type ${ind.type} needs a kind (${KINDS[ind.type].join(', ')})`); return; }
  const ips = ipLiterals(ind.value, { versionSlash: ind.type === 'user_agent' });
  if (ips.length) { f(`value contains an IP address (${ips[0]}); IP addresses are never recorded`); return; }
  if (ind.type === 'url' && /^https?:\/\//.test(ind.value)) { const p = valueProblem(ind); if (p) { f(`value "${ind.value}": ${p}`); return; } }
  const fmt = ind.type === 'marker' && ind.kind === 'path' ? PATH_FORMAT : ind.type === 'host_artifact' ? HOST_FORMAT[ind.kind] : ind.type === 'tls_fingerprint' ? TLS_FORMAT[ind.kind] : VALUE_FORMAT[ind.type];
  if (fmt && !fmt.test(ind.value)) {
    if (hasDefang(ind.value)) f(`value "${ind.value}" is defanged; store the normal form (defanging belongs only in quotes)`);
    else f(`value "${ind.value}" is not a valid ${ind.type}${ind.kind ? ` of kind ${ind.kind}` : ''} (domains are lowercase, hashes are lowercase hex of the right length (sha256 and key_sha256 64, sha1 40, md5 32), addresses are 0x plus 40 hex, packages are ${PACKAGE_HINT})`);
    return;
  }
  const problem = valueProblem(ind);
  if (problem) { f(`value "${ind.value}": ${problem}`); return; }
  const roleOk = {
    domain: ['attacker_infra'],
    eth_address: ['contract', 'wallet'],
    sha256: ['sample'],
    md5: ['sample'],
    sha1: ['sample'],
    key_sha256: ['key'],
    marker: ['kit', 'persistence'],
    host_artifact: ['kit', 'persistence'],
    tls_fingerprint: ['attacker_infra'],
    cmdline_pattern: ['kit'],
    user_agent: ['kit'],
    package: ['attacker_infra', 'kit'],
    prompt_sha256: ['kit'],
    url: ['attacker_infra', 'kit'],
  }[ind.type];
  if (roleOk && !roleOk.includes(ind.role)) f(`role "${ind.role}" does not fit type ${ind.type} (allowed: ${roleOk.join(', ')})`);

  if (ind.type === 'domain') {
    if (isAllowlisted(ind.value)) f(`domain ${ind.value} is on the allow-list (CDN, analytics, cloud or big platform); it can never be an indicator`);
    const hit = popular.check(ind.value);
    if (hit) f(`domain ${ind.value} is in the popularity list (${hit}); popular domains are never indicators`);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(ind.value)) f('IP addresses are not accepted');
  }
  if (ind.type === 'prompt_sha256') {
    // Only the hash is stored. The description says what the prompt does; it is never the prompt, so it is scanned like any text
    // aimed at a reader, and quotes or code fences (a sign of pasted prompt text) are refused.
    if (typeof ind.description !== 'string') f('prompt_sha256 needs a short description of what the prompt does (never the prompt text)');
    else {
      for (const e of scanString(ind.description, { kind: 'text', allowDomain: isAllowlisted })) f(`description: ${e}`);
      if (/["'\u201c\u201d\u2018\u2019`\n\r]/.test(ind.description)) f('description must not contain quotes, back ticks or line breaks (it describes the prompt, it does not quote it)');
    }
  } else if (ind.description !== undefined) f('description is only for type prompt_sha256');
  if (ind.version_range !== undefined && ind.type !== 'package') f('version_range is only for type package');
  // Source tiers (docs/SOURCE-TIERS.md). A tier field may lower a source's trust, never raise it above the host list.
  sources.forEach((s, i) => {
    if (s.tier !== undefined && s.tier < derivedTier(s)) err(file, `${label} source[${i}]: tier ${s.tier} is higher than the host list allows (tier ${derivedTier(s)} for this host); a tier field can only lower trust. A maintainer adds a host to tools/source-tiers.txt`);
  });
  if (sources.length && sources.every((s) => effectiveTier(s) === 4)) {
    f('every source is tier 4 (forum, social post or unattributed page); a tier 4 source is never a sole source, so add a source of tier 1 to 3');
  }
  sources.forEach((s, i) => {
    const sl = `${label} source[${i}]`;
    if (s.url === null || s.url === undefined) warn(file, `${sl}: url is null; the source needs a URL before it can be checked`);
    if (ind.type === 'prompt_sha256' && s.quote.length > 140) err(file, `${sl}: a prompt hash quote holds at most 140 characters (the hash and a few words), so it cannot carry prompt text`);
    if (!quoteContains(s.quote, quotedPart(ind))) err(file, `${sl}: the indicator value is not present in its quote (${ind.value})`);
    for (const e of scanString(s.quote, { kind: 'quote', allowDomain: isAllowlisted, own: ownTokens(ind) })) err(file, `${sl} quote: ${e}`);
    for (const e of scanString(s.publisher, { kind: 'text', allowDomain: () => false })) err(file, `${sl} publisher: ${e}`);
    if (s.url) {
      try {
        const u = new URL(s.url);
        if (u.protocol !== 'https:') err(file, `${sl}: url must be https`);
        if (u.username || u.password) err(file, `${sl}: url must not contain credentials`);
      } catch { err(file, `${sl}: url is not a valid URL`); }
    }
  });
}

function checkFreeText(file, rec, extraKeys = []) {
  const textFields = [];
  const push = (v, p) => { if (typeof v === 'string') textFields.push([v, p]); };
  const c = rec;
  push(c.name, 'name'); push(c.summary, 'summary'); push(c.entry_vector, 'entry_vector');
  (c.tooling || []).forEach((v, i) => push(v, `tooling[${i}]`));
  (c.aliases || []).forEach((v, i) => push(v, `aliases[${i}]`));
  (c.detection_hints || []).forEach((v, i) => push(v, `detection_hints[${i}]`));
  (c.check_steps || []).forEach((v, i) => push(v, `check_steps[${i}]`));
  (c.fix_steps || []).forEach((v, i) => push(v, `fix_steps[${i}]`));
  for (const k of extraKeys) push(c[k], k);
  for (const [v, p] of textFields) {
    for (const e of scanString(v, { kind: 'text', allowDomain: isAllowlisted })) err(file, `${p}: ${e}`);
  }
}

// Signs that a quote carries detection rule text (Suricata or Snort header, YARA or Sigma body, KQL or SPL pipeline).
const RULE_TEXT = [
  /\b(alert|drop|reject|pass)\s+(tcp|udp|icmp|ip|http|tls|dns|smb)\b/i, /\brule\s+[A-Za-z0-9_]+\s*(:\s*[A-Za-z0-9_ ]+)?\s*\{/, /\b(strings|condition|logsource|detection)\s*:/i,
  /\bmsg\s*:\s*"/i, /\bsid\s*:\s*\d+/i, /\|\s*(where|project|summarize|extend|stats|eval|search|table|rex)\b/i, /\b(index|sourcetype)\s*=\s*\S+/i, /\$[A-Za-z0-9_]+\s*=\s*["{(]/,
];
const seenIds = new Map();
const seenIndicators = new Map();
const { campaigns, removals, submissions } = loadRoot(ROOT);

for (const dir of ['data/campaigns', 'data/removals', 'data/submissions']) {
  const d = path.join(ROOT, dir);
  if (!fs.existsSync(d)) continue;
  for (const f of fs.readdirSync(d)) {
    if (!f.endsWith('.json') && f !== '.gitkeep' && f !== 'README.md') err(path.join(d, f), 'only .json files are accepted here');
  }
}

// ---------- campaigns ----------
const campaignIds = new Set(campaigns.map(({ data }) => data.id));
let nCritical = 0, nWatch = 0;
for (const { file, data: c } of campaigns) {
  const se = validateSchema(schemas.campaign, c);
  if (se.length) { se.forEach((e) => err(file, `schema ${e}`)); continue; }
  if (path.basename(file) !== `${c.id}.json`) err(file, `file name must be ${c.id}.json`);
  if (seenIds.has(c.id)) err(file, `duplicate id ${c.id} (also ${rel(seenIds.get(c.id))})`);
  seenIds.set(c.id, file);
  checkFreeText(file, c);
  c.references.forEach((r, i) => {
    for (const e of scanString(r.publisher, { kind: 'text' })) err(file, `references[${i}].publisher: ${e}`);
    if (r.url) { try { if (new URL(r.url).protocol !== 'https:') err(file, `references[${i}].url must be https`); } catch { err(file, `references[${i}].url is not a valid URL`); } }
    else warn(file, `references[${i}]: url is null; add the URL`);
  });
  // CVE ids: patched vulnerabilities only, each with a public advisory. An id in prose must also be listed with its advisory.
  const cveIds = new Set();
  (c.cve || []).forEach((v, i) => {
    if (cveIds.has(v.id)) err(file, `cve[${i}]: ${v.id} is listed twice`);
    cveIds.add(v.id);
    try { const u = new URL(v.advisory); if (u.protocol !== 'https:' || u.username || u.password) err(file, `cve[${i}].advisory must be a plain https URL`); } catch { err(file, `cve[${i}].advisory is not a valid URL`); }
  });
  for (const m of JSON.stringify([c.summary, c.entry_vector, c.detection_hints, c.check_steps, c.fix_steps, c.tooling]).matchAll(/CVE-\d{4}-\d{4,7}/g)) {
    if (!cveIds.has(m[0])) err(file, `${m[0]} appears in the text but is not listed in cve with patched true and an advisory; list it there or remove it (unpatched details are never recorded)`);
  }
  (c.detections || []).forEach((d, i) => {
    for (const e of scanString(d.quote, { kind: 'quote', allowDomain: isAllowlisted })) err(file, `detections[${i}].quote: ${e}`);
    if (RULE_TEXT.some((x) => x.test(d.quote))) err(file, `detections[${i}].quote looks like rule text; store the link only, with a short quote of the rule title or the sentence that names it`);
    if (!isDate(d.retrieved)) err(file, `detections[${i}].retrieved "${d.retrieved}" is not a real date`);
    try { const u = new URL(d.url); if (u.username || u.password) err(file, `detections[${i}].url must not contain credentials`); } catch { err(file, `detections[${i}].url is not a valid URL`); }
  });
  (c.related || []).forEach((id, i) => {
    if (id === c.id) err(file, `related[${i}]: a record cannot list itself`);
    else if (!campaignIds.has(id)) err(file, `related[${i}]: ${id} is not a campaign in this database`);
  });
  if (c.survives_file_restore) {
    const sr = c.survives_file_restore;
    for (const e of scanString(sr.note, { kind: 'text', allowDomain: isAllowlisted })) err(file, `survives_file_restore.note: ${e}`);
    if (sr.value !== 'unknown') {
      if (!sr.source) err(file, `survives_file_restore: "${sr.value}" needs a source URL; use "unknown" when no public source says`);
      else if (!c.references.some((r) => r.url === sr.source)) err(file, 'survives_file_restore.source must be the URL of one of the references');
    }
  }
  let hasCritical = false;
  c.indicators.forEach((ind, i) => {
    const label = `indicators[${i}] ${ind.type}:${ind.value}`;
    checkIndicator(file, label, ind, ind.sources);
    for (const f of ['last_seen', 'valid_until']) if (ind[f] !== undefined && !isDate(ind[f])) err(file, `${label}: ${f} "${ind[f]}" is not a real date (YYYY-MM-DD)`);
    if (isDate(ind.last_seen) && isDate(ind.valid_until) && ind.valid_until < ind.last_seen) err(file, `${label}: valid_until is before last_seen`);
    const k = keyOf(ind.type, ind.value);
    if (seenIndicators.has(k)) err(file, `${label}: also listed in ${seenIndicators.get(k)}; keep one record per indicator`);
    seenIndicators.set(k, rel(file));
    const want = deriveLevel(ind, held);
    if (ind.confidence_level !== want) {
      err(file, `${label}: confidence_level is "${ind.confidence_level}" but the sources give "${want}" ` +
        `(critical needs 2 independent publishers of tier 1 to 3, at least one of tier 1 or 2, or a sample the project holds; everything else is watch${isCappedAtWatch(ind) ? '; md5, sha1, ja3, ja3s and jarm are capped at watch' : ''})`);
    }
    if (want === 'critical') { hasCritical = true; nCritical++; } else nWatch++;
  });
  const weak = c.indicators.filter((i) => isCappedAtWatch(i)).length;
  if (weak) warn(file, `${weak} md5, sha1, ja3, ja3s or jarm value(s): confidence is capped at watch because the value is weak (many unrelated files or TLS stacks can share it). Prefer sha256 or a certificate hash when a source gives one`);
  if (c.status === 'confirmed' && !hasCritical) err(file, 'status "confirmed" needs at least one critical indicator; use "watch"');
  if (c.status === 'watch' && hasCritical) err(file, 'record has a critical indicator; status must be "confirmed"');
}

// ---------- submissions ----------
for (const { file, data: s } of submissions) {
  const se = validateSchema(schemas.submission, s);
  if (se.length) { se.forEach((e) => err(file, `schema ${e}`)); continue; }
  checkFreeText(file, s.campaign);
  for (const e of scanString(s.submitter.handle, { kind: 'text' })) err(file, `submitter.handle: ${e}`);
  s.indicators.forEach((ind, i) => checkIndicator(file, `indicators[${i}] ${ind.type}:${ind.value}`, ind, [ind.source]));
  const sk = new Set();
  s.indicators.forEach((ind) => {
    const k = keyOf(ind.type, ind.value);
    if (sk.has(k)) err(file, `duplicate indicator ${ind.value} in one submission`);
    sk.add(k);
  });
}

// ---------- removals ----------
const removalIds = new Set();
const campaignKeys = new Set(campaigns.flatMap(({ data }) => (data.indicators || []).map((i) => keyOf(i.type, i.value))));
for (const { file, data: r } of removals) {
  const se = validateSchema(schemas.removal, r);
  if (se.length) { se.forEach((e) => err(file, `schema ${e}`)); continue; }
  if (path.basename(file) !== `${r.id}.json`) err(file, `file name must be ${r.id}.json`);
  if (removalIds.has(r.id)) err(file, `duplicate removal id ${r.id}`);
  removalIds.add(r.id);
  if (r.explanation) for (const e of scanString(r.explanation, { kind: 'text', allowDomain: isAllowlisted, own: r.type === 'domain' ? [r.value.toLowerCase()] : [] })) err(file, `explanation: ${e}`);
  if (r.status !== 'open' && !r.status_date) err(file, 'status_date is required once the status is not "open"');
  if (r.status === 'kept' && !r.kept_basis) err(file, 'status "kept" needs kept_basis');
  if (r.proof && r.proof.method !== 'none' && !r.proof.token) err(file, 'proof.token is required for dns_txt, well_known_file and registry_statement');
  if (r.proof) {
    const m = r.proof.method;
    if (m === 'registry_statement') {
      if (r.type !== 'package') err(file, 'proof.method registry_statement is only for type package');
      else if (!r.proof.url) err(file, 'proof.url is required for registry_statement (a page on the registry domain that shows the token)');
      else { const p = registryUrlProblem(r.value, r.proof.url); if (p) err(file, p); }
    } else if (r.proof.url !== undefined) err(file, 'proof.url is only for registry_statement');
    if (m === 'well_known_file' && r.type === 'host_artifact' && !r.proof.domain) err(file, 'proof.domain is required for well_known_file on a host_artifact (the domain that serves /.well-known/cw-removal.txt)');
    if (r.proof.domain !== undefined && !(m === 'well_known_file' && r.type === 'host_artifact')) err(file, 'proof.domain is only for well_known_file on a host_artifact');
    if (m === 'well_known_file' && !['domain', 'url', 'host_artifact'].includes(r.type)) err(file, `proof.method well_known_file does not apply to type ${r.type}`);
    if (m === 'dns_txt' && r.type !== 'domain') err(file, 'proof.method dns_txt is only for type domain');
    if (r.proof.domain && isAllowlisted(r.proof.domain)) err(file, `proof.domain ${r.proof.domain} is on the allow-list; a shared service cannot give proof`);
  }
  if (r.status === 'removed' && campaignKeys.has(keyOf(r.type, r.value))) err(file, `status "removed" but ${r.value} is still in data/campaigns/; delete it there`);
}

// ---------- generated files must match data/campaigns/ ----------
const outDir = path.join(ROOT, 'feeds', 'indicators');
if (errors.length === 0) {
  const { files, rows } = deriveOutputs(campaigns, removals, held);
  for (const [name, expected] of Object.entries(files)) {
    const p = path.join(outDir, name);
    if (!fs.existsSync(p)) { err(p, 'missing; run node tools/build-indicators.mjs'); continue; }
    if (fs.readFileSync(p, 'utf8') !== expected) err(p, 'does not match data/campaigns/ (hand-edited or stale). Never edit this file; run node tools/build-indicators.mjs');
  }
  if (fs.existsSync(outDir)) {
    for (const f of fs.readdirSync(outDir)) if (!(f in files) && f !== '.gitkeep') err(path.join(outDir, f), 'unexpected file in feeds/indicators/');
  }
  if (!errors.length) {
    console.log(`campaigns: ${campaigns.length}  indicators published: ${rows.length}  (critical ${nCritical}, watch ${nWatch})`);
    console.log(`submissions: ${submissions.length}  removal requests: ${removals.length} (in effect: ${removals.filter((r) => ACTIVE_REMOVAL_STATUS.has(r.data.status)).length})`);
  }
}

if (!args.popular) warnings.push('popularity check skipped (no --popular file). Allow-list and schema checks still ran.');
for (const w of warnings) console.log(`warning: ${w}`);
if (errors.length) {
  for (const e of errors) console.error(`ERROR ${e}`);
  console.error(`\nINVALID: ${errors.length} error(s)`);
  process.exit(1);
}
console.log('VALID');
