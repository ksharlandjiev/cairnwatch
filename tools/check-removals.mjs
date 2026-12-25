#!/usr/bin/env node
// Automatic removal checker. Run it by hand or from a scheduler OUTSIDE CI: it makes network calls, and CI makes none.
//   node tools/check-removals.mjs [--root <dir>] [--apply] [--today YYYY-MM-DD] [--popular <file>] [--allowlist <file>]
// Default is a dry run: it prints what it would do and writes nothing. --apply writes the resolutions.
// The rules are in CONTRIBUTING.md, section "Removal and corrections". For each request with status open or suspended:
//   1. Value on the allow-list (or in the popularity list, when given): status removed.
//   2. Proof found (domain, url, host artifact or package, see below): status removed.
//   3. 7 days or more old, no proof, two or more independent publishers list the value, and every lookup gave a clear
//      answer: status kept, kept_basis two_independent_publishers_and_no_ownership_proof.
//   4. 14 days or more old and nothing settled it: status removed (silence; the safe default is not to list).
// A request with reason "expired" (written by tools/expire.mjs) is skipped: a maintainer settles it by hand.
// "removed" also deletes the value from data/campaigns/, because the validator requires it.
// The only network access is the proof lookup named in its own request: for a domain one DNS TXT query and one HTTPS GET of
// /.well-known/cw-removal.txt (no redirects, 4 KB at most, never executed); for a url the same GET on the host of the URL; for a
// host artifact the same GET on proof.domain; for a package one HTTPS GET of proof.url, which must be a page on the registry's own
// host (tools/registry-hosts.txt) that shows the token and names the package (no redirects, 256 KB at most). No proof method exists for an IP address. A request is looked up only when its value is
// currently listed, so a request cannot make this tool contact an arbitrary host. No indicator is ever visited for any other reason.
// shortcut: no check for a listed domain whose DNS points at a private address; the GET sends no secrets. Add one if the tool
// ever runs somewhere with internal services reachable.
// Node 20+, no dependencies.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_ROOT, TOOLS_DIR, deriveLevel, independentPublisherCount, keyOf, listJson, parseArgs, readJson, readLines, registryHosts,
  registryUrlProblem, splitPackage,
} from './lib/common.mjs';
import { makeAllowlist, makePopular } from './lib/rules.mjs';

export const SILENCE_DAYS = 14;
export const RESOLUTION_DAYS = 7;
const DAY = 86400000;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
const TOKEN = /^[A-Za-z0-9]{16,64}$/;
const NO_ANSWER = new Set(['ENOTFOUND', 'ENODATA', 'NXDOMAIN']);

export const daysBetween = (from, to) => Math.floor((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / DAY);

const REGISTRY_BODY_BYTES = 262144;
const escapeRe = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// The domain that is asked for a proof of a request, by type. Never anything but the host named in the request itself.
function proofDomain(req) {
  if (req.type === 'domain') return req.value;
  if (req.type === 'url') { try { return new URL(req.value).hostname.toLowerCase(); } catch { return null; } }
  if (req.type === 'host_artifact') return req.proof?.method === 'well_known_file' ? req.proof.domain ?? null : null;
  return null;
}

// Result: { found, conclusive }. conclusive is false when a lookup failed for a reason other than "no such record".
// domain: DNS TXT, then the well-known file. url and host_artifact: the well-known file only (there is no DNS proof for a path
// or a host artifact). package: a registry statement. There is no proof method for any other type, and never one for an IP address.
export async function lookupProof(req, { resolveTxt, fetchText }, hosts = registryHosts()) {
  const token = req.proof?.token;
  const out = { found: false, conclusive: true, via: null };
  if (!token || !TOKEN.test(token)) return { ...out, skipped: true };
  if (req.type === 'package') {
    if (req.proof.method !== 'registry_statement' || !req.proof.url || registryUrlProblem(req.value, req.proof.url, hosts)) return { ...out, skipped: true };
    const { name } = splitPackage(req.value);
    try {
      const res = await fetchText(req.proof.url, { maxBytes: REGISTRY_BODY_BYTES });
      const body = String(res.body);
      if (res.status === 200 && new RegExp(`(?<![A-Za-z0-9])${escapeRe(token)}(?![A-Za-z0-9])`).test(body) && body.toLowerCase().includes(name)) return { ...out, found: true, via: 'registry_statement' };
    } catch (e) {
      if (!NO_ANSWER.has(e?.code ?? e?.cause?.code)) out.conclusive = false;
    }
    return out;
  }
  const domain = proofDomain(req);
  if (!domain || !DOMAIN.test(domain) || !['domain', 'url', 'host_artifact'].includes(req.type)) return { ...out, skipped: true };
  if (req.type === 'domain') {
    try {
      const records = await resolveTxt(domain);
      if (records.some((r) => (Array.isArray(r) ? r.join('') : String(r)).trim() === `cw-removal=${token}`)) return { ...out, found: true, via: 'dns_txt' };
    } catch (e) {
      if (!NO_ANSWER.has(e?.code)) out.conclusive = false;
    }
  }
  try {
    const res = await fetchText(`https://${domain}/.well-known/cw-removal.txt`);
    if (res.status === 200 && String(res.body).split(/\r?\n/).some((l) => l.trim() === token)) return { ...out, found: true, via: 'well_known_file' };
  } catch (e) {
    if (!NO_ANSWER.has(e?.code ?? e?.cause?.code)) out.conclusive = false; // refused, timeout or TLS error: do not treat as "no proof" for a keep
  }
  return out;
}

// Decide one request. Pure apart from the injected lookups. Returns { action: 'none'|'removed'|'kept', note, ... }.
export async function decide(req, ctx) {
  const { today, listed, isAllowlisted, popular, indicator, deps } = ctx;
  const age = daysBetween(req.requested, today);
  if (req.type === 'domain') {
    if (isAllowlisted(req.value)) return { action: 'removed', note: 'on the allow-list' };
    if (popular.enabled && popular.check(req.value)) return { action: 'removed', note: 'in the popularity list' };
  }
  let proof = { found: false, conclusive: true, skipped: true };
  if (listed) proof = await lookupProof(req, deps);
  if (proof.found) return { action: 'removed', note: `ownership proof found (${proof.via})` };
  if (listed && age >= RESOLUTION_DAYS && proof.conclusive && indicator && independentPublisherCount(indicator.sources || []) >= 2) {
    return { action: 'kept', kept_basis: 'two_independent_publishers_and_no_ownership_proof', note: 'no proof, two independent publishers' };
  }
  if (age >= SILENCE_DAYS) return { action: 'removed', note: `no resolution in ${SILENCE_DAYS} days (silence)` };
  return { action: 'none', note: `waiting (${age} days old${proof.conclusive ? '' : ', a lookup was inconclusive'})` };
}

function removeFromCampaigns(root, req, held, { campaigns, write }) {
  const k = keyOf(req.type, req.value);
  for (const c of campaigns) {
    const before = c.data.indicators.length;
    c.data.indicators = c.data.indicators.filter((i) => keyOf(i.type, i.value) !== k);
    if (c.data.indicators.length === before) continue;
    const hasCritical = c.data.indicators.some((i) => deriveLevel(i, held) === 'critical');
    if (c.data.status === 'confirmed' && !hasCritical) c.data.status = 'watch';
    if (write) fs.writeFileSync(c.file, JSON.stringify(c.data, null, 2) + '\n');
    return path.relative(root, c.file);
  }
  return null;
}

export async function checkRemovals({ root, today, apply = false, deps, allowlistFile, popularLines = [], heldFile, log = () => {} }) {
  const isAllowlisted = makeAllowlist(readLines(allowlistFile ?? path.join(TOOLS_DIR, 'allowlist.txt')));
  const popular = makePopular(popularLines);
  const held = new Set(readLines(heldFile ?? path.join(TOOLS_DIR, 'held-samples.txt')).map((l) => l.toLowerCase()));
  const campaigns = listJson(path.join(root, 'data', 'campaigns')).map((file) => ({ file, data: readJson(file) }));
  const byKey = new Map();
  for (const c of campaigns) for (const i of c.data.indicators || []) byKey.set(keyOf(i.type, i.value), i);
  const results = [];
  for (const file of listJson(path.join(root, 'data', 'removals'))) {
    const req = readJson(file);
    if (!['open', 'suspended'].includes(req.status)) continue;
    if (req.reason === 'expired') continue; // flagged by tools/expire.mjs: a maintainer settles it by hand (kept after re-verifying, or removed)
    if (!req.id || !req.type || typeof req.value !== 'string' || !DATE.test(req.requested ?? '')) { results.push({ id: req.id ?? file, action: 'none', note: 'invalid request, skipped (the validator names the error)' }); continue; }
    const indicator = byKey.get(keyOf(req.type, req.value));
    const d = await decide(req, { today, listed: Boolean(indicator), isAllowlisted, popular, indicator, deps });
    const res = { id: req.id, value: req.value, ...d };
    if (d.action !== 'none') {
      req.status = d.action;
      req.status_date = today;
      if (d.action === 'kept') req.kept_basis = d.kept_basis;
      let edited = null;
      if (d.action === 'removed') edited = removeFromCampaigns(root, req, held, { campaigns, write: apply });
      if (edited) res.campaign_file = edited;
      if (apply) fs.writeFileSync(file, JSON.stringify(req, null, 2) + '\n');
    }
    results.push(res);
    log(`${apply ? '' : '[dry run] '}${res.id} ${res.value}: ${res.action} (${res.note})${res.campaign_file ? `; value deleted from ${res.campaign_file}` : ''}`);
  }
  return results;
}

// Real lookups. Redirects are not followed and the body is capped, so a listed host cannot send the tool elsewhere or feed it a download.
export async function realFetchText(url, { maxBytes = 4096 } = {}) {
  const res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(10000), headers: { 'user-agent': 'cairnwatch-removal-checker' } });
  let body = '';
  if (res.status === 200 && res.body) {
    const reader = res.body.getReader();
    let size = 0;
    const chunks = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value); size += value.length;
      if (size >= maxBytes) { await reader.cancel(); break; }
    }
    body = Buffer.concat(chunks).subarray(0, maxBytes).toString('utf8');
  } else if (res.body) await res.body.cancel();
  return { status: res.status, body };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = parseArgs(process.argv.slice(2));
  const root = path.resolve(args.root && args.root !== true ? args.root : DEFAULT_ROOT);
  const today = args.today && args.today !== true ? args.today : new Date().toISOString().slice(0, 10);
  if (!DATE.test(today)) { console.error('--today must be YYYY-MM-DD'); process.exit(2); }
  const { resolveTxt } = await import('node:dns/promises');
  const results = await checkRemovals({
    root, today, apply: args.apply === true,
    allowlistFile: args.allowlist && args.allowlist !== true ? path.resolve(args.allowlist) : undefined,
    popularLines: args.popular && args.popular !== true ? readLines(path.resolve(args.popular)) : [],
    deps: { resolveTxt, fetchText: realFetchText }, log: console.log,
  });
  const changed = results.filter((r) => r.action !== 'none').length;
  console.log(`${results.length} open or suspended request(s), ${changed} resolved${args.apply === true ? '' : ' (dry run; nothing written, pass --apply to write)'}.`);
  if (changed && args.apply === true) console.log('Next: node tools/validate.mjs, node tools/build-indicators.mjs, node tools/build-exports.mjs, then commit with git commit -s.');
}
