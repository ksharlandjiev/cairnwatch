#!/usr/bin/env node
// Finds stale values. Node 20+, no dependencies, no network. Dry run by default: it prints the list and writes nothing.
//   node tools/expire.mjs [--root <dir>] [--today YYYY-MM-DD] [--days N] [--apply] [--retire] [--out <file>]
//
// A published value is stale when
//   1. its valid_until (its own, or last_seen plus 180 days) is before today, or
//   2. it has no last_seen and no valid_until, and its newest source was read more than --days days ago (default 180).
// --apply flags each stale value through the normal removal mechanism: a request RM-NNNN with reason "expired" and status
// "suspended". A suspended request takes the value out of the generated files at once, and nothing is deleted from data/campaigns/
// or from git history. A maintainer then settles the request by hand: "kept" with kept_basis re_verified_attacker_infrastructure
// (its status_date becomes the new last_seen) or "removed" (and the value is deleted from the campaign). tools/check-removals.mjs
// leaves requests with reason "expired" alone.
// --retire (with --apply) also sets a campaign to status "retired" when every value it still lists is stale.
// --out <file> writes the list as Markdown, only when the list is not empty (the weekly workflow uses it for its issue).
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_ROOT, STALE_DAYS, addDays, isDate, keyOf, lifecycleIndex, loadRoot, parseArgs, suspendedKeys,
} from './lib/common.mjs';

const DAY = 86400000;
export const DEFAULT_DAYS = STALE_DAYS;
const daysBetween = (from, to) => Math.floor((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / DAY);
const newestRetrieved = (ind) => (ind.sources || []).map((s) => s.retrieved).filter(isDate).sort().pop() ?? null;

// Returns { stale: [{ campaign, type, value, reason, detail }], campaigns: [...] }. Pure: reads nothing but its arguments.
export function findStale({ campaigns, removals = [], today, days = DEFAULT_DAYS }) {
  const flagged = suspendedKeys(removals);
  const life = lifecycleIndex(removals);
  const stale = [];
  const perCampaign = new Map();
  for (const { data: c } of campaigns) {
    if (c.status === 'retired') continue;
    const live = (c.indicators || []).filter((i) => !flagged.has(keyOf(i.type, i.value)));
    const hits = [];
    for (const ind of live) {
      const { last_seen, valid_until } = life(ind);
      let hit = null;
      if (valid_until && valid_until < today) hit = { reason: 'past_valid_until', detail: `valid_until ${valid_until}` };
      else if (!last_seen && !valid_until) {
        const read = newestRetrieved(ind);
        if (read && daysBetween(read, today) > days) hit = { reason: 'no_last_seen', detail: `no last_seen, newest source read ${read}` };
      }
      if (hit) hits.push({ campaign: c.id, type: ind.type, value: ind.value, ...hit });
    }
    stale.push(...hits);
    perCampaign.set(c.id, { live: live.length, stale: hits.length });
  }
  const retire = [...perCampaign].filter(([, v]) => v.live > 0 && v.live === v.stale).map(([id]) => id);
  return { stale, retire };
}

const nextId = (removals) => Math.max(0, ...removals.map(({ data }) => Number(/^RM-(\d+)$/.exec(data.id ?? '')?.[1] ?? 0))) + 1;

// Writes the flags. Returns { written: [ids], skipped: [values that do not fit a removal request] }.
export function applyStale({ root, today, stale, retire = [], removals, campaigns }) {
  let n = nextId(removals);
  const written = [];
  const skipped = [];
  const dir = path.join(root, 'data', 'removals');
  for (const s of stale) {
    if (s.value.length > 128) { skipped.push(s); continue; }
    const id = `RM-${String(n++).padStart(4, '0')}`;
    const rec = {
      schema_version: 1, id, type: s.type, value: s.value, reason: 'expired',
      explanation: `Flagged by tools/expire.mjs on ${today}: ${s.detail}. A maintainer re-verifies it (kept) or removes it.`,
      requested: today, status: 'suspended', status_date: today,
    };
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, `${id}.json`), JSON.stringify(rec, null, 2) + '\n');
    written.push(id);
  }
  const retired = [];
  for (const id of retire) {
    const c = campaigns.find((x) => x.data.id === id);
    if (!c || c.data.indicators.some((i) => i.type && !stale.some((s) => s.campaign === id && s.type === i.type && s.value === i.value) && !suspendedKeys(removals).has(keyOf(i.type, i.value)))) continue;
    c.data.status = 'retired';
    fs.writeFileSync(c.file, JSON.stringify(c.data, null, 2) + '\n');
    retired.push(id);
  }
  return { written, skipped, retired };
}

export function toMarkdown({ stale, retire }, { today, days }) {
  const lines = [
    `Stale values found by tools/expire.mjs on ${today} (rule: past valid_until, or no last_seen and newest source read more than ${days} days ago). Nothing was changed.`,
    '',
    '| Campaign | Type | Value | Why |', '| --- | --- | --- | --- |',
    ...stale.map((s) => `| ${s.campaign} | ${s.type} | \`${s.value.replace(/[`|\\]/g, '')}\` | ${s.detail} |`),
    '',
    'A maintainer runs `node tools/expire.mjs --apply` to flag them (suspended removal requests, no history deleted), then re-verifies or removes each one. See docs/MAINTAINING.md.',
  ];
  if (retire.length) lines.push('', `Campaigns where every value is stale: ${retire.join(', ')} (\`--retire\` retires them).`);
  return lines.join('\n') + '\n';
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = parseArgs(process.argv.slice(2));
  const root = path.resolve(args.root && args.root !== true ? args.root : DEFAULT_ROOT);
  const today = args.today && args.today !== true ? args.today : new Date().toISOString().slice(0, 10);
  const days = args.days && args.days !== true ? Number(args.days) : DEFAULT_DAYS;
  if (!isDate(today)) { console.error('--today must be YYYY-MM-DD'); process.exit(2); }
  if (!Number.isInteger(days) || days < 1) { console.error('--days must be a whole number of days, 1 or more'); process.exit(2); }
  const { campaigns, removals } = loadRoot(root);
  const result = findStale({ campaigns, removals, today, days });
  for (const s of result.stale) console.log(`${args.apply === true ? '' : '[dry run] '}${s.campaign} ${s.type}:${s.value} (${s.detail})`);
  let tail = '';
  if (args.apply === true && result.stale.length) {
    const r = applyStale({ root, today, stale: result.stale, retire: args.retire === true ? result.retire : [], removals, campaigns });
    console.log(`flagged ${r.written.length} value(s) as ${r.written.join(', ') || 'none'}${r.retired.length ? `; retired ${r.retired.join(', ')}` : ''}`);
    for (const s of r.skipped) console.log(`not flagged (value longer than 128 characters, review by hand): ${s.campaign} ${s.type}`);
    tail = ' Next: node tools/validate.mjs, node tools/build-indicators.mjs, node tools/build-exports.mjs, then commit with git commit -s.';
  }
  if (args.out && args.out !== true && result.stale.length) fs.writeFileSync(path.resolve(String(args.out)), toMarkdown(result, { today, days }));
  console.log(`${result.stale.length} stale value(s) (days ${days})${args.apply === true ? '' : '; dry run, nothing written, pass --apply to flag them'}.${tail}`);
}
