#!/usr/bin/env node
// Prints a quality report per campaign. Read-only, no network, Node 20+, no dependencies.
//   node tools/quality-report.mjs [--root <dir>] [--today YYYY-MM-DD] [--near N] [--json]
// For each campaign: values by best source tier (tier 1 to 4, see docs/SOURCE-TIERS.md), values with a single source,
// values past or within N days (default 30) of valid_until, and whether the campaign has check steps and fix steps.
// Retired campaigns are listed but not counted in the totals. The exit code is always 0: this is a report, not a gate.
import path from 'node:path';
import {
  DEFAULT_ROOT, addDays, effectiveTier, isDate, keyOf, lifecycleIndex, loadRoot, parseArgs, suspendedKeys,
} from './lib/common.mjs';

export const NEAR_DAYS = 30;

export function buildReport({ campaigns, removals = [], today, near = NEAR_DAYS }) {
  const flagged = suspendedKeys(removals);
  const life = lifecycleIndex(removals);
  const horizon = addDays(today, near);
  const rows = [];
  for (const { data: c } of campaigns) {
    const row = {
      id: c.id, name: c.name, status: c.status,
      values: 0, tiers: { 1: 0, 2: 0, 3: 0, 4: 0 }, single_source: 0, past_expiry: 0, near_expiry: 0, flagged: 0,
      has_check_step: (c.check_steps || []).length > 0, has_respond_step: (c.fix_steps || []).length > 0,
    };
    for (const ind of c.indicators || []) {
      if (flagged.has(keyOf(ind.type, ind.value))) { row.flagged++; continue; }
      row.values++;
      const sources = ind.sources || [];
      row.tiers[Math.min(4, ...sources.map((s) => effectiveTier(s)))]++;
      if (sources.length <= 1) row.single_source++;
      const { valid_until } = life(ind);
      if (valid_until && isDate(valid_until)) {
        if (valid_until < today) row.past_expiry++;
        else if (valid_until <= horizon) row.near_expiry++;
      }
    }
    rows.push(row);
  }
  const live = rows.filter((r) => r.status !== 'retired');
  const sum = (k) => live.reduce((a, r) => a + r[k], 0);
  const totals = {
    campaigns: live.length, values: sum('values'), single_source: sum('single_source'), past_expiry: sum('past_expiry'), near_expiry: sum('near_expiry'),
    tiers: Object.fromEntries([1, 2, 3, 4].map((t) => [t, live.reduce((a, r) => a + r.tiers[t], 0)])),
    without_check_step: live.filter((r) => !r.has_check_step).length, without_respond_step: live.filter((r) => !r.has_respond_step).length,
  };
  return { today, near_days: near, campaigns: rows, totals };
}

export function toText(rep) {
  const pad = (s, n) => String(s).padEnd(n);
  const head = ['campaign', 'status', 'values', 'T1', 'T2', 'T3', 'T4', 'single', 'expired', 'near', 'check', 'respond'];
  const w = [10, 10, 6, 4, 4, 4, 4, 6, 7, 5, 5, 7];
  const line = (cells) => cells.map((c, i) => pad(c, w[i])).join(' ').trimEnd();
  const out = [`Cairnwatch quality report, ${rep.today} (near expiry means within ${rep.near_days} days of valid_until)`, '', line(head)];
  for (const r of rep.campaigns) {
    out.push(line([r.id, r.status, r.values, r.tiers[1], r.tiers[2], r.tiers[3], r.tiers[4], r.single_source, r.past_expiry, r.near_expiry, r.has_check_step ? 'yes' : 'NO', r.has_respond_step ? 'yes' : 'NO']));
  }
  const t = rep.totals;
  out.push('', `Totals (campaigns that are not retired): ${t.campaigns} campaigns, ${t.values} values; tier 1: ${t.tiers[1]}, tier 2: ${t.tiers[2]}, tier 3: ${t.tiers[3]}, tier 4: ${t.tiers[4]}.`,
    `Single-source values: ${t.single_source}. Past valid_until: ${t.past_expiry}. Near expiry: ${t.near_expiry}. Campaigns without a check step: ${t.without_check_step}; without a respond step: ${t.without_respond_step}.`,
    'The tier columns count each value once, by its best source. A value with no valid_until is not counted as near expiry.');
  return out.join('\n') + '\n';
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = parseArgs(process.argv.slice(2));
  const root = path.resolve(args.root && args.root !== true ? args.root : DEFAULT_ROOT);
  const today = args.today && args.today !== true ? args.today : new Date().toISOString().slice(0, 10);
  const near = args.near && args.near !== true ? Number(args.near) : NEAR_DAYS;
  if (!isDate(today)) { console.error('--today must be YYYY-MM-DD'); process.exit(2); }
  if (!Number.isInteger(near) || near < 0) { console.error('--near must be a whole number of days'); process.exit(2); }
  const { campaigns, removals } = loadRoot(root);
  const rep = buildReport({ campaigns, removals, today, near });
  process.stdout.write(args.json === true ? JSON.stringify(rep, null, 2) + '\n' : toText(rep));
}
