#!/usr/bin/env node
// Outputs a rule pack for scanners: one rule per campaign and confidence level, regular-expression patterns, severity from confidence.
//   node tools/to-ruleset.mjs [--root <dir>] [--out <file>]
// Critical (2+ independent publishers, or a held sample) -> severity "critical", confidence 0.75.
// Single source -> severity "medium" (watch), confidence 0.5.
// Patterns are regular expressions escaped for both JavaScript and Python (re).
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs, loadRoot, deriveOutputs, readLines, escapeRegex, DEFAULT_ROOT, TOOLS_DIR } from './lib/common.mjs';

const args = parseArgs(process.argv.slice(2));
const ROOT = path.resolve(args.root || DEFAULT_ROOT);
const held = new Set(readLines(path.join(TOOLS_DIR, 'held-samples.txt')).map((l) => l.toLowerCase()));
const { campaigns, removals } = loadRoot(ROOT);
const { rows } = deriveOutputs(campaigns, removals, held);

const byCampaign = new Map();
// A package is matched by name in a lock file or manifest, not by a text pattern in page content: it is left out of the
// rule pack and listed in packages.txt. A prompt hash cannot appear in content either.
const NOT_PATTERNS = new Set(['package', 'prompt_sha256']);
for (const r of rows) {
  if (NOT_PATTERNS.has(r.type)) continue;
  if (!byCampaign.has(r.campaign)) byCampaign.set(r.campaign, { critical: [], watch: [] });
  byCampaign.get(r.campaign)[r.confidence_level].push(r);
}

const rules = [];
for (const { data: c } of campaigns) {
  const g = byCampaign.get(c.id);
  if (!g) continue;
  const seq = c.id.replace('CW-C-', '');
  for (const [level, severity, prefix, confidence, title] of [
    ['critical', 'critical', 'CW-IOC', 0.75, `Campaign ${c.id} indicator present`],
    ['watch', 'medium', 'CW-WATCH', 0.5, `Possible campaign ${c.id} indicator (single source)`],
  ]) {
    const list = g[level];
    if (!list.length) continue;
    const patterns = [...new Set(list.map((r) => escapeRegex(r.type === 'marker' ? r.value : r.value)))].sort();
    const reports = [...new Set(list.flatMap((r) => r.sources.map((s) => s.publisher)))].sort();
    rules.push({
      applies_to: ['*'],
      match: 'any',
      campaign: c.id,
      reports,
      id: `${prefix}-${seq}`,
      title,
      severity,
      patterns,
      confidence,
    });
  }
}
rules.sort((a, b) => a.id.localeCompare(b.id));

const latest = campaigns.flatMap(({ data }) => (data.indicators || []).flatMap((i) => i.sources.map((s) => s.retrieved))).sort().pop() || '0000-00-00';
const pack = { ruleset_version: `${latest.replace(/-/g, '.')}-cw`, rules };
const text = JSON.stringify(pack, null, 1) + '\n';
if (args.out && args.out !== true) fs.writeFileSync(path.resolve(String(args.out)), text);
else process.stdout.write(text);
