#!/usr/bin/env node
// Generates feeds/indicators/ from data/campaigns/. Never edit those files by hand; validate.mjs rejects edits.
//   node tools/build-indicators.mjs [--root <dir>] [--held <file>]
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs, loadRoot, deriveOutputs, readLines, DEFAULT_ROOT, TOOLS_DIR } from './lib/common.mjs';

const args = parseArgs(process.argv.slice(2));
const ROOT = path.resolve(args.root || DEFAULT_ROOT);
const heldFile = args.held ? path.resolve(String(args.held)) : path.join(TOOLS_DIR, 'held-samples.txt');
const held = new Set(readLines(heldFile).map((l) => l.toLowerCase()));
const { campaigns, removals } = loadRoot(ROOT);
const { files, rows } = deriveOutputs(campaigns, removals, held);
const out = path.join(ROOT, 'feeds', 'indicators');
fs.mkdirSync(out, { recursive: true });
for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(out, name), content);
console.log(`wrote ${Object.keys(files).length} files to ${path.relative(process.cwd(), out) || out} (${rows.length} indicators)`);
