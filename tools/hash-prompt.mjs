#!/usr/bin/env node
// Prints the prompt_sha256 value for a prompt read from standard input. Nothing is written to disk and the prompt is not echoed.
//   node tools/hash-prompt.mjs < prompt.txt
// The normalisation is in tools/lib/common.mjs (normalisePrompt). Put only the printed hash in a record, never the prompt.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { normalisePrompt } from './lib/common.mjs';

const text = fs.readFileSync(0, 'utf8');
if (!text.trim()) { console.error('no prompt on standard input'); process.exit(1); }
console.log(crypto.createHash('sha256').update(normalisePrompt(text), 'utf8').digest('hex'));
