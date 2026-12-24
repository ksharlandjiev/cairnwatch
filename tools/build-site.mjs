#!/usr/bin/env node
// Builds the static website (GitHub Pages) from campaigns/: an overview, one page per campaign, one page per indicator.
// Output goes to _site/ (not committed). Node 20+, no dependencies. Every value is HTML-escaped: it is data.
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_ROOT, listJson, parseArgs, readJson } from './lib/common.mjs';

const args = parseArgs(process.argv.slice(2));
const ROOT = path.resolve(args.root ?? DEFAULT_ROOT);
const OUT = path.resolve(args.out ?? path.join(ROOT, '_site'));
const REPO = 'https://github.com/ksharlandjiev/cairnwatch';

export const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
export const slug = (v) => String(v).toLowerCase().replace(/[^a-z0-9.-]+/g, '-').slice(0, 120);

const CSS = `body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;max-width:860px;margin:0 auto;padding:24px 16px;color:#111827;line-height:1.55}
a{color:#1d4ed8}h1{font-size:28px;margin:0 0 4px}h2{font-size:20px;margin:28px 0 8px}code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;word-break:break-all}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border-bottom:1px solid #e5e7eb;padding:6px 8px;text-align:left;vertical-align:top}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600}.critical{background:#fde8e8;color:#9b1c1c}.watch{background:#e8f0fe;color:#1e429f}
.muted{color:#6b7280;font-size:13px}header{border-bottom:1px solid #e5e7eb;margin-bottom:20px;padding-bottom:12px}footer{border-top:1px solid #e5e7eb;margin-top:32px;padding-top:12px}`;

function page(title, body, depth = 0) {
  const up = '../'.repeat(depth);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title === 'Cairnwatch' ? 'Cairnwatch: open database of website-compromise campaigns' : esc(title) + ' · Cairnwatch'}</title><meta name="description" content="${esc(title)}. Open database of website-compromise campaigns: indicators with sources, check and fix steps.">
<style>${CSS}</style></head><body>
<header><a href="${up}index.html"><b>Cairnwatch</b></a> <span class="muted">· markers on the trail for those who come after · open database of website-compromise campaigns</span></header>
${body}
<footer class="muted">Listing is automated and best effort. A listing is not proof that any site is affected, and absence is not proof that a site is fine.
Data CC BY 4.0, rules DRL 1.1, tools Apache-2.0. <a href="${REPO}">Source, downloads and how to contribute</a>.</footer></body></html>\n`;
}

const badge = (level) => `<span class="badge ${level === 'critical' ? 'critical' : 'watch'}">${esc(level)}</span>`;
const list = (items) => `<ul>${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`;

export function buildSite(campaigns) {
  const files = {};
  const live = campaigns.filter((c) => c.status !== 'retired');
  const allInd = live.flatMap((c) => c.indicators.map((i) => ({ ...i, campaign: c })));

  files['index.html'] = page('Cairnwatch', `
<h1>Cairnwatch</h1>
<p>Small shops and sites without a security team are hit by automated campaigns: card skimmers in checkout pages, loaders that hide their payload in blockchain contracts, fake "update your browser" and fake CAPTCHA lures, backdoors dropped through outdated plugins. Cairnwatch collects the facts that help find and fix them, with a source for every value.</p>
<p><a href="indicators.html">All ${allInd.length} indicators</a> · <a href="${REPO}/releases/latest">Downloads (lists, STIX 2.1, MISP feed, rule pack)</a> · <a href="${REPO}/blob/main/CONTRIBUTING.md">Contribute</a> · <a href="${REPO}/blob/main/AGENTS.md">For AI agents</a></p>
<h2>Campaigns</h2>
<table><tr><th>Id</th><th>Campaign</th><th>Platforms</th><th>Indicators</th></tr>
${live.map((c) => `<tr><td class="mono"><a href="campaigns/${esc(c.id)}.html">${esc(c.id)}</a></td><td>${esc(c.name)}</td><td>${esc(c.platforms.join(', '))}</td><td>${c.indicators.length}</td></tr>`).join('\n')}
</table>`);

  for (const c of live) {
    files[`campaigns/${c.id}.html`] = page(`${c.id}: ${c.name}`, `
<h1>${esc(c.name)}</h1><p class="muted mono">${esc(c.id)} · status ${esc(c.status)} · TLP:${esc(c.tlp ?? 'CLEAR')} · first seen ${esc(c.first_seen ?? '?')}, last seen ${esc(c.last_seen ?? '?')}</p>
<p>${esc(c.summary)}</p>
${c.aliases?.length ? `<p class="muted">Also known as: ${esc(c.aliases.join(', '))}</p>` : ''}
<p><b>Platforms:</b> ${esc(c.platforms.join(', '))}. <b>Entry:</b> ${esc(c.entry_vector)}</p>
${c.attack?.length ? `<p><b>MITRE ATT&amp;CK:</b> ${c.attack.map((a) => `<a href="https://attack.mitre.org/techniques/${esc(a.id.replace('.', '/'))}/">${esc(a.id)}</a> ${esc(a.name)}`).join('; ')}</p>` : ''}
<h2>Check your site</h2>${list(c.check_steps)}
<h2>Fix it</h2>${list(c.fix_steps)}
${c.detection_hints?.length ? `<h2>What it looks like</h2>${list(c.detection_hints)}` : ''}
<h2>Indicators (${c.indicators.length})</h2>
${c.indicators.length ? `<table><tr><th>Value</th><th>Type</th><th>Level</th><th>Source</th></tr>${c.indicators.map((i) => `<tr><td class="mono"><a href="../i/${esc(slug(i.value))}.html">${esc(i.value)}</a></td><td>${esc(i.type)}</td><td>${badge(i.confidence_level)}</td><td>${i.sources.map((s) => (s.url ? `<a href="${esc(s.url)}">${esc(s.publisher)}</a>` : esc(s.publisher))).join(', ')}</td></tr>`).join('')}</table>` : '<p class="muted">No indicators yet; see what it looks like above.</p>'}
<h2>Sources</h2><ul>${c.references.map((r) => `<li>${r.url ? `<a href="${esc(r.url)}">${esc(r.publisher)}</a>` : esc(r.publisher)}${r.published ? `, published ${esc(r.published)}` : ''}, read ${esc(r.retrieved)}</li>`).join('')}</ul>
<p class="muted"><a href="${REPO}/blob/main/campaigns/${esc(c.id)}.json">This record as JSON</a></p>`, 1);
  }

  for (const i of allInd) {
    const c = i.campaign;
    files[`i/${slug(i.value)}.html`] = page(`${i.value}: ${i.type} in ${c.id}`, `
<h1 class="mono">${esc(i.value)}</h1>
<p>${badge(i.confidence_level)} ${esc(i.type)} · ${esc(i.role.replace(/_/g, ' '))} · campaign <a href="../campaigns/${esc(c.id)}.html">${esc(c.id)}: ${esc(c.name)}</a></p>
<p>${i.confidence_level === 'critical' ? 'Two or more independent publishers report this value.' : 'One public source reports this value. Treat a match as "possible", not as proof.'}</p>
<h2>If you found this on your site or in your logs</h2>${list(c.check_steps)}
<h2>Sources</h2><ul>${i.sources.map((s) => `<li>${s.url ? `<a href="${esc(s.url)}">${esc(s.publisher)}</a>` : esc(s.publisher)}, read ${esc(s.retrieved)}: <span class="mono">"${esc(s.quote ?? '')}"</span></li>`).join('')}</ul>
<p class="muted">Do not visit this value to check it. It is attacker infrastructure.</p>`, 1);
  }

  files['indicators.html'] = page('All indicators', `
<h1>All indicators</h1><p class="muted">${allInd.length} values. Plain lists and standard formats are in the <a href="${REPO}/releases/latest">downloads</a>.</p>
<table><tr><th>Value</th><th>Type</th><th>Level</th><th>Campaign</th></tr>
${allInd.map((i) => `<tr><td class="mono"><a href="i/${esc(slug(i.value))}.html">${esc(i.value)}</a></td><td>${esc(i.type)}</td><td>${badge(i.confidence_level)}</td><td class="mono"><a href="campaigns/${esc(i.campaign.id)}.html">${esc(i.campaign.id)}</a></td></tr>`).join('\n')}
</table>`);
  files['robots.txt'] = 'User-agent: *\nAllow: /\n';
  return files;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = buildSite(listJson(path.join(ROOT, 'campaigns')).map(readJson));
  fs.rmSync(OUT, { recursive: true, force: true });
  for (const [rel, body] of Object.entries(files)) {
    const f = path.join(OUT, rel);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, body);
  }
  console.log(`site: ${Object.keys(files).length} files -> ${path.relative(ROOT, OUT) || '.'}`);
}
