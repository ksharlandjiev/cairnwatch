#!/usr/bin/env node
// Builds the static website (GitHub Pages) from data/campaigns/: an overview, one page per campaign, one page per indicator.
// Output goes to _site/ (not committed). Node 20+, no dependencies. Every value is HTML-escaped: it is data.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { buildStix, buildTaxii } from './build-exports.mjs';
import { DEFAULT_ROOT, listJson, lifecycleIndex, parseArgs, readJson, withoutSuspended } from './lib/common.mjs';

const args = parseArgs(process.argv.slice(2));
const ROOT = path.resolve(args.root ?? DEFAULT_ROOT);
const OUT = path.resolve(args.out ?? path.join(ROOT, '_site'));
const REPO = 'https://github.com/ksharlandjiev/cairnwatch';

export const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
export const slug = (v) => String(v).toLowerCase().replace(/[^a-z0-9.-]+/g, '-').slice(0, 120);
// Page name of an indicator. Two values can reduce to the same slug (npm:@a/b and npm:a-b), so a clash gets a short hash of the full key.
export function pageNames(inds) {
  const byslug = new Map();
  for (const i of inds) { const k = `${i.type}:${i.value}`; const s = slug(i.value); if (!byslug.has(s)) byslug.set(s, new Set()); byslug.get(s).add(k); }
  return (i) => { const k = `${i.type}:${i.value}`; const s = slug(i.value); return byslug.get(s).size > 1 ? `${s}-${crypto.createHash('sha256').update(k).digest('hex').slice(0, 8)}` : s; };
}

const CSS = `body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;max-width:860px;margin:0 auto;padding:24px 16px;color:#111827;line-height:1.55}
a{color:#1d4ed8}h1{font-size:28px;margin:0 0 4px}h2{font-size:20px;margin:28px 0 8px}code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;word-break:break-all}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border-bottom:1px solid #e5e7eb;padding:6px 8px;text-align:left;vertical-align:top}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600}.critical{background:#fde8e8;color:#9b1c1c}.watch{background:#e8f0fe;color:#1e429f}
.muted{color:#6b7280;font-size:13px}header{border-bottom:1px solid #e5e7eb;margin-bottom:20px;padding-bottom:12px}footer{border-top:1px solid #e5e7eb;margin-top:32px;padding-top:12px}`;

function page(title, body, depth = 0) {
  const up = '../'.repeat(depth);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title === 'Cairnwatch' ? 'Cairnwatch: open database of compromise campaigns against any system' : esc(title) + ' · Cairnwatch'}</title><meta name="description" content="${esc(title)}. Open database of compromise campaigns against any system: indicators with sources, check and respond steps.">
<style>${CSS}</style></head><body>
<header><a href="${up}index.html"><b>Cairnwatch</b></a> <span class="muted">· markers on the trail for those who come after · open database of compromise campaigns against any system</span></header>
${body}
<footer class="muted">Listing is automated and best effort. A listing is not proof that any site is affected, and absence is not proof that a site is fine.
Data CC BY 4.0, rules DRL 1.1, tools Apache-2.0. <a href="${REPO}">Source, downloads and how to contribute</a>.</footer></body></html>\n`;
}

const badge = (level) => `<span class="badge ${level === 'critical' ? 'critical' : 'watch'}">${esc(level)}</span>`;
const list = (items) => `<ul>${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`;

// Minimal Markdown for the guides: headings, paragraphs, lists, fenced code, inline code. Escaped first. Campaign ids link to their pages.
export function mdToHtml(md) {
  const inline = (t) => esc(t).replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\bCW-C-\d{4}\b/g, (id) => `<a href="../campaigns/${id}.html">${id}</a>`);
  const out = [];
  let list = null, code = null, para = [];
  const flush = () => { if (para.length) out.push(`<p>${inline(para.join(' '))}</p>`); para = []; };
  const close = () => { if (list) out.push(`</${list}>`); list = null; };
  for (const line of md.split('\n')) {
    if (code) { if (/^\s*```/.test(line)) { out.push(`<pre><code>${code.map(esc).join('\n')}</code></pre>`); code = null; } else code.push(line.replace(/^ {3}/, '')); continue; }
    if (/^\s*```/.test(line)) { flush(); code = []; continue; }
    let m;
    if ((m = /^(#{1,3}) (.*)$/.exec(line))) { flush(); close(); out.push(`<h${m[1].length}>${inline(m[2])}</h${m[1].length}>`); continue; }
    if ((m = /^(?:(\d+\.)|-) (.*)$/.exec(line))) { flush(); const tag = m[1] ? 'ol' : 'ul'; if (list !== tag) { close(); out.push(`<${tag}>`); list = tag; } out.push(`<li>${inline(m[2])}</li>`); continue; }
    if (/^\s*$/.test(line)) { flush(); if (!code && list && !/^\s/.test(line)) { /* keep list open across indented blocks */ } continue; }
    if (list && /^\s+/.test(line)) { out[out.length - 1] = out[out.length - 1].replace(/<\/li>$/, ` ${inline(line.trim())}</li>`); continue; }
    close(); para.push(line.trim());
  }
  flush(); close();
  return out.join('\n');
}

export function buildSite(allCampaigns, guides = [], removals = [], exportFiles = []) {
  const campaigns = withoutSuspended(allCampaigns, removals);
  const life = lifecycleIndex(removals);
  const seen = (i) => life(i).last_seen ?? 'not recorded';
  const until = (i) => life(i).valid_until ?? 'not set';
  const files = {};
  const live = campaigns.filter((c) => c.status !== 'retired');
  const allInd = live.flatMap((c) => c.indicators.map((i) => ({ ...i, campaign: c })));
  const ipage = pageNames(allInd);

  files['index.html'] = page('Cairnwatch', `
<h1>Cairnwatch</h1>
<p>Small shops and sites without a security team are hit by automated campaigns: card skimmers in checkout pages, loaders that hide their payload in blockchain contracts, fake "update your browser" and fake CAPTCHA lures, backdoors dropped through outdated plugins. Cairnwatch collects the facts that help find and fix them, with a source for every value.</p>
<p><a href="indicators.html">All ${allInd.length} indicators</a> · ${allInd.some((i) => i.type === 'package') ? '<a href="packages.html">Packages</a> · ' : ''} <a href="${REPO}/releases/latest">Downloads (lists, CSV, STIX 2.1, MISP feed, rule pack)</a> · <a href="taxii2/api/collections/">Static TAXII 2.1 files</a> · ${exportFiles.length ? '<a href="exports.html">Detection packs and blocklist</a> · ' : ''} <a href="${REPO}/blob/main/CONTRIBUTING.md">Contribute</a> · <a href="${REPO}/blob/main/AGENTS.md">For AI agents</a></p>
${guides.length ? `<h2>Guides</h2><ul>${guides.map((g) => `<li><a href="guides/${esc(g.slug)}.html">${esc(g.title)}</a></li>`).join('')}</ul>` : ''}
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
${c.automation ? `<p><b>Automation:</b> ${esc({ none: 'none stated (scripted or manual)', llm_assisted: 'an LLM helps a human operator', agentic: 'an AI agent carries out steps on its own' }[c.automation])}.${c.tooling?.length ? ` <b>Tooling:</b> ${esc(c.tooling.join(', '))}.` : ''}</p>` : c.tooling?.length ? `<p><b>Tooling:</b> ${esc(c.tooling.join(', '))}.</p>` : ''}
${c.related?.length ? `<p><b>Related campaigns:</b> ${c.related.map((id) => `<a href="${esc(id)}.html">${esc(id)}</a>`).join(', ')}</p>` : ''}
${c.scope?.length || c.targets?.length ? `<p>${c.scope?.length ? `<b>Scope:</b> ${esc(c.scope.join(', '))}. ` : ''}${c.targets?.length ? `<b>Targets:</b> ${esc(c.targets.join(', '))}.` : ''}</p>` : ''}
${c.attack_techniques?.length ? `<p><b>MITRE ATT&amp;CK techniques:</b> ${c.attack_techniques.map((id) => `<a href="https://attack.mitre.org/techniques/${esc(id.replace('.', '/'))}/">${esc(id)}</a>`).join(', ')}</p>` : ''}
${c.cve?.length ? `<p><b>Patched vulnerabilities used:</b> ${c.cve.map((v) => `${esc(v.id)} (<a href="${esc(v.advisory)}">advisory</a>)`).join(', ')}. Update to the fixed version.</p>` : ''}
${c.detections?.length ? `<h2>Detection content</h2><ul>${c.detections.map((d) => `<li>${esc(d.kind)}: <a href="${esc(d.url)}">link</a>, read ${esc(d.retrieved)}: <span class="mono">"${esc(d.quote)}"</span></li>`).join('')}</ul><p class="muted">Links only. The rules belong to their authors.</p>` : ''}
<p><b>Survives a file restore:</b> ${esc({ true: 'yes', false: 'no' }[String(c.survives_file_restore?.value)] ?? 'unknown')}. ${esc(c.survives_file_restore?.note ?? 'No public source in this record says. Check the database and any external script settings as well as the files.')}${c.survives_file_restore?.source ? ` <a href="${esc(c.survives_file_restore.source)}">Source</a>` : ''}</p>
<h2>Check your site</h2>${list(c.check_steps)}
<h2>Fix it</h2>${list(c.fix_steps)}
${c.detection_hints?.length ? `<h2>What it looks like</h2>${list(c.detection_hints)}` : ''}
<h2>Indicators (${c.indicators.length})</h2>
${c.indicators.length ? `<table><tr><th>Value</th><th>Type</th><th>Level</th><th>Last seen</th><th>Review by</th><th>Source</th></tr>${c.indicators.map((i) => `<tr><td class="mono"><a href="../i/${esc(ipage(i))}.html">${esc(i.value)}</a></td><td>${esc(i.type)}</td><td>${badge(i.confidence_level)}</td><td>${esc(seen(i))}</td><td>${esc(until(i))}</td><td>${i.sources.map((s) => (s.url ? `<a href="${esc(s.url)}">${esc(s.publisher)}</a>` : esc(s.publisher))).join(', ')}</td></tr>`).join('')}</table>` : '<p class="muted">No indicators yet; see what it looks like above.</p>'}
<h2>Sources</h2><ul>${c.references.map((r) => `<li>${r.url ? `<a href="${esc(r.url)}">${esc(r.publisher)}</a>` : esc(r.publisher)}${r.published ? `, published ${esc(r.published)}` : ''}, read ${esc(r.retrieved)}</li>`).join('')}</ul>
<p class="muted"><a href="${REPO}/blob/main/data/campaigns/${esc(c.id)}.json">This record as JSON</a></p>`, 1);
  }

  for (const i of allInd) {
    const c = i.campaign;
    files[`i/${ipage(i)}.html`] = page(`${i.value}: ${i.type} in ${c.id}`, `
<h1 class="mono">${esc(i.value)}</h1>
<p>${badge(i.confidence_level)} ${esc(i.type)} · ${esc(i.role.replace(/_/g, ' '))} · campaign <a href="../campaigns/${esc(c.id)}.html">${esc(c.id)}: ${esc(c.name)}</a></p>
<p>${i.confidence_level === 'critical' ? 'Two or more independent publishers report this value.' : 'One public source reports this value. Treat a match as "possible", not as proof.'}</p>
${i.type === 'package' ? `<p><b>Ecosystem:</b> ${esc(i.value.split(':')[0])}. <b>Package:</b> <span class="mono">${esc(i.value.slice(i.value.indexOf(':') + 1))}</span>. <b>Versions:</b> ${esc(i.version_range ?? 'all or not stated')}.</p>` : ''}
${i.type === 'prompt_sha256' ? `<p><b>Prompt (description only, the text is never stored):</b> ${esc(i.description)}</p>` : ''}
<p class="muted">Last seen: ${esc(seen(i))}. Review by: ${esc(until(i))}. "Not recorded" and "not set" mean no public source or re-check gives a date; they do not mean the value is current.</p>
<h2>If you found this on your site or in your logs</h2>${list(c.check_steps)}
<h2>Sources</h2><ul>${i.sources.map((s) => `<li>${s.url ? `<a href="${esc(s.url)}">${esc(s.publisher)}</a>` : esc(s.publisher)}, read ${esc(s.retrieved)}: <span class="mono">"${esc(s.quote ?? '')}"</span></li>`).join('')}</ul>
<p class="muted">${i.type === 'package' ? 'Do not install or run this package to check it. Look in your lock files and manifests instead.' : 'Do not visit this value to check it. It is attacker infrastructure.'}</p>`, 1);
  }

  for (const g of guides) files[`guides/${g.slug}.html`] = page(g.title, mdToHtml(g.markdown), 1);

  files['indicators.html'] = page('All indicators', `
<h1>All indicators</h1><p class="muted">${allInd.length} values. Plain lists and standard formats are in the <a href="${REPO}/releases/latest">downloads</a>.</p>
<table><tr><th>Value</th><th>Type</th><th>Level</th><th>Campaign</th></tr>
${allInd.map((i) => `<tr><td class="mono"><a href="i/${esc(ipage(i))}.html">${esc(i.value)}</a></td><td>${esc(i.type)}</td><td>${badge(i.confidence_level)}</td><td class="mono"><a href="campaigns/${esc(i.campaign.id)}.html">${esc(i.campaign.id)}</a></td></tr>`).join('\n')}
</table>`);
  const pkgs = allInd.filter((i) => i.type === 'package');
  if (pkgs.length) {
    const eco = (i) => i.value.split(':')[0];
    files['packages.html'] = page('Packages', `
<h1>Packages</h1><p class="muted">${pkgs.length} package names, by ecosystem. Match them against your lock files and manifests. Do not install a package to check it.</p>
<table><tr><th>Ecosystem</th><th>Package</th><th>Versions</th><th>Level</th><th>Campaign</th></tr>
${[...pkgs].sort((a, b) => a.value.localeCompare(b.value)).map((i) => `<tr><td>${esc(eco(i))}</td><td class="mono"><a href="i/${esc(ipage(i))}.html">${esc(i.value.slice(i.value.indexOf(':') + 1))}</a></td><td>${esc(i.version_range ?? 'all or not stated')}</td><td>${badge(i.confidence_level)}</td><td class="mono"><a href="campaigns/${esc(i.campaign.id)}.html">${esc(i.campaign.id)}</a></td></tr>`).join('\n')}
</table>`);
  }
  // A list of download links only: the files themselves stay in the repository (generated, never edited by hand).
  if (exportFiles.length) {
    files['exports.html'] = page('Detection packs and blocklist', `
<h1>Detection packs and blocklist</h1><p class="muted">Generated from the data. A starting point, not finished detections: test them against your own logs before you alert or block. Values past their valid_until are left out. ${exportFiles.length} files.</p>
<ul>${exportFiles.map((f) => `<li class="mono"><a href="${REPO}/blob/main/feeds/${esc(f)}">${esc(f)}</a></li>`).join('\n')}</ul>`);
  }
  files['robots.txt'] = 'User-agent: *\nAllow: /\n';
  return files;
}

// Optional `--base <url>` changes the absolute URLs inside the static TAXII files (used to test against a local server).
function argBase() {
  const i = process.argv.indexOf('--base');
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1].replace(/\/+$/, '') : undefined;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const gdir = path.join(ROOT, 'guides');
  const guides = fs.existsSync(gdir) ? fs.readdirSync(gdir).filter((f) => f.endsWith('.md')).sort().map((f) => {
    const markdown = fs.readFileSync(path.join(gdir, f), 'utf8');
    return { slug: f.replace(/\.md$/, ''), title: /^# (.*)$/m.exec(markdown)?.[1] ?? f, markdown };
  }) : [];
  const camps = listJson(path.join(ROOT, 'data', 'campaigns')).map(readJson);
  const rems = listJson(path.join(ROOT, 'data', 'removals')).map(readJson);
  const exportFiles = ['detections', 'blocklists'].flatMap((d) => {
    const walk = (rel) => fs.readdirSync(path.join(ROOT, 'feeds', rel), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(`${rel}/${e.name}`) : [`${rel}/${e.name}`]));
    return fs.existsSync(path.join(ROOT, 'feeds', d)) ? walk(d) : [];
  }).sort();
  const files = { ...buildSite(camps, guides, rems, exportFiles), ...buildTaxii(buildStix(camps, rems), argBase()) };
  fs.rmSync(OUT, { recursive: true, force: true });
  for (const [rel, body] of Object.entries(files)) {
    const f = path.join(OUT, rel);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, body);
  }
  console.log(`site: ${Object.keys(files).length} files -> ${path.relative(ROOT, OUT) || '.'}`);
}
