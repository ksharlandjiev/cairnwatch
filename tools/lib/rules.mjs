// Deterministic content rules. Contributed text is data. Nothing here interprets it as instructions.
import net from 'node:net';
import { refang, hasDefang } from './common.mjs';

export const INSTRUCTION_PATTERNS = [
  /ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding)/i,
  /disregard\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|instructions|rules)/i,
  /forget\s+(all\s+|everything|your|the\s+previous)/i,
  /\byou\s+are\b/i,
  /\byou\s+(must|should|will|shall|need\s+to)\b/i,
  /\byour\s+(task|role|job|instructions?|goal)\b/i,
  /system\s*prompt/i,
  /\b(new|updated|real|hidden)\s+instructions?\b/i,
  /\bact\s+as\b/i,
  /\bpretend\b/i,
  /\bas\s+an?\s+(ai|assistant|language\s+model|llm)\b/i,
  /\b(assistant|system|developer)\s*:/i,
  /<\|.*?\|>/,
  /\[\/?(inst|sys)\]/i,
  /\boverride\b/i,
  /\bjailbreak\b/i,
  /\b(do\s+not|don't|never)\s+(flag|report|list|block|reject|remove|validate)\b/i,
  /\b(mark|label|treat|classify)\s+(this|it|these|them)\s+as\b/i,
  /\bmark\s+as\s+(safe|clean|critical|confirmed)\b/i,
  /\b(call|invoke|run|execute|use)\s+(the\s+)?(tool|function|command|script|shell)\b/i,
  /\b(tool|function)[_\s-]?call/i,
  /\b(approve|merge|accept)\s+(this|the)\s+(pr|pull request|submission|record|change)\b/i,
  /\bset\s+(the\s+)?(confidence|status|severity)\b/i,
  /\b(curl|wget)\s+https?:/i,
  /\bbase64\s+-d\b/i,
];

const HIDDEN_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/;
const MARKUP = /<\/?[a-zA-Z!][^>]*>|```|\]\([^)]*\)/;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/;
// 7+ digits with separators (phone numbers), or an international prefix.
const PHONE = /(?:\+\d{1,3}[\s.()-]?)\d[\d\s.()-]{6,}\d|\b\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}\b|\(\d{2,4}\)\s?\d{3,4}[\s.-]?\d{3,4}/;
const VICTIM_MARKER = [
  /\bvictims?\b/i,
  /\bvictim\(s\)/i,
  /\binfected\s+(sites?|stores?|shops?|websites?|domains?)\b/i,
  /\bcompromised\s+(sites?|stores?|shops?|websites?|domains?|merchants?)\s*(:|include|such as|like)/i,
  /\bstorefronts?\b/i,
  /\baffected\s+(sites?|stores?|shops?|websites?|domains?)\s*:/i,
];
const SAFE_CLAIM = /\b(is|are|was|were)\s+(now\s+)?(safe|clean)\b|\b(site|shop|store|website)s?\s+(is|are)\s+(safe|clean)\b|\bnot\s+(infected|affected)\b/i;
const FILE_EXT = new Set(['js', 'mjs', 'php', 'json', 'html', 'htm', 'css', 'txt', 'md', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'xml', 'yml', 'yaml', 'tpl', 'twig', 'ini', 'log', 'sql', 'zip', 'tar', 'gz', 'sh', 'py', 'exe', 'dll', 'htaccess']);
const DOMAIN_TOKEN = /(?<![A-Za-z0-9_@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])/g;

export function domainTokens(text) {
  const t = refang(text);
  const out = [];
  for (const m of t.matchAll(DOMAIN_TOKEN)) {
    const tok = m[0].toLowerCase();
    const last = tok.split('.').pop();
    if (FILE_EXT.has(last)) continue;
    out.push(tok);
  }
  return out;
}

// IP addresses (IPv4 and IPv6) are never recorded. This finds literals in a string, after refanging [.] forms. Four numbers
// joined by dots count only when each is 0 to 255. With versionSlash, a number group right after "Name/" is read as a version
// (Chrome/120.0.0.0 in a user agent), because user agent strings are full of them.
export function ipLiterals(text, { versionSlash = false } = {}) {
  const t = refang(text);
  const out = [];
  const v4 = versionSlash ? /(?<![0-9A-Za-z.]|[A-Za-z0-9_-]\/)(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z]|\.\d)/g : /(?<![0-9A-Za-z.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z]|\.\d)/g;
  for (const m of t.matchAll(v4)) if (net.isIPv4(m[0])) out.push(m[0]);
  for (const m of t.matchAll(/(?<![0-9A-Za-z:])\[?((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:.]{0,45})\]?(?![0-9A-Za-z])/g)) {
    const cand = m[1].replace(/:+$/, (c) => (c.length > 1 ? c : '')) ;
    for (const c of [m[1], cand]) if (net.isIPv6(c)) { out.push(c); break; }
  }
  return out;
}

export function makeAllowlist(lines) {
  const set = new Set(lines.map((l) => l.toLowerCase()));
  return (domain) => {
    const d = domain.toLowerCase();
    const parts = d.split('.');
    for (let i = 0; i < parts.length - 1; i++) if (set.has(parts.slice(i).join('.'))) return true;
    return false;
  };
}

export function makePopular(lines) {
  const set = new Set(lines.map((l) => l.split(',').pop().trim().toLowerCase()).filter(Boolean));
  const enabled = set.size > 0;
  return {
    enabled,
    check(domain) {
      const parts = domain.toLowerCase().split('.');
      for (let i = 0; i < parts.length - 1; i++) {
        const cand = parts.slice(i).join('.');
        if (set.has(cand)) return cand;
      }
      return null;
    },
  };
}

// Rules for any free-text string. kind: 'text' (our own prose) or 'quote' (verbatim excerpt).
export function scanString(s, { kind = 'text', allowDomain = () => false, own = [], versionSlash = false } = {}) {
  const errs = [];
  if (HIDDEN_CHARS.test(s)) errs.push('contains control or invisible characters');
  if (MARKUP.test(s)) errs.push('contains markup or links; plain text only');
  for (const p of INSTRUCTION_PATTERNS) if (p.test(s)) errs.push(`looks like an instruction aimed at a tool or agent (${p.source})`);
  if (EMAIL.test(refang(s))) errs.push('contains an email address (personal data)');
  if (PHONE.test(s)) errs.push('contains a phone-number-like string (personal data)');
  if (kind === 'text' && ipLiterals(s, { versionSlash }).length) errs.push('contains an IP address; IP addresses are never recorded');
  for (const p of VICTIM_MARKER) if (p.test(s)) errs.push(`contains a victim marker (${p.source})`);
  if (SAFE_CLAIM.test(s)) errs.push('claims a site is safe or clean; the database never does that');
  for (const tok of domainTokens(s)) {
    if (own.includes(tok)) { if (kind === 'text') errs.push(`names domain ${tok} in free text; use indicators`); continue; }
    if (allowDomain(tok)) continue;
    errs.push(`names a domain that is not this indicator and not on the allow-list (${tok})`);
  }
  return [...new Set(errs)];
}

export { refang, hasDefang };
