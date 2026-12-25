// Tests for tools/build-changelog.mjs. Fake snapshots for the pure parts, a temporary git repository for the history part. No network.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { diffSnapshots, renderNote, checkNote, buildChangelog, nextMonth } from '../tools/build-changelog.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let failed = 0;
const t = (name, fn) => { try { fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.log(`FAIL ${name}\n     ${e.message}`); } };
const src = (publisher, host) => ({ publisher, url: `https://${host}/r`, retrieved: '2026-01-02', quote: 'x' });
const dom = (value, sources, extra = {}) => ({ type: 'domain', value, role: 'attacker_infra', sources, ...extra });
const camp = (id, indicators, name = `Test campaign ${id}`) => ({ data: { id, name, indicators } });
const snap = (campaigns, removals = []) => ({ campaigns, removals: removals.map((data) => ({ data })), held: new Set() });

const before = snap([
  camp('CW-C-0001', [dom('keep.test', [src('A', 'a.test')]), dom('raise.test', [src('A', 'a.test')]), dom('gone.test', [src('A', 'a.test')]), dom('old.test', [src('A', 'a.test')], { last_seen: '2026-01-01', valid_until: '2026-05-20' })]),
]);
const after = snap([
  camp('CW-C-0001', [dom('keep.test', [src('A', 'a.test')]), dom('raise.test', [src('A', 'a.test'), src('B', 'b.test')]), dom('old.test', [src('A', 'a.test')], { last_seen: '2026-01-01', valid_until: '2026-05-20' }), dom('new.test', [src('A', 'a.test')])]),
  camp('CW-C-0002', [dom('other.test', [src('C', 'c.test')])]),
]);

t('nextMonth rolls over the year', () => { assert.equal(nextMonth('2026-12'), '2027-01'); assert.equal(nextMonth('2026-05'), '2026-06'); });
t('diff finds added, removed, raised and expired indicators and added campaigns', () => {
  const f = diffSnapshots(before, after, '2026-05');
  assert.deepEqual(f.added.map((r) => r.value).sort(), ['new.test', 'other.test']);
  assert.deepEqual(f.removed.map((r) => r.value), ['gone.test']);
  assert.deepEqual(f.raised.map((r) => r.value), ['raise.test']);
  assert.deepEqual(f.expired.map((r) => r.value), ['old.test']);
  assert.deepEqual(f.campaignsAdded.map((c) => c.id), ['CW-C-0002']);
  assert.equal(f.totals.indicators, 5);
  assert.equal(f.hadHistory, true);
});
t('an indicator under a removal request counts as removed', () => {
  const rm = { id: 'RM-0001', type: 'domain', value: 'keep.test', status: 'open' };
  const f = diffSnapshots(before, snap(after.campaigns, [rm]), '2026-05');
  assert.ok(f.removed.some((r) => r.value === 'keep.test'));
});
t('a month outside the valid_until date has no expired indicators', () => {
  assert.equal(diffSnapshots(before, after, '2026-04').expired.length, 0);
});
t('the note shows counts and campaign ids and no indicator values', () => {
  const text = renderNote(diffSnapshots(before, after, '2026-05'));
  assert.match(text, /^# Cairnwatch changes, 2026-05/);
  assert.match(text, /- CW-C-0002: Test campaign CW-C-0002/);
  assert.match(text, /1 domain\b/);
  assert.ok(!/\.test\b/.test(text.replace(/CW-C-\d+/g, '')), 'no values');
  checkNote(text);
});
t('no history before the month is stated plainly', () => {
  assert.match(renderNote(diffSnapshots(null, after, '2026-05')), /database started in this month/);
});
t('the output guard refuses IP addresses, long dashes and emoji', () => {
  assert.throws(() => checkNote('host 203.0.113.9'), /IP/);
  assert.throws(() => checkNote('a \u2014 b'), /dash/);
  assert.throws(() => checkNote('a \u2013 b'), /dash/);
  assert.throws(() => checkNote('ok \u{1F600}'), /emoji/);
  assert.equal(checkNote('Plain text, version 1.2.'), 'Plain text, version 1.2.');
});
t('git history: the tool reads campaigns at month boundaries from a temporary repository', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-changelog-'));
  try {
    const g = (...a) => execFileSync('git', ['-C', dir, ...a], { stdio: 'pipe', env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid' } });
    const commit = (date, msg) => { g('add', '-A'); execFileSync('git', ['-C', dir, 'commit', '-q', '-m', msg], { env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date } }); };
    g('init', '-q');
    fs.mkdirSync(path.join(dir, 'data', 'campaigns'), { recursive: true });
    const write = (id, inds) => fs.writeFileSync(path.join(dir, 'data', 'campaigns', `${id}.json`), JSON.stringify({ id, name: `Campaign ${id}`, indicators: inds }));
    write('CW-C-0001', [dom('one.test', [src('A', 'a.test')])]);
    commit('2026-11-10T10:00:00Z', 'nov');
    write('CW-C-0001', [dom('one.test', [src('A', 'a.test')]), dom('two.test', [src('A', 'a.test')])]);
    write('CW-C-0002', [dom('three.test', [src('B', 'b.test')])]);
    commit('2026-12-10T10:00:00Z', 'dec');
    write('CW-C-0003', [dom('four.test', [src('B', 'b.test')])]);
    commit('2027-01-05T10:00:00Z', 'jan');
    const dec = buildChangelog(dir, '2026-12');
    assert.match(dec, /- Campaigns: 2\n/);
    assert.match(dec, /- CW-C-0002: Campaign CW-C-0002/);
    assert.ok(!/CW-C-0003/.test(dec), 'later campaign is not in December');
    assert.ok(!/database started/.test(dec));
    assert.match(dec, /## Indicators added\n\n2 indicators/);
    assert.throws(() => buildChangelog(dir, '2026-10'), /no commit/);
    assert.throws(() => buildChangelog(dir, '2026-13'), /month/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
t('committed notes in feeds/changes/ pass the output guard and have the expected heading', () => {
  const dir = path.join(ROOT, 'feeds', 'changes');
  if (!fs.existsSync(dir)) return;
  for (const f of fs.readdirSync(dir).filter((x) => /^\d{4}-\d{2}\.md$/.test(x))) {
    const text = fs.readFileSync(path.join(dir, f), 'utf8');
    checkNote(text);
    assert.ok(text.startsWith(`# Cairnwatch changes, ${f.slice(0, 7)}\n`), f);
  }
});

if (failed) { console.log(`\n${failed} failed`); process.exit(1); }
console.log('\nall passed');
