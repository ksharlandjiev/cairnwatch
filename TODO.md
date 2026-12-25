# TODO (Cairnwatch)

## Recent changes
- 2026-12-25: Branch `feat/lifecycle-and-exports` (PR open, not merged), three commits from the Reddit feedback list. (1) Optional per-indicator `last_seen` and `valid_until`: schema, validator, the five `.txt` lists (two new tab columns, empty when unknown), `indicators.json`, STIX `valid_until`, MISP `last_seen`, website. Never guessed: `last_seen` comes from the record or from a removal request settled `kept` with `re_verified_attacker_infrastructure`; `valid_until` is set in the record or `last_seen` plus 180 days. No indicator has a date yet. (2) `exports/csv/` (one CSV per type) and a static TAXII 2.1 layout under `taxii2/` on the site (built by `tools/build-site.mjs`); not tested against a real Sentinel or OpenCTI, and Pages sends `application/json`, so a strict client may refuse it. (3) Campaign field `survives_file_restore`, shown on campaign pages and in the OpenCart guide; all 7 campaigns are `unknown`. README and CONTRIBUTING note on `eth_address` and public RPC providers. Docs updated: README, CONTRIBUTING, MAINTAINING, AGENTS, tests/README. No new rule for agents beyond the two extra list columns in AGENTS.md.
- 2026-12-25: Reviewed the Reddit feedback on the 2026-12-24 posts (r/opencart: 1 comment, r/blueteamsec: 3 comments). Guide `guides/opencart-check-and-fix.md` updated: API users, raw header, footer and analytics code, and a note that database-stored code survives a file restore (branch `docs/reddit-feedback-opencart`, PR open, not merged). Accepted ideas are in "Reddit feedback (2026-12-25)" below. No rule changes, so AGENTS.md is unchanged.
- 2026-12-24: Added the guide `guides/opencart-check-and-fix.md` (generic, CC BY 4.0; no incident detail, no unfixed flaw). It links CW-C-0002, 0003, 0006, 0007 and the indicator files. `guides/` added to the LICENSE.md table and the README layout table. `tools/build-site.mjs` now renders `guides/*.md` as `guides/<name>.html` with a link on the home page (small built-in Markdown converter, all text escaped). Branch `docs/opencart-check-guide`, PR open, not merged. No rule changes, so AGENTS.md is unchanged.
- 2026-12-24: Added the removal checker `tools/check-removals.mjs` (dry run by default, `--apply` writes; DNS TXT and well-known file proof, 7 day keep rule, 14 day silence expiry; network injectable, tests in `tests/check-removals.mjs` with fake lookups, run in CI without network). Added the indicator type `key_sha256` with role `key` (schemas, validator, `indicators/keys.txt`, STIX custom type `x-cairnwatch-key-sha256`, MISP text attribute, rule pack, tests, CONTRIBUTING role table, release workflow). Added the QuickFetch RSA key hash `789dbf42...66b3` to CW-C-0006 as critical: Sansec (2026-12-22) and Report URI (2026-12-17) both state it, read on 2026-12-24. Totals: 7 campaigns, 185 indicators (11 critical, 174 watch). Docs updated: README, CONTRIBUTING, MAINTAINING, AGENTS, removals/README, tests/README. Open owner decisions: see "Owner decisions".
- 2026-12-24: Added two WebRTC card-skimmer campaigns, CW-C-0006 (QuickFetch loader and servers, 135 indicators) and CW-C-0007 (ChatSDK loader, 8 indicators). PR: https://github.com/ksharlandjiev/cairnwatch/pull/1 (CI passed, merged 2026-12-24, pages and validate passed on main). Totals: 7 campaigns, 184 indicators (10 critical, 174 watch). Sources: Sansec, Report URI, Source Defense, Reflectiz, Guardio Labs, all published 2026-11 to 2026-12. Each publisher also has a file in `submissions/`. abuse.ch ThreatFox and URLhaus were not ingested. Open owner decisions are listed under "Owner decisions" below. No rule changes, so AGENTS.md is unchanged.

## Before going public (owner)
- [ ] Owner reviews what will be exposed (see "What is published" in the session notes) and says "make it public".
- [ ] Trademark search for "Cairnwatch" (UKIPO, EUIPO, USPTO).
- [ ] Turn on GitHub Pages ("GitHub Actions" as source) after the repository is public.

## Next
- [ ] Tag `v0.1.0` once public (the release workflow attaches the artifacts).
- [ ] Contribute critical indicators to abuse.ch ThreatFox; offer the MISP feed URL to the MISP community; YARA rules for kit markers (owner yes for each outside contact).
- [x] Automatic removal checker (DNS TXT / well-known file), run outside CI. Built 2026-12-24. Still to do: run it on a schedule on a maintainer machine once the repository is public (owner decides where).
- [ ] Monthly "what changed" note generated from the data.

## Owner decisions
- [ ] Publish a write-up of the Dec 2026 OpenCart incident before any of its indicators or sample hashes can enter the database.
- [ ] abuse.ch ThreatFox and URLhaus feeds are not ingested. They need the owner's Auth-Key, and their terms may require a paid subscription for commercial use. Decide whether to use them, after reading the current terms.
- [ ] The 2026-12 campaigns (CW-C-0006, CW-C-0007) were added both as `submissions/` files (one per publisher, as intake record) and as merged campaign records. Decide whether accepted submissions stay in `submissions/` or are removed after merge.
- [x] RSA key fingerprint for the QuickFetch skimmers: type `key_sha256` added and the value listed (2026-12-24).
- [ ] Removal checker `kept` rule: it sets `kept` (basis two independent publishers, no proof) after 7 days without asking a person. Confirm this is wanted, or change it so the checker only removes and a maintainer sets `kept` by hand.
- [ ] Removal checker and dead hosts: when a request has a proof token and the listed host refuses connections or times out, the answer is treated as inconclusive, so the request expires (value removed) after 14 days instead of being kept. Confirm this safe default.

## Reddit feedback (2026-12-25)
- [x] (2026-12-25) Per-campaign field `survives_file_restore` (schema, validator, campaign page, guide, STIX extension). All 7 campaigns are `unknown`: none of their cited sources says. Fill it when a public source does.
- [ ] Indicator type or role for the way in on the site (modified template file, rogue plugin, injected script hash, database setting that holds code). Today only `marker` covers part of this. Public source required for each value.
- [x] (2026-12-25) STIX: set `valid_until` or a stale review date, and expose last seen per indicator (today `valid_from` and `confidence` are set). Depends on the removal checker data.
- [x] (2026-12-25) CSV per indicator type (`exports/csv/`) and a static TAXII 2.1 layout (`taxii2/` on the site). Still open: test against a real Sentinel TI and OpenCTI connector (not done; the media type from Pages may be refused by strict clients).
- [ ] YARA and short JS or DOM snippet patterns for injected loaders (extends the existing YARA item under "Next"; owner yes for any outside contact).
- [x] (2026-12-25) Document in README and CONTRIBUTING that public RPC endpoints are never listed and that contract and wallet addresses are a separate indicator type (`eth_address`), so a shared node is not blocked by mistake.

## Data backlog (2026-12-24)
- [ ] Find a second independent publisher for the SuperPixel indicators (CW-C-0003). Only Report URI was found.
- [ ] Find the original Jscrambler post on the WebRTC skimmer (21 December). Only press coverage without indicators was found, so nothing was taken from it.
- [ ] Source Defense "Fake analytics" (OpenCart theme file, exfiltration host) and the "jQuery library overlay" skimmer: the pages show no publication date, so they were skipped. Add them if a dated copy is found.
- [ ] QuickFetch: a related SeatEngine-type skimmer host (separate code and key per Sansec) and three IP-only relays were left out (no IP type). Revisit when a second source exists.
