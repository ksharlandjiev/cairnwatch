# TODO (Cairnwatch)

## Recent changes
- 2026-12-24: Added two WebRTC card-skimmer campaigns, CW-C-0006 (QuickFetch loader and servers, 135 indicators) and CW-C-0007 (ChatSDK loader, 8 indicators). PR: https://github.com/ksharlandjiev/cairnwatch/pull/1 (CI passed, merged 2026-12-24, pages and validate passed on main). Totals: 7 campaigns, 184 indicators (10 critical, 174 watch). Sources: Sansec, Report URI, Source Defense, Reflectiz, Guardio Labs, all published 2026-11 to 2026-12. Each publisher also has a file in `submissions/`. abuse.ch ThreatFox and URLhaus were not ingested. Open owner decisions are listed under "Owner decisions" below. No rule changes, so AGENTS.md is unchanged.

## Before going public (owner)
- [ ] Owner reviews what will be exposed (see "What is published" in the session notes) and says "make it public".
- [ ] Trademark search for "Cairnwatch" (UKIPO, EUIPO, USPTO).
- [ ] Turn on GitHub Pages ("GitHub Actions" as source) after the repository is public.

## Next
- [ ] Tag `v0.1.0` once public (the release workflow attaches the artifacts).
- [ ] Contribute critical indicators to abuse.ch ThreatFox; offer the MISP feed URL to the MISP community; YARA rules for kit markers (owner yes for each outside contact).
- [ ] Automatic removal checker (DNS TXT / well-known file), run outside CI.
- [ ] Monthly "what changed" note generated from the data.

## Owner decisions
- [ ] abuse.ch ThreatFox and URLhaus feeds are not ingested. They need the owner's Auth-Key, and their terms may require a paid subscription for commercial use. Decide whether to use them, after reading the current terms.
- [ ] The 2026-12 campaigns (CW-C-0006, CW-C-0007) were added both as `submissions/` files (one per publisher, as intake record) and as merged campaign records. Decide whether accepted submissions stay in `submissions/` or are removed after merge.
- [ ] Add the RSA key fingerprint that Sansec and Report URI both publish for the QuickFetch skimmers. There is no indicator type for a key hash yet (types: domain, eth_address, sha256, marker). Decide on a new type.

## Data backlog (2026-12-24)
- [ ] Find a second independent publisher for the SuperPixel indicators (CW-C-0003). Only Report URI was found.
- [ ] Find the original Jscrambler post on the WebRTC skimmer (21 December). Only press coverage without indicators was found, so nothing was taken from it.
- [ ] Source Defense "Fake analytics" (OpenCart theme file, exfiltration host) and the "jQuery library overlay" skimmer: the pages show no publication date, so they were skipped. Add them if a dated copy is found.
- [ ] QuickFetch: a related SeatEngine-type skimmer host (separate code and key per Sansec) and three IP-only relays were left out (no IP type). Revisit when a second source exists.
