# TODO

Open work only. History is in git, the monthly notes in `feeds/changes/` and the release notes.

## Owner decisions
- [ ] Legal review of takedown claims and attribution, and before which phase (`docs/ROADMAP.md` section 6).
- [ ] `scope` as one value or a list per campaign (the schema holds a list today).
- [ ] Whether connectors stay in this repository or move to separate ones.
- [ ] Which SIEM is used for the live test, and approval of the announcement text.
- [ ] Name the maintainers and approve the dispute rule in `GOVERNANCE.md` (a marked placeholder is there).
- [ ] Whether ATT&CK mapping is required for every campaign or only for enterprise scopes.
- [ ] Trademark search for "Cairnwatch" (UKIPO, EUIPO, USPTO).
- [ ] Outside contact, each needs a yes: abuse.ch ThreatFox (critical indicators), offering the MISP feed to the MISP community, YARA rules for kit markers.
- [ ] abuse.ch ThreatFox and URLhaus are not ingested. They need the owner's Auth-Key and their terms may require a paid subscription for commercial use. Decide after reading the current terms.
- [ ] Publish a write-up of the December 2026 OpenCart incident before any of its indicators or sample hashes can enter the database.
- [ ] Keep accepted files in `data/submissions/` after the merge, or delete them. Today they stay.
- [ ] Removal checker `kept` rule: it sets `kept` after 7 days without asking a person. Confirm this, or make the checker only remove and let a maintainer set `kept`.
- [ ] Removal checker and dead hosts: a request with a proof token and a host that refuses connections is inconclusive, so it expires after 14 days and the value is removed. Confirm this default.
- [ ] Where the removal checker runs on a schedule (a maintainer machine).

## Roadmap (`docs/ROADMAP.md`)
- [ ] Phase 5: run the exports against live ingestion in a real SIEM and write the result in the monthly note.
- [ ] Phase 6: a first outside contribution passes the code checks.

## Next steps
- [ ] Tag `v0.5.0` after the restructure PR is merged. Paste the path mapping from the PR into the release notes.
- [ ] Regenerate `feeds/changes/2026-12.md` after the last merge of December: `node tools/build-changelog.mjs 2026-12`.
- [ ] Test the TAXII layout and the STIX bundle against Microsoft Sentinel and OpenCTI. GitHub Pages cannot send the TAXII media type, so strict clients refuse it (`guides/taxii-media-type.md`).
- [ ] Quote check job: fetch each source and confirm the quote. Not built.
- [ ] YARA and short JS or DOM snippet patterns for injected loaders (owner yes first).
- [ ] A type or role for the way into a site: modified template file, rogue plugin, injected script hash, database setting that holds code. Only `marker` covers part of this today.
- [ ] Network-signature type: fixed WebSocket key and TCP ports (CW-C-0012), request header and paths (CW-C-0013), URI path tokens (CW-C-0014).
- [ ] Detection kind `xql` for the Cortex hunting queries Unit 42 publishes for CW-C-0019.
- [ ] `impact` value for download substitution and for package supply chain (CW-C-0012 uses `visitor_malware_clickfix` and `backdoor`). `platforms` value for developer tools, extensions, packages and agent skills (CW-C-0012, 0013, 0015, 0016, 0017 use `any`).

## Data backlog
Values the schema can hold now but are not listed yet:
- [ ] Packages: PyPI `pyxcp` 0.31.1 and 0.31.2 (CW-C-0016). PyPI `pymilvus` 3.0.6 and TestPyPI 3.1.0rc122 (CW-C-0017). The 16 Open VSX extension ids from Unit 42 (CW-C-0015). The malicious skill repositories, skill names and `-kit` hosts from JFrog and SafeDep (CW-C-0013).
- [ ] MD5 for CW-C-0014: the fake plugin ZIP, `cache-rebuild.php` and `wp-object-cache-ext.php` (Wordfence lists MD5 only).
- [ ] Host artifacts: the bot install path and scheduled task names (CW-C-0012), the plugin file paths (CW-C-0014, CW-C-0018). Not `dxgibudget.exe` (CW-C-0013): the name copies a real Windows component.

Second source wanted (single-source values stay `watch`):
- [ ] CW-C-0003: SuperPixel values. Searched 2026-12-25: only Report URI and a forum repost.
- [ ] CW-C-0009 and CW-C-0010: `magadisi.com`, the GTM container ids, the MasB hashes, `imgindexer.com`, `rum-metrics.com`, `ssl.guardhub.info`, `_clar_ng` and the RTCGnaw hash.
- [ ] CW-C-0013: contract, two fallback domains, six hashes.
- [ ] CW-C-0014 and CW-C-0018: Wordfence-only values.
- [ ] CW-C-0015, 0016, 0017: hashes.
- [ ] CW-C-0019: NemesIIS hashes and domains. CW-C-0020: DFIR Report hashes. CW-C-0021 and CW-C-0023: all Kaspersky hashes.
- [ ] CW-C-0022: the Google Threat Intelligence Group report on the same actors (published 2026-08-06) lists about 75 phishing domains. It is older than the 60 day window of the pilot. Decide whether to add it.

Held back, with the reason:
- [ ] CW-C-0006: a related SeatEngine-type skimmer host (separate code and key per Sansec) and three IP-only relays. Revisit when a second source exists.
- [ ] CW-C-0008: the shared RSA key is published as a SHA-256 of the Base64 string, not of the DER encoding that `key_sha256` needs. Needs the DER hash from a source. Also held back: a staged look-alike domain with empty DNS records and a Google look-alike host, for lack of an observed role. The Report URI page lists 9 domains in its text and 26 in its feed list; all 26 were taken from the feed list.
- [ ] Guardio PartyLine: the hash of the shared string table is not a file hash, and the fingerprint, JARM value and certificate subject need the matching types.
- [ ] CW-C-0011: Wordfence's fake-plugin post mentions generated domains in the plugin code without naming them.
- [ ] CW-C-0012 and CW-C-0013 share one bot (four domains, mutex, ports). The domains are held in CW-C-0012 only. Revisit if a source says the operations differ.
- [ ] CW-C-0015: the Unit 42 page shows no publication date. 2026-12-15 comes from search metadata and press coverage. Confirm on the page.
- [ ] CW-C-0019: the ransom note hash (a note, not a sample), paths and task names with a random part, the header name that changes every run, the hidden administrator account name, and URLs listed without a scheme.
- [ ] CW-C-0020: Wasabi storage hosts (shared) and the Restic tool, which no type fits. The Zerologon CVE has no vendor advisory link in the report.
- [ ] CW-C-0021: only SHA-1 hashes are given. The file names (rpcbind, saslpasswd32, picl, test1) are normal names. The listening port and secret are not recorded. Check whether Kaspersky or a second publisher gives sha256.
- [ ] CW-C-0022: one domain only. The user agent is the python-requests default, which normal software sends.
- [ ] CW-C-0023: only MD5 hashes. 30 of the 34 samples point to IP addresses only. The domains in the report are shared services. The one proof of concept sample is left out.
- [ ] IP addresses are never recorded. Left out for that reason: the PyMilvus exfiltration address, the Unit 42 payload and C2 addresses (CW-C-0015), the bot server addresses (CW-C-0012). CW-C-0017 has hashes only.
