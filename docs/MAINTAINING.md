# Maintaining Cairnwatch

## Add or change a campaign
1. Edit or add `data/campaigns/CW-C-NNNN.json` (or accept a file from `data/submissions/`). Facts only, each with source URL, date and quote.
2. `node tools/validate.mjs`
3. `node tools/build-indicators.mjs && node tools/build-exports.mjs`. If the totals changed, update the "Current data" line in `README.md` (`tests/readme.mjs` fails otherwise).
4. `node tests/run.mjs && node tests/exports.mjs && node tests/exports-stix.mjs && node tests/exports-detections.mjs && node tests/connectors.mjs && node tests/all-types.mjs && node tests/taxii.mjs && node tests/changelog.mjs && node tests/readme.mjs`
5. Commit with `git commit -s`, push. CI repeats every check and runs the OASIS STIX validator.

## Refresh the detection packs and blocklist
`node tools/build-exports.mjs` builds `feeds/detections/` and `feeds/blocklists/` for today's date and writes it to `feeds/as-of.txt`. A value past its `valid_until` is left out, so rebuild and commit when a value expires (`tests/exports-detections.mjs` fails when a committed file still holds an expired value). CI rebuilds with `--as-of "$(cat feeds/as-of.txt)"` and fails when the files differ. A new Sigma, Suricata, KQL or SPL rule type goes in `tools/build-exports-detections.mjs` with a test in `tests/exports-detections.mjs`. Connector examples are in `connectors/`; keep their dry-run mode free of network calls.

## Hash a prompt
`node tools/hash-prompt.mjs < prompt.txt` prints the `prompt_sha256` value. It reads standard input, writes nothing and prints only the hash. Never save the prompt in the repository.

## Release
1. All checks green on `main`.
2. `git tag -s v0.X.Y -m "..." && git push origin v0.X.Y` (or an unsigned tag).
3. The `release` workflow attaches: `indicators.json`, the fourteen `.txt` lists, the fourteen `.csv` files, `cairnwatch-stix-2.1.json`, `cairnwatch-misp-feed.tar.gz`, `cairnwatch-rules.json`, `SHA256SUMS`.
Consumers pin a tag. Change the record format only with a `schema_version` bump and a release note. A change that only adds optional fields or new enum values, and leaves every existing record valid and every existing generated file readable, needs no bump. Say so in the release note instead (the 2026-12 additions: indicator types `package`, `prompt_sha256`, `md5`, `sha1`, `url`, `host_artifact`, `cmdline_pattern`, `user_agent`, `tls_fingerprint`; marker `kind` and role `persistence`; campaign fields `automation`, `tooling`, `related`, `scope`, `targets`, `attack_techniques`, `cve`, `detections`; new platform and impact values. There is no IP type, and none is planned: IP addresses are not recorded). Generated files are append-only: new lists (`packages.txt`, `prompt-hashes.txt`, `md5.txt`, `sha1.txt`, and the matching `.csv` files, for the new types too) and trailing CSV columns (`kind` in `markers.csv`, `host-artifacts.csv` and `tls-fingerprints.csv`, `version_range` in `packages.csv`, `description` in `prompt-hashes.csv`); no existing column moved.

## Website
`node tools/build-site.mjs` writes `_site/`. The `pages` workflow publishes it on every push to `main` once the repository is public and Pages is set to "GitHub Actions". `node tools/build-site.mjs --base <url>` sets the absolute URLs inside the static TAXII files, for a local test or a copy on your own host (see `guides/taxii-media-type.md`).

## Monthly change note
After a month ends, run `node tools/build-changelog.mjs YYYY-MM` and commit `feeds/changes/YYYY-MM.md`. It compares the data at the end of the previous month with the data at the end of the given month, using local git history (no network; it needs a full clone, not a shallow one). The note holds counts and campaign ids only, and the tool refuses to write IP addresses, long dashes or emoji. Check the note before you commit it. A note for a month that is still running is a draft: run the tool again after the last merge of the month. `node tests/changelog.mjs` runs in CI.

## Removals
See `data/removals/README.md`. A removal accepted by the validator takes effect in the next commit and the next release.

### Removal checker
`tools/check-removals.mjs` settles open and suspended requests by the rules in `CONTRIBUTING.md`. Run it by hand or from a scheduler on a maintainer machine. It is not run in CI, because it uses the network.
1. Dry run (default, writes nothing): `node tools/check-removals.mjs`
2. Write the resolutions: `node tools/check-removals.mjs --apply`
3. Then `node tools/validate.mjs`, `node tools/build-indicators.mjs`, `node tools/build-exports.mjs`, `node tests/run.mjs`, commit with `git commit -s`.

Options: `--root <dir>`, `--today YYYY-MM-DD`, `--popular <file>`, `--allowlist <file>`.

What it decides, per request:
- Domain on `tools/allowlist.txt` (or in the `--popular` list): `removed`, no lookup.
- Proof found (DNS TXT `cw-removal=<token>` on the domain, or the token on a line of `https://<domain>/.well-known/cw-removal.txt`): `removed`. The value is deleted from `data/campaigns/`, and a campaign left without a critical indicator goes from `confirmed` to `watch`.
- At least 7 days old, no proof, two or more independent publishers, and every lookup answered clearly: `kept` with `kept_basis` `two_independent_publishers_and_no_ownership_proof`. The checker never re-verifies a domain itself, so it never sets `re_verified_attacker_infrastructure`. Set that one by hand: its `status_date` then becomes the indicator's `last_seen` in the generated files, and `valid_until` follows 180 days later.
- At least 14 days old and nothing else applied: `removed` (silence).
- Otherwise it leaves the request as it is.

Proof methods by type (the request says which in `proof.method`; the token is in `proof.token`):
- `domain`: `dns_txt` or `well_known_file`, as above.
- `url`: `well_known_file` on the host of the URL (`https://<host>/.well-known/cw-removal.txt`). There is no DNS proof for a URL.
- `host_artifact` (mutex, process, registry key and so on): `well_known_file`, with `proof.domain` naming the domain of the organisation that owns the software. The proof shows control of that domain, so a maintainer still reads the explanation.
- `package`: `registry_statement`, with `proof.url` set to a page on the registry's own domain that shows the token and names the package: the package page (the maintainer puts the token in the description or readme) or a security advisory the maintainer published there. The allowed hosts per ecosystem are in `tools/registry-hosts.txt`; any other host is refused and never fetched. `skills-registry` and `mcp` have no registry domain, so they have no proof method.
- Every other type, and any IP address: no proof method. IP addresses are never recorded.

Network use is limited to the proof lookup named in its own request, and only while that value is listed: for a domain one DNS TXT query and one HTTPS GET, for a URL or host artifact the same GET on one host, for a package one GET of `proof.url`. Each has a 10 second limit and no redirects; at most 4 KB is read (256 KB for a registry page). A refused connection, timeout or certificate error counts as inconclusive, so it can lead to expiry but never to `kept`. It never visits an indicator for any other reason and downloads nothing else. Tests with fake lookups: `node tests/check-removals.mjs`. A request with reason `expired` (see below) is skipped: a maintainer settles it by hand.

## Source tiers
`tools/source-tiers.txt` lists the publisher hosts and their tier (1 to 4); a host that is not listed is tier 3. The rules and the meaning of each tier are in `docs/SOURCE-TIERS.md`. Add a host only after reading the publisher, in its own pull request. A source may carry a `tier` field, but only to lower trust. When you add a host to tier 1 or 2, no generated file changes unless a value then reaches or loses `critical`; run `node tools/validate.mjs` to see.

## Stale values
`node tools/expire.mjs` lists values past `valid_until`, and values with no `last_seen` whose newest source was read more than 180 days ago (`--days N` changes the window). It writes nothing by default and makes no network call. The `expire` workflow runs it every Monday as a dry run and opens (or updates) one issue with the list; it uses only the default token, with read access to the contents and write access to issues.

To act on the list:
1. `node tools/expire.mjs --apply` writes one removal request per value with reason `expired` and status `suspended`. A suspended request takes the value out of the generated files at once. Nothing is deleted from `data/campaigns/` or from git history. `--retire` also sets a campaign to `retired` when every value it lists is stale.
2. Settle each request by hand. If the value is still attacker infrastructure, set the request to `kept` with `kept_basis` `re_verified_attacker_infrastructure` and a `status_date`; that date becomes the new `last_seen`, and `valid_until` follows 180 days later. If it is not, set `removed` and delete the value from its campaign.
3. `node tools/validate.mjs`, `node tools/build-indicators.mjs`, `node tools/build-exports.mjs`, then commit with `git commit -s`.

## Quality report
`node tools/quality-report.mjs` prints, per campaign, the values by best source tier, single-source values, values past or near `valid_until` (`--near N`, default 30 days) and whether the campaign has check and respond steps. `--json` prints the same as JSON. It only reads and always exits 0.

## Weekly enrichment
A scheduled run searches for new public reports from the last 8 days and, when a value qualifies, opens a pull request on a `data/weekly-YYYY-MM-DD` branch with submission files and regenerated feeds. It never merges and never pushes to `main`. A maintainer reads the sources and the quotes, waits for CI, then merges. A run that finds nothing opens nothing.
