# tests

Node 20+, no dependencies, no network calls. Fixtures use the reserved `.test` and `.invalid` names. Run one file with `node tests/<name>.mjs`. CI runs all of them (`.github/workflows/validate.yml`).

| File | What it checks |
|---|---|
| `run.mjs` | Builds a temporary copy of the layout (`data/`, `feeds/`) for each fixture, runs the real tools on it and checks the exit code and the error text. Includes the source tier rules and the removal proof rules. |
| `exports.mjs` | STIX, MISP, CSV, static TAXII, lifecycle dates and the website. |
| `exports-stix.mjs` | STIX attack-pattern objects and the `uses` and `related-to` relationships. |
| `exports-detections.mjs` | Sigma, Suricata, KQL and SPL packs, lookups and the domain blocklist: headers, expiry, no IP addresses, format, and that committed files match a rebuild for the date in `feeds/as-of.txt`. |
| `all-types.mjs` | A fixture (`tests/fixtures/all-types/`) that uses every indicator type, marker kind and optional field. Given a file name, it writes the fixture's STIX bundle, which CI runs through the OASIS validator. |
| `taxii.mjs` | The static TAXII 2.1 layout: required fields, ids, manifest against objects, references. |
| `changelog.mjs` | The monthly change note tool, with fake snapshots and a temporary git repository. |
| `check-removals.mjs` | The removal checker with fake DNS and HTTPS lookups, including the registry statement for packages and the well-known file for URLs and host artifacts. |
| `expire.mjs` | The stale value tool: dry run, `--apply`, `--retire`, `--out`. |
| `quality-report.mjs` | The quality report. |
| `connectors.mjs` | The Sentinel, Splunk and OpenCTI examples in dry-run mode and with a fake HTTP function. |
| `readme.mjs` | The numbers in `README.md` match the data, and the README is at most 80 lines. |
