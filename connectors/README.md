# Connector examples

Small examples that move Cairnwatch data into a SIEM or a threat-intelligence platform. They are starting points, not finished integrations. Each one has a dry-run mode that needs no network and no credentials, and `tests/connectors.mjs` tests that mode.

| Folder | What it does | Network |
| --- | --- | --- |
| `sentinel/` | `upload-indicators.mjs` uploads STIX indicators to Microsoft Sentinel with the Upload Indicators API | Only with `--send` |
| `splunk/` | `build-lookup.mjs` writes lookup CSV files; `transforms.conf` and `savedsearches.conf` use them | Never |
| `opencti/` | A note on reading the static TAXII 2.1 files into OpenCTI | None (a note) |

Rules for all of them:
- Expired values (a `valid_until` before today) are never sent or written. A value with no `valid_until` is "not known" and is kept.
- No credentials are stored in code. Secrets come from the environment.
- IP addresses are never recorded in Cairnwatch. The examples refuse a payload that contains one.
- A match is a lead. `critical` means two independent publishers or a held sample. `watch` means one public source.

None of these was run against a live Sentinel, Splunk or OpenCTI. The Phase 5 pilot in `docs/ROADMAP.md` covers that test.
