# Cairnwatch

An open, machine-readable database of compromise campaigns against any system, with sourced indicators and plain check and respond steps.

Current data: 23 campaigns, 404 indicators (82 critical, 322 watch). Get the [latest release](https://github.com/ksharlandjiev/cairnwatch/releases/latest). Website: https://ksharlandjiev.github.io/cairnwatch/

Markers on the trail, left for those who come after.

## Use it
- Feeds, in `feeds/` and attached to every release:
  - Plain lists per indicator type: `feeds/indicators/`, and `indicators.json` with the sources.
  - STIX 2.1 (`feeds/stix-2.1/`), MISP (`feeds/misp/`), CSV (`feeds/csv/`).
  - Static TAXII 2.1 on the website, under `/taxii2/`.
  - Sigma, Suricata, KQL and SPL packs: `feeds/detections/`.
  - Domain blocklist and RPZ zone: `feeds/blocklists/`.
- Read a campaign: `data/campaigns/CW-C-NNNN.json`, or its page on the website.
- Follow a guide: `guides/` has check and fix steps for site owners and hunt and respond playbooks for enterprises.
- Scan with the rule pack: `node tools/to-ruleset.mjs > rules.json`.

## Contribute
Add one file to `data/submissions/` and open a pull request. Code decides what gets in, and no person reviews submissions. People and AI agents are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and, for agents, [AGENTS.md](AGENTS.md).

## Rules in brief
- Every value has a public source with a link, a date and a short quote that contains the value.
- No victim sites, and no names of customers or vendors.
- No IP addresses, in any field.
- No shared or popular services.
- No details of unpatched flaws.
- No raw prompts, only a hash and a description.

## Limits
- A listing is not proof that a system is affected.
- Absence from the list is not proof that a system is fine.
- The database never calls anything safe or clean.

## More
[docs/REFERENCE.md](docs/REFERENCE.md) (layout, formats, indicator types, confidence levels, verdict words, popularity check, downloads), [docs/ROADMAP.md](docs/ROADMAP.md), [GOVERNANCE.md](GOVERNANCE.md), [SECURITY.md](SECURITY.md), [LICENSE.md](LICENSE.md).
