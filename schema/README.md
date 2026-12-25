# Schema notes

The JSON Schema files in this folder are the format. This page explains the optional fields added in December 2026. `schema_version` stays 1: every new field is optional and every record written earlier is still valid. The validator (`tools/validate.mjs`) adds the rules that JSON Schema cannot state.

## Indicator

| Field | Applies to | Rule |
|---|---|---|
| `type` | all | `domain`, `eth_address`, `sha256`, `md5`, `sha1`, `key_sha256`, `marker`, `package`, `prompt_sha256`, `url`, `host_artifact`, `cmdline_pattern`, `user_agent`, `tls_fingerprint`. There is no IP type: IP addresses are not recorded |
| `role` | all | `attacker_infra`, `contract`, `wallet`, `kit`, `sample`, `key`, `persistence`. Which role fits which type is in `CONTRIBUTING.md` |
| `kind` | `marker` (optional), `host_artifact` and `tls_fingerprint` (required) | Marker: `code_string` (default when absent), `path`, `option_or_cron`, `http_marker`, `host_artifact`. A `path` needs a `/` and has no `..` or `//`. Host artifact: `mutex`, `process`, `registry_key`, `scheduled_task`, `service`, `file_path`. TLS fingerprint: `ja3`, `ja3s`, `jarm`, `cert_sha256`. The schema lists all kinds; `tools/validate.mjs` checks which kind fits which type |
| `version_range` | `package` only | Up to 64 characters from `A-Za-z0-9 < > = ! ~ ^ * . , | _ -` |
| `description` | `prompt_sha256` only, required there | 5 to 160 characters. Plain words about what the prompt does. No quotation marks, back ticks, line breaks or domains. Instruction-like text is rejected |
| `last_seen`, `valid_until` | all | Optional dates, never guessed |

Value formats: `sha256`, `key_sha256` and `prompt_sha256` are 64 lowercase hex characters, `sha1` 40, `md5` 32. A `package` value is `ecosystem:name` in lowercase; the ecosystem is one of `npm`, `pypi`, `openvsx`, `vscode`, `rubygems`, `crates`, `composer`, `wordpress-plugin`, `wordpress-theme`, `skills-registry`, `mcp`, and the name has at most one `/` (an npm scope), no `..`, no URL and is not an IP address.

Other value formats: a `url` is `http` or `https`, lowercase domain host (never an IP, never an allow-listed or popular host), a path below the host, no credentials, no query string, no fragment, in normal form. A `host_artifact` value depends on its kind (a registry key starts with a hive, a file path is absolute, no `..`). A `cmdline_pattern` is 8 to 128 and a `user_agent` 8 to 200 printable characters. `ja3` and `ja3s` are 32 lowercase hex characters, `jarm` 62, `cert_sha256` 64.

IP addresses (IPv4 and IPv6, also defanged) are rejected in every value and in every text field. A quote may contain one, but a quote is not a value.

Confidence is computed, never set: `md5`, `sha1`, `ja3`, `ja3s` and `jarm` are always `watch`. Every other type follows the normal rule (two independent publishers for `critical`).

A prompt hash is the SHA-256 of the prompt after Unicode NFKC, lower casing, collapsing white space to single spaces and trimming (`node tools/hash-prompt.mjs`). The prompt itself is never stored.

## Campaign

| Field | Rule |
|---|---|
| `platforms` | Adds `joomla`, `drupal`, `shopware`, `ai-agent`, `npm`, `pypi`, `vscode-extension` |
| `impact` | Adds `supply_chain`, `infostealer`, `loader_or_bot`, `agent_driven` |
| `automation` | Optional. `none`, `llm_assisted` or `agentic` |
| `tooling` | Optional. Up to ten names of frameworks or tools. Scanned like all text |
| `related` | Optional. Up to ten campaign ids. Each must exist in `data/campaigns/`, none is the record itself |
| `scope` | Optional. One or more of `web`, `endpoint`, `cloud_identity`, `software_supply_chain`, `ai_agent`, `network`, `any` |
| `targets` | Optional. One or more of `windows`, `macos`, `linux`, `android`, `ios`, `aws`, `azure`, `gcp`, `entra`, `okta`, `ci_cd`, `container`, `network_device`, `ot_ics`, `ai_agent`, and the web platforms (`opencart`, `prestashop`, `magento`, `woocommerce`, `wordpress`, `shopify`, `joomla`, `drupal`, `shopware`, `generic-php`) |
| `attack_techniques` | Optional. Up to 20 MITRE ATT&CK ids, pattern `T####` or `T####.###` |
| `cve` | Optional. Up to ten objects `{id, patched, advisory}`: `id` like `CVE-2024-12345`, `patched` always `true`, `advisory` an https link to the public advisory. No other field. A CVE id in the text must be listed here |
| `detections` | Optional. Up to ten objects `{kind, url, retrieved, quote}`: `kind` is `sigma`, `yara`, `suricata`, `snort`, `kql` or `spl`; `url` is https; `retrieved` is the date read; `quote` is 4 to 120 characters, never rule text (the validator rejects rule-like quotes). Links only |

## Submissions and removals

`submission.schema.json` accepts the same indicator types, the roles `persistence`, the optional `kind`, `version_range` and `description`, and the new platforms. `removal.schema.json` accepts the new indicator types.

Source tier: every source may carry an optional `tier` (1 to 4). It defaults from the host list `tools/source-tiers.txt` and can only lower trust. See `docs/SOURCE-TIERS.md`.
