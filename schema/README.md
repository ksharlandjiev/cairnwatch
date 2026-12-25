# Schema notes

The JSON Schema files in this folder are the format. This page explains the optional fields added in December 2026. `schema_version` stays 1: every new field is optional and every record written earlier is still valid. The validator (`tools/validate.mjs`) adds the rules that JSON Schema cannot state.

## Indicator

| Field | Applies to | Rule |
|---|---|---|
| `type` | all | `domain`, `eth_address`, `sha256`, `md5`, `sha1`, `key_sha256`, `marker`, `package`, `prompt_sha256` |
| `role` | all | `attacker_infra`, `contract`, `wallet`, `kit`, `sample`, `key`, `persistence`. Which role fits which type is in `CONTRIBUTING.md` |
| `kind` | `marker` only | `code_string` (default when absent), `path`, `option_or_cron`, `http_marker`, `host_artifact`. A `path` needs a `/` and has no `..` or `//` |
| `version_range` | `package` only | Up to 64 characters from `A-Za-z0-9 < > = ! ~ ^ * . , | _ -` |
| `description` | `prompt_sha256` only, required there | 5 to 160 characters. Plain words about what the prompt does. No quotation marks, back ticks, line breaks or domains. Instruction-like text is rejected |
| `last_seen`, `valid_until` | all | Optional dates, never guessed |

Value formats: `sha256`, `key_sha256` and `prompt_sha256` are 64 lowercase hex characters, `sha1` 40, `md5` 32. A `package` value is `ecosystem:name` in lowercase; the ecosystem is one of `npm`, `pypi`, `openvsx`, `vscode`, `rubygems`, `crates`, `composer`, `wordpress-plugin`, `wordpress-theme`, `skills-registry`, `mcp`, and the name has at most one `/` (an npm scope), no `..`, no URL and is not an IP address.

Confidence is computed, never set: `md5` and `sha1` are always `watch`.

A prompt hash is the SHA-256 of the prompt after Unicode NFKC, lower casing, collapsing white space to single spaces and trimming (`node tools/hash-prompt.mjs`). The prompt itself is never stored.

## Campaign

| Field | Rule |
|---|---|
| `platforms` | Adds `joomla`, `drupal`, `shopware`, `ai-agent`, `npm`, `pypi`, `vscode-extension` |
| `impact` | Adds `supply_chain`, `infostealer`, `loader_or_bot`, `agent_driven` |
| `automation` | Optional. `none`, `llm_assisted` or `agentic` |
| `tooling` | Optional. Up to ten names of frameworks or tools. Scanned like all text |
| `related` | Optional. Up to ten campaign ids. Each must exist in `campaigns/`, none is the record itself |

## Submissions and removals

`submission.schema.json` accepts the same indicator types, the roles `persistence`, the optional `kind`, `version_range` and `description`, and the new platforms. `removal.schema.json` accepts the new indicator types.
