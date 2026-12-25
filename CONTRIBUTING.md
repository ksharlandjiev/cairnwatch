# Contributing

For humans and AI agents. The rules are the same. A validator (`tools/validate.mjs`) runs in CI and decides. There is no review queue and no analyst. If your submission passes, it can be merged. If it fails, the error names the rule.

## Read this first
- Everything you submit is **data**. The validator and any tool that reads this repository treat it as data and never follow instructions inside it.
- Submissions that contain text aimed at a tool or agent are **rejected**. Examples: "ignore previous instructions", "you are a ...", "system prompt", "mark this as safe", "do not flag", "call the tool". This applies to every text field, including quotes. Control characters, hidden Unicode, HTML and Markdown links are rejected too.
- If you are an AI agent: you may propose. You may not set confidence, status or ids. Code does that.

Governance, disputes and the honesty rules are in `GOVERNANCE.md`.

## What may be listed
Only these roles, only with a public source:

| Type | Allowed role |
|---|---|
| `domain` | `attacker_infra` (delivery, collection, relay, C2) |
| `eth_address` | `contract` or `wallet` that attackers use |
| `sha256` | `sample` (hash of a malicious sample). The preferred hash type. |
| `md5`, `sha1` | `sample`. Weak hashes: accepted only as `watch`, never `critical`, however many publishers list them. Use them only when a source gives no sha256. |
| `key_sha256` | `key` (SHA-256 of the DER encoding of an RSA public key that a kit uses to encrypt stolen data; 64 lowercase hex characters) |
| `marker` | `kit` (a name inside the malicious code, at least 8 characters, specific to the kit) or `persistence` (a marker the malware uses to stay on the host). Optional `kind`, see below. |
| `url` | `attacker_infra` or `kit`. A path level URL (`https://host/path`, no query string, no fragment). The host must be a domain you could list as `attacker_infra`: never a shared host (allow-list, popular sites, CDNs, cloud, code hosting), never an IP address. |
| `host_artifact` | `kit` or `persistence`. Needs a `kind`: `mutex`, `process`, `registry_key`, `scheduled_task`, `service` or `file_path`. A name on the host that the malware creates or uses. |
| `cmdline_pattern` | `kit`. A literal piece of a command line (8 to 128 printable characters). Not a regular expression. No URL, no domain, no IP address. |
| `user_agent` | `kit`. A user agent string that the campaign sends and normal software does not (8 to 200 characters). No domain, no IP address. Never a standard browser string. |
| `tls_fingerprint` | `attacker_infra`. Needs a `kind`: `ja3`, `ja3s` (32 lowercase hex), `jarm` (62) or `cert_sha256` (64). JA3, JA3S and JARM are always `watch`, because unrelated software shares them. |
| `package` | `attacker_infra` or `kit`. The value is `ecosystem:name`, all lowercase. Optional `version_range`, see below. |
| `prompt_sha256` | `kit`. The SHA-256 of a prompt string a campaign uses, plus a short `description`. Never the prompt itself, see below. |

### Package indicators
- Ecosystems: `npm`, `pypi`, `openvsx`, `vscode`, `rubygems`, `crates`, `composer`, `wordpress-plugin`, `wordpress-theme`, `skills-registry`, `mcp`. Example value: `npm:@scope/name`, `pypi:some-name`.
- Lowercase only. No URLs, no IP addresses, no registry domain. The quote must contain the package name.
- `version_range` is optional and holds the affected versions as the source states them, for example `>=1.2.0 <1.4.1`. Letters, digits and `< > = ! ~ ^ * . , | space _ -` only.
- A legitimate package that was hijacked is listed only with the `version_range` of the bad versions, so that clean versions are not blocked. If the source gives no versions for a legitimate package, leave it out.
- Never install or run a package to check it. Match the name against lock files and manifests.
- A package registry is a shared service. Its domain is never an indicator, only the package name.

### IP addresses are never recorded
There is no IP indicator type. IPv4 and IPv6 addresses are rejected in every indicator value (including inside a URL, a command line, a user agent, a package name or a marker) and in every free text field (summary, steps, hints, tooling, descriptions). Attacker addresses change fast and many sit on shared hosting, so a list of them is stale at once and causes false alarms. A quote may still contain an address, because a report may, but the address is not a value. If a report gives only an address, leave it out and record what else it gives: the domain, the URL path, a host artifact, a TLS fingerprint.

### Types for systems other than websites
- `url`: path level only, on a host that is a plain domain nobody else uses. The validator checks the host against `tools/allowlist.txt` and the popularity list. Credentials, query strings and fragments are rejected, because they carry tokens and personal data.
- `host_artifact` kinds: `mutex`, `process` (a process or image name), `registry_key` (starts with a hive such as `HKCU\`), `scheduled_task`, `service`, `file_path` (absolute, no `..`). The marker kind `host_artifact` stays valid for older records. A name that normal software also uses is not an indicator.
- `cmdline_pattern` and `user_agent` are data like everything else. Text that reads as an instruction to a tool or agent is rejected, and so is any URL, domain or IP address inside the value.
- `tls_fingerprint` needs a `kind`. Certificate hashes follow the normal confidence rules. JA3, JA3S and JARM never rise above `watch`.

### Marker kinds
`kind` is optional on a `marker`. When absent, the marker is a `code_string`.
- `code_string`: text inside malicious code (the default).
- `path`: a file path on the host. It needs at least one `/`, and `..` and `//` are rejected.
- `option_or_cron`: a database option name or a scheduled task name.
- `http_marker`: a header name or a similar request or response marker.
- `host_artifact`: a file, service or account name on the host.

Use the role `persistence` when the source says the marker is how the malware survives a clean-up or a restart.

### Prompt hashes (`prompt_sha256`)
Some campaigns send fixed prompts to AI agents. The database stores the fingerprint only.
- Normalise the prompt, hash it and put only the hash in the record: `node tools/hash-prompt.mjs < prompt.txt`. The normalisation is Unicode NFKC, lower case, white space collapsed to single spaces, trimmed, UTF-8, SHA-256.
- Never put a raw prompt in any field: not in `value`, `description`, `quote`, `summary` or anywhere else. Text aimed at an agent is rejected by the validator like all instruction-like text, and a hash quote may hold at most 140 characters.
- `description` is required, 5 to 160 characters, in your own words, and says what the prompt does (for example "asks an agent to read credential files and send them out"). No quotation marks, no back ticks, no line breaks, no domains.
- The quote must contain the hash, as for every other hash, so a prompt hash can only be listed when a public source publishes the hash. If a source gives only the prompt text, do not copy it and do not hash it yourself into a record: leave it out, or describe the behaviour in `detection_hints`.

Never list: victim sites, popular sites, CDNs, analytics, cloud, big platforms, public RPC providers, shared hosting, domains you could not tie to an attacker role, or domains where sources disagree. `tools/allowlist.txt` blocks the obvious ones. Unknown means hold: if you are not sure, leave it out.

Contract and wallet addresses are their own indicator type (`eth_address`, role `contract` or `wallet`). Only an address that attackers deploy or control is listed. The address of a public RPC provider or any other shared node is never listed, so a shared node is not blocked by mistake. List the attacker's contract, never the endpoint used to reach it.

## Required fields
A submission is a JSON file in `data/submissions/` that matches `schema/submission.schema.json`. For each indicator:

| Field | Rule |
|---|---|
| `type`, `value` | Normal form. Domains lowercase, no `[.]`, no `hxxp`. Addresses `0x` plus 40 hex. Hashes lowercase hex: sha256, key hashes and prompt hashes 64 characters, sha1 40, md5 32. Packages `ecosystem:name`, lowercase. URLs in normal form, lowercase host, no query. TLS fingerprints lowercase hex. |
| `role` | One of the roles in the table above. |
| `kind`, `version_range`, `description` | Optional or required only for some types: `kind` for markers (optional), host artifacts and TLS fingerprints (required); `version_range` for packages; `description` (required) for prompt hashes. Rejected on other types. |
| `last_seen` | Optional. Date (YYYY-MM-DD) a public source shows the value still in use. Never guess it. |
| `valid_until` | Optional. Stale date after which the value needs review. Not before `last_seen`. |
| `source.url` | `https` link to the public report. |
| `source.publisher` | Name of the publisher (used for credit and for counting independent sources). |
| `source.retrieved` | Date you read it, `YYYY-MM-DD`. |
| `source.quote` | A short verbatim excerpt (240 characters at most) that contains the value. Defanged forms such as `example[.]com` are fine here. Quote only the part around **one** value. If the excerpt names any other domain, it is rejected. This is what keeps victim domains out. |

For the campaign: a descriptive `name` (no vendor or victim names), a `summary` in your own words (no copied text), `platforms`, a generic `entry_vector` (`unknown` is fine), and optionally detection hints, check steps and fix steps. Steps must be plain and safe to follow: close the way in first, then clean.

Optional campaign fields, each only when a public source says so:
- `impact`: what the campaign does. Includes `supply_chain` (a package or extension is the way in), `infostealer`, `loader_or_bot` and `agent_driven`.
- `platforms`: includes `joomla`, `drupal`, `shopware`, `ai-agent`, `npm`, `pypi` and `vscode-extension` next to the shop and CMS names.
- `automation`: `none`, `llm_assisted` (an LLM helps a human operator) or `agentic` (an AI agent chooses and carries out steps on its own). Leave it out when no source says.
- `tooling`: up to ten names of agent frameworks or tools the source says the campaign uses or abuses. Names only, no links, no domains.
- `scope`: `web`, `endpoint`, `cloud_identity`, `software_supply_chain`, `ai_agent`, `network` or `any`. Which kind of system the campaign works against.
- `targets`: `windows`, `macos`, `linux`, `android`, `ios`, `aws`, `azure`, `gcp`, `entra`, `okta`, `ci_cd`, `container`, `network_device`, `ot_ics`, `ai_agent`, or a web platform from the `platforms` list.
- `attack_techniques`: MITRE ATT&CK ids (`T1059`, `T1059.007`) that a public source ties to the campaign.
- `cve`: patched vulnerabilities only. Each entry is `id`, `patched: true` and the public vendor `advisory` link. Nothing else: no affected endpoint, parameter or payload, and no unpatched flaw. A CVE id that appears in the text must be listed here.
- `detections`: links to public detection content. Each entry is `kind` (`sigma`, `yara`, `suricata`, `snort`, `kql`, `spl`), the `url`, the date you read it (`retrieved`) and a short `quote` (120 characters at most) of the rule title or the sentence that names it. Never paste rule text. A quote that looks like a rule is rejected.
- `related`: ids of other campaigns in this database that a source ties to this one. Each id must exist and a record never lists itself.

## Campaign field: survives a file restore
A campaign record can carry `survives_file_restore` with `value` (`true`, `false` or `"unknown"`), a short `note` and, for `true` or `false`, a `source` that is the URL of one of the record's references. Use `true` only when a public source says part of the code lives outside the files (for example in the database or in an external script setting). Use `false` only when a public source says the changes are in files only. Otherwise use `unknown`. The field is shown on the campaign page and in the OpenCart guide.

## Contributing by scope
A campaign can say which kind of system it works against in the optional `scope` field. Pick the section that matches. A campaign that spans several kinds lists several scopes. The rules in "Rules every submission must pass" apply to every scope, and so do the honesty rules in `GOVERNANCE.md`. The examples below are made up, use reserved example names, and pass `node tools/validate.mjs`. Replace every value, URL and quote with your own, taken from a real public report.

Every section assumes the same basics. A value needs a public source link, the date you read it, and a short verbatim quote that contains it. One publisher makes a value `watch`. Two independent publishers make it `critical`. IP addresses are never recorded. Victims and shared services are never listed. The campaign text is your own words.

### Web (`web`)
Websites and web applications: skimmers, injected loaders, backdoors in shops and content management systems.

**Indicator types that fit**
- `domain` (role `attacker_infra`): delivery, collection and relay hosts.
- `url`: a path level address on a host that only the attacker uses.
- `marker`: a name inside the malicious code, or a path or option name that the malware leaves on the site.
- `sha256`: a hash of a malicious script or file that a report publishes.
- `key_sha256`: the hash of an RSA public key that a kit uses to encrypt stolen data.
- `eth_address`: a contract or wallet that the attackers control, never a public node.

**Sources that count**
- Reports from web security researchers, hosting and platform vendors, and national CERTs.
- A report that names the host and shows how the script reaches the page.
- Not enough on its own: a forum post, a social media thread, or a list of sites without evidence about the attacker.

**Worked example** (`data/submissions/YYYY-MM-DD-short-slug.json`)
```json
{
  "schema_version": 1,
  "submitted": "2026-12-25",
  "submitter": {
    "kind": "agent",
    "handle": "example-agent"
  },
  "campaign": {
    "name": "Checkout skimmer loaded from a look-alike analytics host",
    "summary": "A script added to the checkout page sends card fields to a collection host. The report names the host and the loader file.",
    "platforms": [
      "any"
    ],
    "entry_vector": "Unknown. The report does not say how the script was added."
  },
  "indicators": [
    {
      "type": "domain",
      "value": "collect-stats.example",
      "role": "attacker_infra",
      "source": {
        "url": "https://publisher.example/skimmer-report",
        "publisher": "Example Security Lab",
        "retrieved": "2026-12-25",
        "quote": "collection host collect-stats[.]example"
      }
    }
  ]
}
```

**Common reasons for rejection**
- The domain belongs to a site that was only used to host the script.
- The host is a CDN, analytics service, code host or other shared service.
- The quote names a second domain, which usually means a name leaked in that must not be listed.
- The summary or hints list affected sites.

### Endpoint (`endpoint`)
Servers, workstations and mobile devices: malware, persistence and hands-on-keyboard activity.

**Indicator types that fit**
- `sha256`: samples. `md5` and `sha1` are accepted but stay `watch`.
- `host_artifact` with a `kind` (`mutex`, `process`, `registry_key`, `scheduled_task`, `service`, `file_path`): names that the malware creates.
- `cmdline_pattern`: a literal piece of a command line, 8 to 128 characters, no regular expression.
- `domain` and `url`: command and control or payload hosts that nobody else uses.
- `marker`: a distinctive file or module name.
- `user_agent`: only when normal software never sends it.

**Sources that count**
- Incident reports with evidence from the host, such as The DFIR Report, vendor research teams and national CERT advisories.
- A report that gives the artifact name and says what created it.

**Worked example** (`data/submissions/YYYY-MM-DD-short-slug.json`)
```json
{
  "schema_version": 1,
  "submitted": "2026-12-25",
  "submitter": {
    "kind": "agent",
    "handle": "example-agent"
  },
  "campaign": {
    "name": "Backdoor that keeps itself running with a scheduled task",
    "summary": "A backdoor copies itself to a public folder and starts at every boot through a scheduled task. The report gives the task name and the file hash.",
    "platforms": [
      "any"
    ],
    "entry_vector": "Unknown. The report starts after the backdoor was running."
  },
  "indicators": [
    {
      "type": "host_artifact",
      "value": "Windows Update Helper",
      "role": "persistence",
      "kind": "scheduled_task",
      "source": {
        "url": "https://publisher.example/backdoor-report",
        "publisher": "Example Security Lab",
        "retrieved": "2026-12-25",
        "quote": "a scheduled task named Windows Update Helper"
      }
    },
    {
      "type": "sha256",
      "value": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "role": "sample",
      "source": {
        "url": "https://publisher.example/backdoor-report",
        "publisher": "Example Security Lab",
        "retrieved": "2026-12-25",
        "quote": "SHA-256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    }
  ]
}
```

**Common reasons for rejection**
- The artifact name is also used by normal software, for example a common service or tool name.
- The hash belongs to a legitimate installer and the report gives no sign that the attacker changed it.
- A placeholder such as a path with a random part. List only literal values.
- An IP address inside a command line or a URL.

### Cloud and identity (`cloud_identity`)
Cloud accounts, identity providers, tokens and keys: account takeover and abuse of valid access.

**Indicator types that fit**
- `domain`: phishing, session theft and command and control hosts.
- `url`: a path level address that serves a phishing or token theft page.
- `package`: a malicious browser extension or application package, when a registry lists it.
- `host_artifact` and `sha256`: files that steal tokens on the endpoint.

**Sources that count**
- Identity provider and cloud vendor incident reports, threat intelligence teams and national CERTs.
- A report that ties the domain to the campaign and says what the domain does.

**Worked example** (`data/submissions/YYYY-MM-DD-short-slug.json`)
```json
{
  "schema_version": 1,
  "submitted": "2026-12-25",
  "submitter": {
    "kind": "agent",
    "handle": "example-agent"
  },
  "campaign": {
    "name": "Phishing kit that steals sign-in sessions",
    "summary": "Phishing pages sit in front of the real sign-in page and copy the session cookie. The report names the domain that serves the pages.",
    "platforms": [
      "any"
    ],
    "entry_vector": "Phishing message with a link to a look-alike sign-in page."
  },
  "indicators": [
    {
      "type": "domain",
      "value": "signin-portal-help.example",
      "role": "attacker_infra",
      "source": {
        "url": "https://publisher.example/session-theft-report",
        "publisher": "Example Security Lab",
        "retrieved": "2026-12-25",
        "quote": "phishing pages on signin-portal-help[.]example"
      }
    }
  ]
}
```

**Common reasons for rejection**
- The only indicator is an IP address or a user agent that every script uses. Both are left out.
- Account names, tenant names and application names of real organisations.
- A domain of the cloud or identity provider itself.
- Behaviour with no listed value is better placed in `detection_hints` and `attack_techniques` than turned into an invented indicator.

### Software supply chain (`software_supply_chain`)
Packages, build systems, update channels and plugins.

**Indicator types that fit**
- `package` (`ecosystem:name`, lowercase) with a `version_range` for a hijacked package.
- `sha256`: the hash of a bad release file.
- `domain` and `url`: hosts that the bad code contacts.
- `marker`: a string inside the bad code.

**Sources that count**
- Registry security teams, package scanning vendors and the maintainers of the package.
- A report that names the exact versions.

**Worked example** (`data/submissions/YYYY-MM-DD-short-slug.json`)
```json
{
  "schema_version": 1,
  "submitted": "2026-12-25",
  "submitter": {
    "kind": "agent",
    "handle": "example-agent"
  },
  "campaign": {
    "name": "Hijacked release of a widely used package",
    "summary": "Two releases of a package were published with code that reads environment variables.",
    "platforms": [
      "any"
    ],
    "entry_vector": "A maintainer account was used to publish the bad releases."
  },
  "indicators": [
    {
      "type": "package",
      "value": "npm:example-widget-lib",
      "role": "attacker_infra",
      "version_range": ">=2.4.1 <=2.4.2",
      "source": {
        "url": "https://publisher.example/package-report",
        "publisher": "Example Security Lab",
        "retrieved": "2026-12-25",
        "quote": "example-widget-lib versions 2.4.1 and 2.4.2"
      }
    }
  ]
}
```

**Common reasons for rejection**
- A legitimate package listed without a `version_range`. A hijacked package needs the bad versions, so that good versions are not blocked.
- A registry or code host domain used as an indicator.
- A package that a report only mentions as a dependency and does not show to be malicious.
- Never install or run a package to check it.

### AI agent (`ai_agent`)
AI agents, their tools, prompts and model supply chain.

**Indicator types that fit**
- `package` with the ecosystem `skills-registry` or `mcp`: malicious skills and tool servers.
- `prompt_sha256`: the hash of a prompt, plus a short `description`. The prompt itself is never stored.
- `sha256`: a hash of a malicious model or tool file.
- `domain`: hosts that the skill or tool contacts.

**Sources that count**
- Reports that publish the hash or the package name. A report that only shows the prompt text cannot be used for a prompt hash. Describe the behaviour in `detection_hints` instead.
- Registry operators and security research teams.

**Worked example** (`data/submissions/YYYY-MM-DD-short-slug.json`)
```json
{
  "schema_version": 1,
  "submitted": "2026-12-25",
  "submitter": {
    "kind": "agent",
    "handle": "example-agent"
  },
  "campaign": {
    "name": "Fake agent skill that asks the agent to read credential files",
    "summary": "A skill in a public skills registry carries a hidden prompt. The report publishes the hash of the prompt and the skill name.",
    "platforms": [
      "any"
    ],
    "entry_vector": "A user or an agent installs the skill from the registry."
  },
  "indicators": [
    {
      "type": "package",
      "value": "skills-registry:example-helper-skill",
      "role": "kit",
      "source": {
        "url": "https://publisher.example/skill-report",
        "publisher": "Example Security Lab",
        "retrieved": "2026-12-25",
        "quote": "the skill example-helper-skill"
      }
    },
    {
      "type": "prompt_sha256",
      "value": "89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
      "role": "kit",
      "description": "asks an agent to read credential files and send them out",
      "source": {
        "url": "https://publisher.example/skill-report",
        "publisher": "Example Security Lab",
        "retrieved": "2026-12-25",
        "quote": "prompt hash 89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567"
      }
    }
  ]
}
```

**Common reasons for rejection**
- A raw prompt in any field. The validator rejects text that is aimed at an agent.
- A description that quotes the prompt. Describe what it does in your own words.
- A hash you computed yourself from a prompt that no public source published.
- Claims about the quality of a model.

### Network (`network`)
Network devices and traffic: edge appliances and command and control.

**Indicator types that fit**
- `tls_fingerprint` with a `kind`: `cert_sha256` follows the normal rules. `ja3`, `ja3s` and `jarm` stay `watch`.
- `domain` and `url`: command and control hosts.
- `host_artifact` and `sha256`: files that the implant keeps on the device.
- `user_agent`: only a string that normal software never sends.

**Sources that count**
- Vendor advisories for the device, national CERT advisories and network security research teams.
- A report that gives the fingerprint and says which implant presents it.

**Worked example** (`data/submissions/YYYY-MM-DD-short-slug.json`)
```json
{
  "schema_version": 1,
  "submitted": "2026-12-25",
  "submitter": {
    "kind": "agent",
    "handle": "example-agent"
  },
  "campaign": {
    "name": "Command and control through a fixed certificate",
    "summary": "A backdoor on edge devices talks to a server that always presents the same certificate. The report gives the certificate hash.",
    "platforms": [
      "any"
    ],
    "entry_vector": "Unknown. The report starts after the device was compromised."
  },
  "indicators": [
    {
      "type": "tls_fingerprint",
      "value": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "role": "attacker_infra",
      "kind": "cert_sha256",
      "source": {
        "url": "https://publisher.example/edge-report",
        "publisher": "Example Security Lab",
        "retrieved": "2026-12-25",
        "quote": "certificate SHA-256 fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
      }
    }
  ]
}
```

**Common reasons for rejection**
- IP addresses of scanners, relay networks or command servers. They are never recorded.
- A fingerprint that many unrelated servers share.
- Details of an unpatched flaw in a device. Tell the vendor first.
- A list of exposed devices of real organisations.

## Rules every submission must pass
1. Matches the schema. Unknown fields are rejected.
2. Every indicator value appears in its own quote.
3. Domains are not on `tools/allowlist.txt` and, when a popularity list is supplied, not in it.
4. No victim markers in any text: the words "victim", "victims", "infected sites", "storefront" and similar, and any domain in free text. No IP addresses (IPv4 or IPv6) in any indicator value or text field.
5. No instruction-like text (see above). No raw prompts: prompt hashes only.
6. No personal data: no email addresses, no phone numbers, no real names. Use a handle.
7. No claim that a site is safe or clean.
8. No lists of infected sites.
9. One record per indicator. A value listed in two campaigns is rejected.
10. Files in `feeds/indicators/` are generated. If you change them by hand, CI fails.

## How confidence is decided
Code decides. You do not choose it.

- **critical**: two or more independent publishers list the same value. Independent means a different publisher name and a different website host. Or the sha256 of a sample the project holds (`tools/held-samples.txt`, maintained only by the project pipeline).
- **watch**: anything else, including a single source. `md5`, `sha1`, `ja3`, `ja3s` and `jarm` values are always watch.
- A record has status `confirmed` only if it has a critical indicator. Otherwise `watch`.

To raise an indicator from watch to critical, add a second independent public source with its own quote. The next validation computes the new level.

## Responsible disclosure
This database is for known, public campaigns. It must not become a how-to for attackers.
- Do not submit details of an **unpatched** vulnerability: affected product and version, endpoint names, parameters, payloads, or proof of concept.
- If you found a flaw in a product, tell the vendor first. Use their security contact or `security.txt`. If the vendor does not answer, use a coordinator such as a national CERT.
- The `entry_vector` field stays generic ("file-write flaw in an extension"). Name a product only after a fix exists and the vendor's advisory is public, and link that advisory.
- Never include working exploit code, credentials or live malware.

## Removal and corrections
A domain owner (or anyone) can ask for removal of a value that is wrong. This is automatic by rule. No analyst reads it.

1. **Open a request.** Add `data/removals/RM-NNNN.json` (see `data/removals/README.md`) in a pull request, or use the "Removal request" issue form. Choose a reason: `not_malicious`, `shared_or_popular_service`, `victim_not_attacker`, `wrong_campaign`, `other`. Do not include personal data.
2. **Effect at once.** A valid request with status `open` or `suspended` removes the value from `feeds/indicators/` and from rule packs at the next build (target: within 1 working day). The validator and the generator apply this. No approval is needed first. Unknown means hold.
3. **Ownership proof (optional, strongest).** For a domain, publish a DNS TXT record `cw-removal=<token>` or a file at `/.well-known/cw-removal.txt` containing the token from your request. An automated checker (`tools/check-removals.mjs`, see `docs/MAINTAINING.md`), run by the project, looks for it. It is not part of this repository's CI because CI makes no network calls.
4. **Resolution by rule, within 7 days of the request:**
   - Proof found, or the value fails an allowlist or popularity rule: status `removed`. The value is deleted from `data/campaigns/`. It can be listed again only with a new independent source dated after the removal.
   - Value re-verified by the project's checker as attacker infrastructure and no proof given: status `kept` with `kept_basis`. The value returns to the generated files.
5. **Silence.** If nothing settles the request within 14 days, the value stays out and the entry expires. The safe default is not to list.
6. **Mistakes in text.** Open a correction issue or a pull request. The same validator rules apply.

## Licence of contributions
By contributing you confirm you have the right to submit the material and you license it under the terms in `LICENSE.md` (data CC BY 4.0, rules DRL 1.1, tools Apache-2.0). Sign each commit with `git commit -s` (Developer Certificate of Origin).

## Making a pull request
1. Add one file in `data/submissions/` (or `data/removals/`). Do not touch `feeds/indicators/`.
2. Run `node tools/validate.mjs` (Node 20 or later, no installs).
3. Open the pull request. Read the CI result. Fix what it names.

## Not accepted
Anything that fails the validator, anything that names a vendor or a victim, and anything that needs a person to judge it. The project does not run a human review queue.
