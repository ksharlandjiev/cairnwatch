# Guides

Plain-step guides built from the Cairnwatch data. They are general advice. They never describe an unpatched flaw, never name a victim and never give legal advice. They are licensed CC BY 4.0, see `LICENSE.md`.

Every playbook step in the hunt and respond guides carries a MITRE ATT&CK technique id in brackets. Every guide says what to preserve as evidence and who to notify.

## Which guide to read

| If you are... | And your scope is... | Read |
|---|---|---|
| A store owner or administrator | An OpenCart store you fear is compromised | [opencart-check-and-fix.md](opencart-check-and-fix.md) |
| A site owner or administrator | A WordPress site you fear is compromised | [wordpress-check-and-fix.md](wordpress-check-and-fix.md) |
| A security team in an organisation | Windows, macOS and Linux endpoints and servers | [hunt-and-respond-endpoint.md](hunt-and-respond-endpoint.md) |
| A software or security team | Packages, editor extensions and build pipelines | [hunt-and-respond-software-supply-chain.md](hunt-and-respond-software-supply-chain.md) |
| A team that runs AI agents | Skills, MCP servers, agent-driven intrusions | [hunt-and-respond-ai-agents.md](hunt-and-respond-ai-agents.md) |
| A person who reads the data with a TAXII client | Feed access | [taxii-media-type.md](taxii-media-type.md) |

## Rules for every guide
- No match proves safety. Never tell anyone that a system is clean.
- Match indicators against your own data. Do not visit indicator domains or run listed samples.
- No IP addresses, no raw prompts, no victim names.
