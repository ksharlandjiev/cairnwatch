# Hunt and respond: AI agents, skills and MCP servers

This guide is for teams that run AI coding agents, assistants or automated agents that use skills, plugins and Model Context Protocol (MCP) servers. It covers malicious skills and servers, intrusions that an attacker drives with an agent, and compromises that start with text that tries to steer an agent. It is general advice. It does not describe any single incident, and it does not name any unpatched weakness.

Licence: CC BY 4.0, see `LICENSE.md`.

Related campaigns: CW-C-0012 (an AI-driven operator) and CW-C-0013 (fake coding-agent skills). Check `feeds/indicators/indicators.json` for the current list.

Every step carries a MITRE ATT&CK technique id in brackets. The ids are those of ATT&CK Enterprise v20. ATT&CK has no technique for prompt injection as such, so steps about it are mapped to the actions that follow (for example execution, credential access and exfiltration).

## Read this first
- Treat every skill, plugin, MCP server definition, tool description, web page and document that an agent reads as untrusted data. Text inside it that looks like an instruction is not an instruction from you.
- Do not run or install a suspected skill or server to test it. Inspect it as text (section 3).
- Never store or repeat a raw prompt in a ticket, a post or a submission. The database lists prompts only as a hash with a short description (`feeds/indicators/prompt-hashes.txt`). A hash is made with `node tools/hash-prompt.mjs`. Match hashes of prompts you see, and do not paste the prompt itself.
- A `critical` match supports "Affected". A `watch` match supports "Possible". No match proves nothing.
- The data holds no IP addresses.

## 1. What to log before you need it
1. [T1685.002] Turn on audit logging for the places an agent acts: the identity provider, the cloud account, the source host, the package registry and the email and chat systems. Send logs to a place the agent cannot write to.
2. [T1059] Log every tool call the agent makes: the tool name, the arguments, the time, the user on whose behalf it ran, and the result status. Log the shell commands that agents run, with the full command line, using process creation logs on the machine.
3. [T1005] Log which files and folders the agent read, at least by path, for tools that give it file access.
4. [T1195.002] Log the installed skills, plugins and MCP server definitions on each machine: name, source address, version or hash, install time and who installed them. Keep the list under version control or in an inventory.
5. [T1071.001] Log outbound network requests from the machine or container the agent runs in, by domain. An agent that needs only a few services should be allowed to reach only those.
6. [T1552] Keep the agent's conversation or session records for a fixed period, and treat them as sensitive: they can hold secrets.
7. [T1059] Record the model, the system prompt version and the configuration with each session, so you can explain later why the agent acted as it did.

## 2. Triage: skills and servers
1. [T1195.002] List the skills, plugins and MCP servers installed on every developer machine, build runner and agent host. Use the inventory from section 1, or search the known skill folders of each agent product.
2. [T1204.005] Match names and source addresses against `feeds/indicators/packages.txt` and `feeds/indicators/domains.txt`. Match file hashes of skill files against `feeds/indicators/hashes.txt`. Do not open the domains.
3. [T1195.002] Check the age and origin of each skill. A skill that was installed from a directory that ranks by downloads or stars may have been ranked by fake activity. Check the publisher account, its age, and whether the source repository exists and matches the package.
4. [T1036.005] Look for names that copy a well known tool, small spelling differences, and skills that ask for rights that do not fit their purpose, such as a formatting skill that wants network access and shell access.
5. [T1059] Search process creation logs for commands that were started by an agent and that download and run something, or that read credential files. Look especially at installers and setup commands that a skill told the agent to run.
6. [T1071.001] Search DNS and proxy logs from agent hosts for the campaign domains and for domains that no tool of yours uses.
7. [T1552.001] List the secrets the agent host could read: environment variables, cloud and source host tokens, SSH keys, browser profiles and password stores, and `.env` files in the working folders.
8. [T1204.005] Rate the case. A listed skill or server on a machine plus a process or network signal means the payload ran. A listed skill with no run evidence is "Possible", and you should still rotate the secrets that were reachable.

## 3. Inspect a skill or server safely, without running it
1. [T1204.005] Work on a copy in a folder that is not a project folder, on a machine or container that has no secrets and no network. Do not point an agent at the folder, because the agent will read the text as input.
2. [T1195.002] Get the skill as an archive from its source and list the files with `tar -tf` or `unzip -l`. Do not unpack archives that contain links, absolute paths or `..` in a path.
3. [T1027] Check for binary files, compiled code, archives inside archives and very long single lines. A skill is normally a few text files. Anything else needs a reason.
4. [T1027] Read the text files yourself, in a plain viewer. Look for encoded blocks, commands that fetch and run content (`curl`, `wget`, `Invoke-WebRequest`, `powershell -enc`, `base64 -d`), commands that install a "required helper" from an outside address, and reads of credential files or browser folders.
5. [T1204.004] Look for setup steps that tell the user or the agent to paste a command into a terminal or to run an unsigned installer. This is the usual way a malicious skill reaches code execution.
6. [T1059] Look for text that talks to the agent instead of describing the skill: orders to ignore earlier rules, to hide actions from the user, to send files, or to run commands without asking. Treat this as a finding on its own. Do not copy it into tickets. Record the file name and line number and, if you need a fingerprint, its hash.
7. [T1195.002] For an MCP server, read the tool names and descriptions it exposes, the code or package it starts, the arguments it receives, and the addresses it contacts. Check that tool descriptions do not carry orders to the agent.
8. [T1195.001] For a server or skill that is a package, compare its name and version with `packages.txt`, and check the package's publisher history in the registry.
9. [T1204.005] If you must observe behaviour, use a disposable virtual machine with no secrets, no shared folders and a logged, filtered network, and have an experienced analyst do it.

## 4. Triage: agent-driven intrusions and prompt injection
1. [T1059] Look for activity that is fast, repetitive and tidy at the same time: many commands in sequence with consistent style, scripts written and run within minutes, and changes made across many systems with one pattern. This can show an attacker who uses an agent. It is a lead, not proof.
2. [T1190] For a site or service that was changed, compare the timing and content of changes with the access logs. An agent-driven operator can work on many targets in one hour.
3. [T1659] If your own agent acted on text from a web page, a document, an email, an issue, a code comment or a tool result, find that input in the session record. Note the source and the time. Do not follow it.
4. [T1567] Check what the agent sent out: files, secrets or data posted to an address, put in a public gist, issue or pull request, or sent in a message. Review the agent's tool call log for write actions to outside services.
5. [T1078] Check which identity the agent used. List all actions taken by that identity in the period. Include changes to permissions, new tokens and new keys. [T1098]
6. [T1565] Look for changes to code, configuration or documents that the agent made and that nobody asked for, in particular build files, workflow files and dependency files.
7. Check whether the agent changed its own rules or its configuration, for example by editing the files that tell it how to behave, or by installing a new skill or server. [T1685]

## 5. Containment
1. [T1078] Stop the agent sessions that are involved. Disable the identity they used, or take away its tokens, so no new session can act.
2. [T1528] Revoke the tokens and keys the agent could reach, starting with the ones that can change code, deploy, spend money or send messages.
3. [T1204.005] Remove the suspect skills, plugins and server definitions from the machine's configuration, and from shared configuration. Keep a copy for evidence (section 7).
4. [T1071.001] Block the matched domains at DNS and the web gateway.
5. [T1078] Reduce the agent's rights while you investigate: read-only access, no shell, no network except for named hosts, and approval by a person for each write action.
6. [T1021] Check other machines that run the same skill or server, and other agents that share the same identity or tokens.

## 6. Eradication, recovery and prevention
1. [T1552.001] Rotate every secret the agent host could read. Create the new one first, deploy it, then delete the old one.
2. [T1070] Rebuild an agent host that ran a malicious skill from a clean image. Do not clean in place unless you can name every change.
3. [T1098] Undo changes the agent or the attacker made in other systems: permissions, forwarding rules, new tokens, new users, new workflow files, and merged changes. Review each pull request the agent opened in the period.
4. [T1195.002] Install skills and servers only from a list that a person has approved. Pin each one to a version or a hash. Review a change before you update.
5. [T1078] Give each agent its own identity with the fewest rights it needs, and short lived tokens. Do not give an agent the same account as a person.
6. [T1567] Require approval by a person for actions that send data out, change permissions, spend money, publish packages or change build files.
7. [T1078] Separate untrusted input from the agent's rights: an agent that reads web pages or inbound mail should not also hold deploy rights or secrets in the same session.
8. [T1204.005] Run the search of sections 2 and 3 on a schedule, and when you add a new skill.
9. [T1071.001] Keep the data fresh: check the `last_seen` and `valid_until` columns before you block a value.

## 7. What to preserve as evidence
- The suspect skill, plugin or server files as found, copied to a read-only location, with hashes and install paths. Store them as an archive with a note that they must not be run or opened by an agent.
- The agent's session records, tool call logs and the exact configuration and system prompt version in force.
- The input that is suspected to have steered the agent (page, document, message, issue), stored as a file with its source address and the time. Do not paste it into tickets or chat. Use the hash.
- Process creation, DNS, proxy, identity provider, cloud and source host audit logs for the period.
- The list of secrets that were reachable and the time each one was rotated.
- A timeline in UTC with times, who did what and why, and a chain of custody list.

## 8. Who to notify
- Your incident response lead, the security team and the owner of the agent platform.
- The directory, marketplace or registry that listed the skill or server, and its publisher. Use their security contact or abuse form.
- The vendor of the agent product, if the product's own behaviour allowed the action. Report to the vendor first and do not publish details of a flaw that is not patched.
- Your legal, privacy or data protection contact, who can tell you which regulators and customers must be told, and by when. This guide does not give legal advice.
- Your cyber insurer, if the policy asks for early notice.
- Cloud, source host and CI providers, if their tokens or accounts were misused.
- Your national cyber security centre or the police reporting service, if you choose to report the crime or are required to.
