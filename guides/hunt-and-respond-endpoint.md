# Hunt and respond: endpoints (Windows, macOS and Linux)

This guide is for security teams in organisations that run Windows, macOS or Linux endpoints and servers. It shows how to hunt for the indicators in the Cairnwatch data and what to do if you find a match. It is general advice. It does not describe any single incident, and it does not name any unpatched weakness.

Licence: CC BY 4.0, see `LICENSE.md`.

Related campaigns: CW-C-0004, CW-C-0005, CW-C-0012, CW-C-0013, CW-C-0016. Check `feeds/indicators/indicators.json` for the current list, because campaigns are added over time.

Every step carries a MITRE ATT&CK technique id in brackets. The ids are those of ATT&CK Enterprise v20.

## Read this first
- No match proves nothing. The database lists only known public campaigns, and an attacker can change a value in a day.
- A `critical` match supports "Affected". A `watch` match supports "Possible" only. Do not call a host compromised on a `watch` match alone. Check for a second signal first.
- Do not visit indicator domains, run command line patterns or download samples. They are attacker material. Match them against your own data.
- Indicators have an age. Read the `last_seen` and `valid_until` columns, and do not block a value past its `valid_until` without a fresh check.
- Never record IP addresses in your tickets as indicators from this database. The database holds none. If your logs show a destination address, keep it in your own case file only.

## Which data to hunt with
All lists are in `feeds/indicators/`. Files are tab separated: value, campaign, level, last_seen, valid_until. Some lists carry the kind of value as a sixth column.

| Type | File | What to match it against |
|---|---|---|
| domain | `domains.txt` | DNS logs, proxy logs, TLS server name, endpoint network events |
| host_artifact | `host-artifacts.txt` | Mutex names, process names, registry keys, scheduled task names, service names and file paths on the host. Use the kind column. |
| cmdline_pattern | `cmdline-patterns.txt` | Process creation logs: Sysmon event 1, Windows event 4688 with command line, Linux auditd `execve`, macOS endpoint security events |
| user_agent | `user-agents.txt` | Proxy and web gateway logs, and server access logs |
| tls_fingerprint | `tls-fingerprints.txt` | Network sensors with JA3, JA3S or JARM, and certificate hash fields. JA3, JA3S and JARM are shared by unrelated software, so they are only ever `watch`. |
| sha256 | `hashes.txt` | File hash fields in your endpoint tool. md5 and sha1 are `watch` only. |
| marker | `markers.txt` | Files, scripts and cron or startup entries. Use the kind column. |

If a list is empty or short for your platform, that is the state of the public data, not a finding.

## 1. Triage
Goal: decide within the hour whether a match is real and how far it reaches.

1. [T1071.001] Pick the indicator list that fits your logs. Load the values into your SIEM or endpoint tool as a lookup table, with campaign and level. Keep the file version or release tag you used in your notes.
2. [T1071.001] Search DNS, proxy and gateway logs for domains in `domains.txt` for the last 90 days or the longest period you keep. Record the host, user, time and process that made the request.
3. [T1059] Search process creation logs for `cmdline-patterns.txt` values. Read patterns as data. Many are partial strings, so look at the whole command line and the parent process of each hit.
4. [T1204.002] For each hit on a host, find how the process started: the parent process, the file the user opened, and the browser tab or mail that came before. A fake update page, a cracked software download and a document attachment are common starts.
5. [T1036] Search for host artifacts: mutex names, process names, services, registry keys, scheduled task names and file paths from `host-artifacts.txt`. A process name that matches a system tool but runs from a user folder is a finding.
6. [T1071.001] Search web gateway logs for values in `user-agents.txt`. A user agent alone is `watch` unless a second signal agrees.
7. [T1573] Search network sensor data for TLS fingerprints in `tls-fingerprints.txt`. Treat a match as a lead and look at the destination domain and the process behind it.
8. [T1105] Search file hash fields for `hashes.txt` values, and search download events for files that were saved from a browser and then run within minutes.
9. [T1087] Ask: which account was signed in on the host, and which other hosts and services did that account reach in the same period? List them. You need this list in section 3.
10. [T1204.002] Rate the case. Two independent signals (for example a domain match and a process on that host) or one `critical` match: treat as Affected and go to containment. One `watch` match: label it Possible, collect more data for one working day, and decide.

## 2. Hunting by platform

### Windows
1. [T1547.001] Check Run and RunOnce registry keys, and the Startup folders for each user, for entries that you did not deploy.
2. [T1053.005] List scheduled tasks and look for new tasks, tasks that run from user folders or temp folders, and task names from `host-artifacts.txt`. `schtasks /query /fo LIST /v` gives the detail.
3. [T1543.003] List services and look for new services whose binary is in a user folder. `sc query` and the System event log (service installed events) show them.
4. [T1059.001] Search PowerShell script block logs (event 4104) and module logs for encoded commands and for commands that download and run content.
5. [T1218] Look for system tools that start from unusual parents (script hosts, `mshta`, `rundll32`, `regsvr32`) and that make network connections.
6. [T1555.003] Look for processes other than the browser that read browser profile and login data files. Information stealers do this.

### macOS
1. [T1543.001] List LaunchAgents and LaunchDaemons in `~/Library/LaunchAgents`, `/Library/LaunchAgents` and `/Library/LaunchDaemons`. A new item with no vendor, or that points to a user folder, is a finding. [T1543.004]
2. [T1059.004] Search shell history and endpoint events for commands that were pasted into Terminal and that fetch and run a script.
3. [T1555.001] Look for processes that read the user's keychain files or browser stores and are not the browser or a known tool.
4. [T1553.001] Check that security settings (Gatekeeper, notarisation checks) were not changed.

### Linux
1. [T1053.003] Read crontabs for every user, `/etc/cron.*`, and systemd timers. Look for new entries that download or run something.
2. [T1543.002] List systemd services and look for new units whose `ExecStart` points to `/tmp`, `/var/tmp`, `/dev/shm` or a home folder.
3. [T1546.004] Read shell start files (`.bashrc`, `.profile`, `/etc/profile.d`) for lines you did not add. [T1098.004] Check `authorized_keys` files for keys that you do not know.
4. [T1059.004] Search auditd or EDR process events for shell commands that download then run content.
5. [T1105] Check web roots and application folders on servers for new executable files and scripts. [T1505.003]

## 3. Containment
Goal: stop the attacker from using the host, without losing evidence.

1. [T1071.001] Do not turn off the host if you can avoid it. Memory holds evidence. Isolate it with your endpoint tool's network isolation, or move it to a quarantine VLAN. Keep the management channel to the endpoint tool open.
2. [T1078] Disable the user accounts that were signed in on the host in the period. Force sign-out of all sessions and revoke refresh tokens. Do this at the identity provider, not only on the host.
3. [T1071.001] Block the matched domains at DNS and the web gateway. Block only `critical` values, or `watch` values that you have confirmed on your hosts. Add them to a watch list otherwise.
4. [T1021] On every other host the account reached (step 9 of triage), look for the same artifacts and for new remote logins.
5. [T1528] Revoke API keys, cloud keys, tokens and certificates that were stored on the host or in the browser profile on the host. Assume that an information stealer read every stored password and session cookie.
6. [T1539] Invalidate web sessions for the affected users in your main applications (email, identity provider, source control, cloud console).
7. [T1486] If you see signs of encryption or mass deletion, isolate the segment and call your incident response lead at once.

## 4. Eradication
Goal: remove the attacker's foothold from every place.

1. [T1547] For each host, record each persistence point you found (startup keys, tasks, services, launch items, cron, systemd units, shell start files, SSH keys).
2. [T1070] Prefer a rebuild to a clean-up. Re-image the host from a trusted image, and restore user data only after you have scanned it. Clean-up in place is only safe if you can name every change the attacker made.
3. [T1078] Reset the passwords of affected accounts after the host is rebuilt, from a trusted device. Enrol new multi-factor authentication methods. Remove old ones.
4. [T1098] Check for changes the attacker made in other systems with the stolen access: new mail forwarding rules, new OAuth app grants, new API keys, new users and new SSH keys. Remove them.
5. [T1133] Review remote access paths (VPN, remote desktop gateway, remote management tools). Remove tools that nobody approved. [T1219]
6. [T1195] If the start was a download from a site or a package, tell the software team (see the supply chain guide).
7. [T1547] Search again with the same indicators on all hosts, and at the new hosts you found. Repeat until a full pass finds nothing new.

## 5. Recovery
1. [T1685] Before the host returns, confirm that the endpoint tool is installed, in the right policy, and reporting.
2. [T1078] Return accounts one by one with the new credentials. Watch their sign-in logs closely for two weeks.
3. [T1071.001] Keep the domain blocks until `valid_until` or your own review date. Write the review date in the ticket.
4. [T1057] Watch the recovered hosts for a repeat of the same artifacts for at least 30 days, using the same searches as in triage.
5. [T1204.002] Tell the users what to do differently (section 7).

## 6. What to preserve as evidence
- A disk image or the endpoint tool's collection package for each affected host, taken before re-imaging, with a checksum and a record of who took it and when.
- A memory capture if your tools can make one safely.
- The raw logs for the period: DNS, proxy, process creation, authentication, endpoint tool events and network sensor data. Export them. Do not rely on a console that expires data.
- The list of indicator values you matched, the file version or release tag of the data, and the query text that you used.
- A timeline with times in UTC, who did what, and which decisions you made and why.
- Keep the evidence in a read-only location with limited access, and keep a chain of custody list of who handled it.

## 7. Lessons learned
1. [T1566] Write the timeline, the way in, the time between first activity and detection, and the time between detection and containment.
2. [T1059] List which log source gave the first signal and which logs you wished you had.
3. [T1059] Check that the searches in this guide are scheduled as detections, and that they have an owner.
4. [T1204.002] Fix the way in: user training for fake update pages and pasted commands, application allow lists, removal of local administrator rights, and blocking of script hosts that are not needed.
5. [T1071.001] Give back: if you found a value that is not in the database, and a public source describes it, follow `CONTRIBUTING.md` to submit it. Do not send victim names, internal host names or IP addresses.

## 8. Who to notify
- Your internal incident response lead, the security manager and the owners of the affected systems.
- Your legal, privacy or data protection contact, who can tell you which regulators and customers must be told, and by when. This guide does not give legal advice.
- Your cyber insurer, if the policy asks for early notice.
- Your national cyber security centre or the police reporting service, if you choose to report the crime or are required to.
- Third parties whose systems the attacker used with your stolen access (for example a software vendor, a cloud provider or a partner).
- The provider of the website or package where the download came from.
