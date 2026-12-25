# Hunt and respond: poisoned packages, extensions and build pipelines

This guide is for software teams and security teams that use open source packages, editor extensions and automated build pipelines. It shows how to find out whether a poisoned package or extension reached you and what to do next. It is general advice. It does not describe any single incident, and it does not name any unpatched weakness.

Licence: CC BY 4.0, see `LICENSE.md`.

Related campaigns: CW-C-0013, CW-C-0015, CW-C-0016, CW-C-0017 and, for vendor feeds that reach many sites, CW-C-0014. Check `feeds/indicators/indicators.json` for the current list.

Every step carries a MITRE ATT&CK technique id in brackets. The ids are those of ATT&CK Enterprise v20.

## Read this first
- Never install, import or run a listed package to check it. Match package names and versions against your own files.
- A package indicator is a name, and for a hijacked legitimate package a `version_range` of the bad versions. A match on the name without a version in range is not a finding for a hijacked package. Read `packages.txt` and `indicators.json`, and compare the exact version.
- A `critical` match supports "Affected". A `watch` match supports "Possible". Do not call a build compromised on a `watch` match alone.
- No match proves nothing. The database lists only known, public campaigns.
- The data holds no IP addresses.

## 1. Triage: were we exposed?
1. [T1195.001] Collect every place that your code, tools and builds take dependencies from: lock files, manifests, container image layers, build caches, editor extension lists and plugin lists, and the global package folders on developer machines and build runners.
2. [T1195.002] Match the names in `feeds/indicators/packages.txt` (format `ecosystem:name`) against the lock files, not the manifests. The lock file shows the version that was installed. Examples of what to search:

   - npm: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`
   - Python: `poetry.lock`, `Pipfile.lock`, `requirements.txt` with hashes, and `pip freeze` output from images
   - others: `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, Maven and Gradle lock files

3. [T1195.002] If you keep a software bill of materials (SBOM, in CycloneDX or SPDX form), search the `components` or `packages` entries for the same names and versions. This is the fastest way to cover many products at once. If you have no SBOM, generate one from each released image or build with a scanner, and keep it from now on.
4. [T1195.001] Compare each version with the `version_range` of the indicator. Record: product, environment, version found, first date it was deployed, and last date it ran.
5. [T1195.001] Search editor extension lists for the extension identifiers that appear in the data. For editors, list the installed extensions on a sample of developer machines and in the shared configuration. Extensions run with the user's rights and can read files and tokens.
6. [T1204.005] Check the dates. If a bad version was published and removed within hours, look at your package proxy or mirror logs: it may have been served to you in that window even if your lock file now shows a safe version.
7. [T1071.001] Search DNS and proxy logs from build runners and developer machines for the domains in `domains.txt` for the period the bad version was live. A hit means the payload ran. Do not visit the domains.
8. [T1059.006] On a machine that holds a bad version, look at what ran at install time: install scripts, post-install hooks, `setup.py` execution, and processes started by the package manager. Use process creation logs and the package manager's own logs.
9. [T1552.001] List the secrets that were available to the build or machine at the time: environment variables, cloud credentials, registry publish tokens, signing keys, SSH keys, `.npmrc` and `.pypirc` files, cloud config folders, and secrets in the pipeline's secret store.
10. [T1195.002] Rate the case: a bad version in a lock file and a network or process signal means the payload ran. A bad version present but no run evidence means "Possible", and you should still rotate the secrets that were reachable, because run evidence is often missing.

## 2. Containment
1. [T1195.002] Stop new builds and deployments that include the bad version. Pin the dependency to a known safe version, or remove it. In the lock file, set the exact safe version and its hash.
2. [T1072] Pause automatic dependency update bots and release jobs until you have read the changes they would make.
3. [T1078] Isolate the build runners and developer machines that held the bad version. Use network isolation, not a power-off, to keep memory.
4. [T1528] Revoke the secrets you listed in step 9 of triage, starting with the ones that can publish or deploy: registry publish tokens, deploy keys, cloud keys, signing keys and CI service tokens. Do this before you investigate further.
5. [T1098.001] Review the accounts that those secrets could use. Check for new access keys, new users, new roles and changed permissions in the cloud, the registry and the source host.
6. [T1199] If your own package or product may have been published with the bad version, stop distribution and notify your users as soon as you can (section 6).

## 3. Eradication and rotation
1. [T1552.001] Rotate every secret that was reachable. Create the new one first, deploy it, then delete the old one. Include secrets in files that the package manager can read.
2. [T1552.004] Replace SSH and signing keys. For code signing keys, plan revocation with the issuer and tell users which signatures to distrust.
3. [T1550.001] Invalidate sessions and personal access tokens for developers whose machines held the bad version. Make them sign in again with multi-factor authentication.
4. [T1213.003] Review the source host: new deploy keys, new webhooks, new workflow files, changed branch protection, new collaborators, and commits you do not recognise. Check the audit log for the period.
5. [T1195.002] Review the build pipeline definitions for changed steps: a new download step, a step that runs a script from a remote address, or a changed action or plugin reference. Pin third party actions and plugins to a full commit hash rather than a tag.
6. [T1554] Remove the bad package folders from caches and mirrors. Clear build caches. Do not reuse a cache that was written during the period.
7. [T1195.002] Search again with the same indicators across all repositories and images. Repeat until a full pass finds nothing new.

## 4. Rebuild from trusted sources
1. [T1195.002] Do not trust any artifact that was built while the bad version was present. This includes container images, binaries, packages, extension bundles and installers.
2. [T1195.002] Rebuild from source on a clean runner with a clean cache, using a lock file that pins safe versions with hashes. Use `npm ci`, `pip install --require-hashes`, or the equivalent.
3. [T1036.005] Compare the new artifact with the old one. Differences should be limited to the dependency change. A difference you cannot explain needs an investigation.
4. [T1195.002] Publish the rebuilt artifact under a new version number. Do not overwrite the old one. Mark the old versions as deprecated or yanked, and say why in the notice.
5. [T1195.002] Keep the build reproducible: record the source commit, the builder image and the dependency hashes with the release.

## 5. Recovery and prevention
1. [T1195.001] Add a delay of a few days before you accept a newly published dependency version. Most poisoned releases are found and removed within days.
2. [T1195.001] Use a private registry proxy that records what was served, and keep its logs.
3. [T1078] Use publish tokens that are short lived and scoped to one package, and require multi-factor authentication for every maintainer account. Where the registry supports trusted publishing from the build system, use it instead of a stored token.
4. [T1078] Run CI with the least rights. Give jobs read-only tokens by default and no secrets on pull requests from forks.
5. [T1059] Run install scripts only where needed. Most package managers can turn them off (`--ignore-scripts` for npm, and wheels only for pip).
6. [T1195.002] Keep an SBOM for every release so the next triage takes minutes.
7. [T1195.001] Run the searches of section 1 as a scheduled job against the current data.

## 6. Registry and vendor reporting
1. [T1195.002] Report a malicious package to the registry's security team through the registry's own reporting form or security address. Give the package name, the versions, the dates you saw them, the behaviour you observed and a way to contact you. Do not post the payload or any working code.
2. [T1078] If a maintainer account was taken over, tell the registry and the maintainer through a channel you trust, for example the maintainer's published security contact, not the address in the package alone.
3. [T1195.002] If your own package was affected, publish a security notice with the affected versions, the fixed versions, the dates, what the payload could reach, and what users must do (update, rotate secrets, check logs).
4. [T1195.002] If a reported package is already in the Cairnwatch data and you have a new public source, follow `CONTRIBUTING.md`. Submit the name and `version_range` only. Do not submit a list of victims.
5. [T1195.002] If a value in the data is wrong, for example a package name that is legitimate and not affected, follow the removal process in `data/removals/README.md`. A registry statement is the strongest proof.

## 7. What to preserve as evidence
- The lock files, manifests, SBOMs and image digests as they were at the time of exposure, copied to a read-only location.
- The package manager, proxy and registry logs, the build logs, and the CI audit log for the period.
- The bad package file as served, if your proxy kept it. Store it archived and defanged, and never run it. Do not upload it to public sites that others can search, unless you intend to share it.
- Process creation, DNS and proxy logs from affected runners and machines.
- The list of secrets that were reachable, with the time you rotated each one.
- A timeline in UTC with times, who did what and why.
- A chain of custody list for anything you hand to a third party.

## 8. Who to notify
- Your incident response lead, the owners of the affected products, and the security team.
- The registry or marketplace security team, and the maintainer of the package.
- Your customers and users, if you shipped a release that included the bad version.
- Your legal, privacy or data protection contact, who can tell you which regulators and customers must be told, and by when. This guide does not give legal advice.
- Your cyber insurer, if the policy asks for early notice.
- Cloud, source host and CI providers, if their tokens or accounts were misused.
- Your national cyber security centre or the police reporting service, if you choose to report the crime or are required to.
