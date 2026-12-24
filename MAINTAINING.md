# Maintaining Cairnwatch

## Add or change a campaign
1. Edit or add `campaigns/CW-C-NNNN.json` (or accept a file from `submissions/`). Facts only, each with source URL, date and quote.
2. `node tools/validate.mjs`
3. `node tools/build-indicators.mjs && node tools/build-exports.mjs`
4. `node tests/run.mjs && node tests/exports.mjs`
5. Commit with `git commit -s`, push. CI repeats every check and runs the OASIS STIX validator.

## Release
1. All checks green on `main`.
2. `git tag -s v0.X.Y -m "..." && git push origin v0.X.Y` (or an unsigned tag).
3. The `release` workflow attaches: `indicators.json`, the four `.txt` lists, `cairnwatch-stix-2.1.json`, `cairnwatch-misp-feed.tar.gz`, `cairnwatch-rules.json`, `SHA256SUMS`.
Consumers pin a tag. Change the record format only with a `schema_version` bump and a release note.

## Website
`node tools/build-site.mjs` writes `_site/`. The `pages` workflow publishes it on every push to `main` once the repository is public and Pages is set to "GitHub Actions".

## Removals
See `removals/README.md`. A removal accepted by the validator takes effect in the next commit and the next release.
