# tests

`node tests/run.mjs` builds a temporary copy of the layout for each fixture, runs the real tools on it, and checks the exit code and the error text. It needs only Node 20+. The fixtures use reserved `.test` and `.invalid` names. It makes no network calls. `node tests/check-removals.mjs` tests the removal checker with fake DNS and HTTPS lookups, and `node tests/exports.mjs` tests the exports (STIX, MISP, CSV, static TAXII), the lifecycle dates and the website.
