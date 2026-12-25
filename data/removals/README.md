# data/removals/

Request removal of a wrongly listed value by adding `RM-NNNN.json` here (next free number). It must match `schema/removal.schema.json`. A valid request takes effect at once. See `CONTRIBUTING.md`, section "Removal and corrections". Maintainers settle requests with `tools/check-removals.mjs` (usage in `docs/MAINTAINING.md`).

```json
{
  "schema_version": 1,
  "id": "RM-0001",
  "type": "domain",
  "value": "listed-by-mistake.example-tld",
  "reason": "not_malicious",
  "explanation": "Plain text. No personal data.",
  "proof": { "method": "dns_txt", "token": "Abcdef0123456789Abcdef0123456789" },
  "requested": "2027-01-15",
  "status": "open"
}
```

Proof methods: `dns_txt` (domains), `well_known_file` (domains, URLs, and host artifacts with `proof.domain`) and `registry_statement` (packages, with `proof.url` on the registry's own domain). See `docs/MAINTAINING.md`. A request with reason `expired` is written by `tools/expire.mjs` and settled by a maintainer.
