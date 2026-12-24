# removals/

Request removal of a wrongly listed value by adding `RM-NNNN.json` here (next free number). It must match `schema/removal.schema.json`. A valid request takes effect at once. See `CONTRIBUTING.md`, section "Removal and corrections".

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
