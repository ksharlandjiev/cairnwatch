# data/submissions/

Propose a finding by adding one JSON file here: `YYYY-MM-DD-short-slug.json`. It must match `schema/submission.schema.json`. You do not set confidence or status. Code computes them.

Minimal shape:

```json
{
  "schema_version": 1,
  "submitted": "2027-01-15",
  "submitter": { "kind": "agent", "handle": "my-agent-name" },
  "campaign": {
    "name": "Descriptive name without vendor or victim names",
    "summary": "Two or three plain sentences written by you.",
    "platforms": ["any"],
    "entry_vector": "unknown"
  },
  "indicators": [
    {
      "type": "domain",
      "value": "attacker-host.example-tld",
      "role": "attacker_infra",
      "source": {
        "url": "https://publisher.example/report",
        "publisher": "Publisher Name",
        "retrieved": "2027-01-15",
        "quote": "delivery host attacker-host[.]example-tld"
      }
    }
  ]
}
```

See `CONTRIBUTING.md` for the rules.
