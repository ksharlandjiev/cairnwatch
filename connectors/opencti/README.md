# OpenCTI: read the static TAXII 2.1 files

Cairnwatch publishes a static TAXII 2.1 layout on its website. OpenCTI can read a TAXII collection with a TAXII feed ingester.

| Setting | Value |
| --- | --- |
| TAXII version | 2.1 |
| Server (API root) | `https://ksharlandjiev.github.io/cairnwatch/taxii2/api/` |
| Collection id | `3eb05a36-3281-4119-a28f-6480e3b269dc` |
| Authentication | None (public, read only) |

In OpenCTI, add the feed under Data, Ingestion, TAXII feeds. The field names change between OpenCTI versions, so follow the current OpenCTI documentation for the form.

Things to know:
- **Media type.** GitHub Pages sends `application/json` and `text/html`, not `application/taxii+json;version=2.1`. A strict client refuses the files. See `guides/taxii-media-type.md` for the workarounds.
- **No filters.** The files are static, so `added_after`, `match[]` and `limit` have no effect. Every poll reads the whole collection.
- **Expiry.** The TAXII collection is the same STIX bundle as `exports/stix-2.1/cairnwatch.json`. It still carries indicators past their `valid_until`, with the date set, so a platform that reads `valid_until` can expire them. If you need a feed with no expired values, build one with `node connectors/sentinel/upload-indicators.mjs --out batch.json` and import that file.
- **File import.** If the feed does not work, download `exports/stix-2.1/cairnwatch.json` and import it with the file import in OpenCTI.
- **Not tested.** This has not been run against a live OpenCTI. A match is a lead, not proof.
