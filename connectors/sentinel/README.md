# Microsoft Sentinel: upload indicators

`upload-indicators.mjs` reads the STIX 2.1 bundle (`exports/stix-2.1/cairnwatch.json`) and uploads the indicators to Microsoft Sentinel threat intelligence with the Upload Indicators (STIX objects) API.

```
node connectors/sentinel/upload-indicators.mjs              # dry run, the default: counts only, no network
node connectors/sentinel/upload-indicators.mjs --out batch.json   # also write the first request body, to look at it
node connectors/sentinel/upload-indicators.mjs --send      # upload
```

To use `--send`, register an application in Microsoft Entra ID, give it the Microsoft Sentinel Contributor role on the workspace, get a bearer token for `https://management.azure.com/.default`, and set the environment:

```
SENTINEL_WORKSPACE_ID=<workspace id (GUID)>
SENTINEL_ACCESS_TOKEN=<bearer token>
```

Nothing is stored in the script. The script never prints the token.

What it sends: indicators only, 100 per request, with `sourcesystem` set to `Cairnwatch`. It skips expired indicators (`valid_until` before today, or `--as-of YYYY-MM-DD`) and indicators whose pattern uses a Cairnwatch custom type (`x-cairnwatch-...`), because Sentinel cannot match those. The `created_by_ref` property is removed because the identity object is not uploaded. Run it again to refresh; the same indicator ids are sent each time.

The API is a preview API (`api-version=2024-02-01-preview`). Read the current documentation first: https://learn.microsoft.com/azure/sentinel/stix-objects-api
