# Splunk: lookups and saved searches

1. Build the lookup files from the indicator list. Expired values are left out.

   ```
   node connectors/splunk/build-lookup.mjs --dry-run             # counts only, writes nothing
   node connectors/splunk/build-lookup.mjs --out ./splunk-lookups
   ```

2. Copy the three CSV files into the `lookups` folder of your app, and `transforms.conf` and `savedsearches.conf` into its `default` folder (or merge them into your own files).
3. The saved searches are switched off (`enableSched = 0`). Run each one by hand, tune it, then switch it on.

The searches use the CIM data models (`Network_Resolution`, `Endpoint.Filesystem`, `Web`), so they need data mapped to CIM. The domain lookup holds each domain and a `*.domain` row and uses `match_type = WILDCARD(domain)`, so subdomains match. Each search ends with a `valid_until` check, because a lookup file can be older than the data.

Rebuild the files on a schedule (a daily cron job is enough), so expired values leave the lookups. For searches written directly against your logs, see `exports/detections/spl/`.
