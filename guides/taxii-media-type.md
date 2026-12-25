# Use the static TAXII 2.1 files with a TAXII client

Cairnwatch publishes its data as plain files in the TAXII 2.1 layout under `https://ksharlandjiev.github.io/cairnwatch/taxii2/`. There is no TAXII server. This guide says what works, what does not, and how to work around the one real limit.

Licence: CC BY 4.0, see `LICENSE.md`.

## What was tested
The layout was run against `taxii2-client` (the TAXII 2.1 classes) and the objects were parsed with `stix2`, from a local web server that listens on 127.0.0.1 only. With the correct media type, the client read discovery, the API root, the collection list, the collection, the manifest and the objects, and every object parsed as valid STIX 2.1.

| Step | Result |
| --- | --- |
| Discovery (`taxii2/`) | Works. One API root, which is also the default. |
| API root (`taxii2/api/`) | Works. Version `application/taxii+json;version=2.1`. |
| Collections | Works. One read-only collection. |
| Manifest | Works. One record per object. |
| Objects | Works. The whole collection comes back in one response. |
| Pagination | Not used. `more` is always `false`, so a client never asks for a next page. |
| Filters (`match[]`, `added_after`, `limit`) | No effect. GitHub Pages ignores query strings. The client receives everything and can filter on its own side. |

## The media type limit
A TAXII 2.1 server must answer with `Content-Type: application/taxii+json;version=2.1`. GitHub Pages cannot set a custom header. It sends:

- `text/html` for every URL that ends with a slash (the form that TAXII clients use, because the discovery document lists API roots with a trailing slash).
- `application/json` for the `index.json` files.

`taxii2-client` checks the response type and stops with `Unexpected Response. Got Content-Type: 'text/html'`. Any client that checks the type strictly will do the same. Clients that read the body as JSON and ignore the type will work. It has not been tested against Microsoft Sentinel or OpenCTI.

## Workarounds
1. **Read the files directly.** Fetch `https://ksharlandjiev.github.io/cairnwatch/taxii2/api/collections/<collection id>/objects/index.json` with `curl` or any HTTP library. The `objects` array is a list of STIX 2.1 objects. The same data is in the STIX bundle in each release.
2. **Use a different export.** The STIX bundle (`cairnwatch-stix-2.1.json` in the release) and the CSV files need no TAXII client.
3. **Serve a copy with the right type.** Run `node tools/build-site.mjs --base https://your.host/prefix`, upload the `taxii2/` folder to a web server or object store that you control, and set the type for those files to `application/taxii+json;version=2.1`. For nginx, add `types { }` and `default_type "application/taxii+json;version=2.1";` to the `location /taxii2/` block, and `index index.html;`. For an object store, set the `Content-Type` metadata on each file when you upload it. The `--base` option changes the absolute URLs inside the files, so a client stays on your host.
4. **Relax the client.** In your own code, you can accept the response type before the client checks it. This depends on the client and is on your own risk.
