# Source tiers

Every source of an indicator has a tier. The tier says how much a reader can rely on the publisher. The validator computes the confidence level from the tiers, so a contributor never sets it.

## The four tiers

| Tier | What it is | Examples |
| --- | --- | --- |
| 1 | Government and CERT advisories (CISA, NCSC, national CERTs), and a primary vendor incident report about the vendor's own product. | An advisory from CISA or the NCSC. A vendor's own incident report about its own product. |
| 2 | Established security vendor and research blogs, and the security notices of a package registry. | A named threat research blog. A registry's own security notice. |
| 3 | Community and press that cite a primary source. | A news article that links to the vendor report it is based on. |
| 4 | Forums, social posts and unattributed pages. | A forum thread, a social media post, a page with no named author or organisation. |

A host that is not on the list is tier 3. This is the safe default: a new publisher can support a value as `watch`, and a maintainer decides whether to raise the publisher to tier 2.

## Where the tier comes from

1. The host list `tools/source-tiers.txt`. One line per host: the host, a tab and the tier. A host matches itself and its subdomains, and the longest matching line wins. A maintainer adds a host after reading the publisher. A pull request that changes this file is reviewed like any other change to the rules.
2. An optional `tier` field on a source (`1` to `4`). It can only lower trust. A field that is higher than the host list gives is rejected by the validator, so a contributor cannot promote their own source. Use it for a page on a tier 2 host that is only a forum post or a reader comment, and for a tier 3 article that does not cite a primary source (tier 4).

Existing data has no `tier` field. Every publisher in it is on the host list as tier 2, so it validates unchanged and no confidence level moves.

## Rules the validator enforces

- **Critical** needs two independent publishers among the sources of tier 1 to 3, and at least one of those is tier 1 or 2. A held sample stays critical on its own, as before.
- **Tier 3 alone is `watch` at most.** Two press articles are not enough, because both depend on a primary source that is not listed.
- **A sole tier 4 source is rejected.** If every source of a value is tier 4, the validator reports an error and the value cannot be added until a source of tier 1 to 3 supports it.
- **A tier 4 source never corroborates.** It is not counted as a second publisher. It may be listed next to a better source.
- **Independence means different publishers.** Two sources are one publisher when they share a publisher name or a URL host, so the same vendor republished on two sites, or under two names on one site, counts once.
- Weak value types (`md5`, `sha1`, `ja3`, `ja3s`, `jarm`) stay capped at `watch`, whatever the tiers.

## How to find the right tier

1. Open the host list and search for the host of your source.
2. If it is not listed, treat it as tier 3. Cite the primary source in your quote or in the campaign references, and say in the pull request why the publisher should be tier 2.
3. If the page is a forum thread, a social post or has no named publisher, set `"tier": 4` on the source, and add a source of tier 1 to 3 as well.

## Reports

`node tools/quality-report.mjs` prints, for each campaign, how many values rest on each tier, how many have a single source, how many are near expiry, and whether the campaign has check and fix steps.
