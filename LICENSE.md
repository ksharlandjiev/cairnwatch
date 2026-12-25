# Licences

Cairnwatch has three parts, each under its own licence. The full texts are in `LICENSES/`.

| Part | Files | Licence |
|---|---|---|
| Data and text | `data/campaigns/`, `feeds/indicators/`, `feeds/`, `guides/`, the website | [Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSES/CC-BY-4.0.txt) |
| Detection rules | the rule pack from `tools/to-ruleset.mjs` (and YARA or Sigma rules when added) | [Detection Rule License 1.1 (DRL 1.1)](LICENSES/DRL-1.1.md) |
| Tools | `tools/`, `tests/`, `.github/` | [Apache License 2.0](LICENSES/Apache-2.0.txt) |

## How to give credit (CC BY 4.0)
"Indicators from Cairnwatch (https://github.com/ksharlandjiev/cairnwatch), CC BY 4.0." Say if you changed the data, for example "filtered to critical indicators".

## Not covered
- Short quotes from public reports (the `quote` fields) remain the work of their publishers. They are included as quotations with a link and credit.
- Indicator values (domains, addresses, hashes) are facts. Anyone may use facts; the licence covers our text, selection and structure.
- The name "Cairnwatch" and any logo are not licensed under any of the above.

## Contributions
By submitting a contribution you confirm that you have the right to submit it and you license it under the same terms as the part it belongs to (inbound = outbound). Sign your commits with `git commit -s` (Developer Certificate of Origin 1.1, https://developercertificate.org/).
