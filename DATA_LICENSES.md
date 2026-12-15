# Data and third-party licensing

The MIT license covers only the original STED software and related documentation that the STED contributors are entitled to license. It does not grant rights to third-party code, derived translations, or excerpts from third-party materials.

Some source samples are excerpts from third-party projects. Consult the license and any file-level notices that apply to the specific file at its source revision, not just the current license badge of the upstream repository. Use, modification, and redistribution of those samples and of translations that constitute derivative works remain subject to the applicable upstream terms. Where required, retain copyright and attribution, supply the license text, mark changes, and distribute covered derivatives under the required terms.

Use the [per-sample provenance index](metadata/source_provenance_index.json) to trace a sample, and use the [upstream inventory](metadata/upstream_license_inventory.json) as a starting point. An index entry, a CVE number, a license identifier found in a header, and a repository-level detection result are not a substitute for verified license evidence. If a license cannot be verified for a particular excerpt or derivative, no redistribution permission is asserted for it.

The manuscript, questionnaire and separately downloaded encoder do not acquire an MIT license by being mentioned in this repository. See [THIRD_PARTY_NOTICE.md](THIRD_PARTY_NOTICE.md) and [encoder download instructions](docs/ENCODER_DOWNLOAD.md).


## Sample origin and bundled upstream notices

The source metadata marks 68 examples as STED-team constructions (human_build).
They are distinct from samples whose recorded reference is incomplete. The
[origin ledger](metadata/sample_origin_ledger.csv) records this distinction
for each example.

For the two file-pinned examples derived from LEMS/jLEMS, the original
[upstream MIT notice](licenses/LEMS-jLEMS-MIT.txt) is included. Its copyright
remains with the upstream authors. The patched and earlier revisions carry the
same notice. Source-derived data and translations are not relicensed under
the STED MIT grant. See the [provenance index](metadata/source_provenance_index.json).


## License texts referenced by sample headers

[Observed sample license headers](metadata/observed_sample_license_notices.csv)
lists recorded SPDX identifiers and links them to the accompanying license
texts. Legacy SPDX identifiers are preserved in that ledger; equivalent
current identifiers are used for locating the text. These records do not
override upstream file-level notices or demonstrate that every requirement
for redistribution has been met. An absent entry does not place a sample
under the STED MIT license.
