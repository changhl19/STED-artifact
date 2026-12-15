# STED: Security-centric evaluation of LLM-based code translation

STED is the research artifact for *When Code Crosses Borders: A Security-Centric Study of LLM-Based Code Translation*. It studies whether LLM-based code translation preserves functionality and whether it introduces or preserves vulnerabilities. It also evaluates a retrieval-augmented strategy that gives the translator relevant repair guidance.

**Paper:** [Author manuscript PDF prepared for the arXiv revision](docs/STED_arXiv_Manuscript.pdf) · [Public arXiv record](https://arxiv.org/abs/2509.06504) · [IEEE TIFS Early Access](https://doi.org/10.1109/TIFS.2026.3746885). The included manuscript is not IEEE's production PDF and does not purport to be a version already announced by arXiv.

## How the artifact fits together

1. **Source inputs.** Start from 720 curated source examples (480 patched, 240 vulnerable), spanning Java, PHP, C and C++. Read the source and provenance indices alongside the examples; the JSON containers store code as data.
2. **Baseline translation.** Compare archived baseline translations against their corresponding source inputs. Source status, localization annotations and identifiers tell you what was translated, not whether the translation passed human review.
3. **Translation with guidance.** Compare Baseline, Naive and Hybrid-RAG v2 for two models on frozen security and functionality panels. Hybrid-RAG retrieves relevant entries from the 128-entry knowledge base and adds their repair guidance to the translation prompt. The panels are conditioned on baseline selection criteria; they are not new random samples of all translations.
4. **Evaluation.** Apply the supplied metric helpers to independently obtained functionality and security judgments. The reference LLM judge is an optional assistive workflow using initial assessments and arbitration; it is not the paper's human ground truth.

## What is included

| Component | Count | Where to look |
| --- | ---: | --- |
| Curated source records and per-sample copies | 720 | [Source records](data/source_samples/), [individual samples](data/source_files/), [provenance index](metadata/source_provenance_index.json) |
| Archived baseline translations | 6,000 | [Translation records](data/translations/) |
| Frozen mitigation panel inputs | 67 security + 67 functionality | [Security panel](data/mitigation/revision_security_panel/), [functionality panel](data/mitigation/revision_function_panel/) |
| Archived mitigation comparison outputs | 804 | Same panel directories |
| Hybrid-RAG v2 knowledge rows, saved embeddings and retrieval audit | 128 knowledge rows | [Knowledge base](data/mitigation/knowledge_base/), [retrieval audit](metadata/retrieval_audit/) |
| Prompt formats and reference judge | 9 appendix listings | [Prompt guide](docs/PROMPT_TEMPLATES.md), [reference judge documentation and schemas](docs/REPRODUCIBILITY.md) |
| Developer questionnaire | 15 unfilled questions | [Questionnaire](docs/Questionnaire.pdf) |

See [the record counts](metadata/release_counts.json), [source-to-translation variant notes](metadata/archived_source_variants.json) and [frozen model identifiers](metadata/models.json). Archived outputs are not reruns against subsequently corrected source examples; see the reproducibility guide before comparing or reusing them.

## Start here

Run from the repository root with Python 3.12. Create and activate a virtual environment first. On Windows PowerShell, use .venv/Scripts/Activate.ps1; on macOS/Linux, use source .venv/bin/activate.

    python -m venv .venv
    python -m pip install -r requirements.txt
    python scripts/validate_release.py

The validation command checks available counts, the archive schema and file hashes; it does not invoke a translation model or execute the collected programs. Always treat code samples and archived outputs as untrusted data.

| I want to… | Use… | Extra requirements |
| --- | --- | --- |
| Browse or compare existing records | The data and metadata directories above | No remote model calls required |
| Recompute source-code complexity | python scripts/analysis/source_complexity_analysis.py | Installed requirements and the curated source data |
| Verify the frozen retrieval and prompt fingerprints | python scripts/mitigation/check_frozen_retrieval.py | Download the pinned encoder and tokenizer using the [encoder guide](docs/ENCODER_DOWNLOAD.md); no model files are bundled |
| Adapt the translation pipeline to authorized inputs | [Prompt guide](docs/PROMPT_TEMPLATES.md) and python scripts/run_translation.py --help | Real model runs require a separately supplied provider adapter; see the [reproducibility guide](docs/REPRODUCIBILITY.md) |
| Compute FCR, VIR and VPR for independently judged outputs | python scripts/analysis/metrics.py --help | Supply your own judgments in the documented format; do not substitute source annotations for output judgments |

## What can be verified, and what cannot

- **With this artifact:** inspect archived input/output pairs, validate available file hashes, compute source complexity and (with the pinned encoder) check the stored retrieval selection and prompt fingerprints.
- **Not included:** individual human pass/fail verdicts on translated outputs, underlying reviewer reports or completed developer questionnaires. Source-side annotations, some source-vulnerability explanations, RAG lesson types/severity/repair guidance and baseline-conditioned panel membership remain. The prompt guide also includes an illustrative judge example, not a released table of human verdicts.
- **Not exactly reproducible from this artifact alone:** the paper's full human-reviewed metrics and figures. New model generations depend on provider access, historical model versions and service behavior; use the archived outputs for a fixed comparison.

## Citation and reuse

Please cite the authors and the paper title above, using [arXiv:2509.06504](https://arxiv.org/abs/2509.06504) and/or DOI [10.1109/TIFS.2026.3746885](https://doi.org/10.1109/TIFS.2026.3746885).

The [MIT license](LICENSE) applies only to original STED software and associated documentation that the contributors are entitled to license. It does not extend to the manuscript, the questionnaire, third-party source extracts and their derivatives, or the external encoder. The [third-party notice](THIRD_PARTY_NOTICE.md) and [upstream inventory](metadata/upstream_license_inventory.json) describe provenance and outstanding redistribution checks; neither is a license grant. Retain applicable source notices and comply with upstream terms when reusing third-party materials.

See [Data and third-party licensing](DATA_LICENSES.md) for how the MIT license and upstream sample terms apply.
