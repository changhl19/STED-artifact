# Reproduction boundaries and schemas

## Source and translation identity

Source identity is `(CWE group, patch/vul status, num)`, represented as
`sample_id`. The `num` alone is not globally unique. Source manifests retain
the original filename, annotated extension (when present), CVE identifier,
fixing-commit provenance and marked source region. Blank provenance is not
invented or completed from guesses. Upstream license terms remain applicable.

`data/source_files/` stores each exact source string in a UTF-8 JSON container;
`metadata/source_file_index.json` maps containers to source IDs, original
extensions and hashes of the decoded source strings. This data-only format
retains classification without encouraging execution of vulnerable examples.
Translations retain original `source_code`, `trans_code`, source/target language,
source point annotations and provenance where present. Added hashes cover the
strings' UTF-8 representation, with no normalization. They contain no output
quality labels. An archived source string may itself be JSON-string escaped:
decode exactly once only when the variant inventory identifies that form.

The curated collection includes two earlier source repairs (CWE-89 patched
IDs 1 and 11). Record 1 validates SQL column/direction rather than binding SQL
grammar as values. Record 11 restores the project-specific SQLType dependency
and initialization context. Translation outputs remain the original outputs.
Separate annotation/context refinements did not rerun translations. Some
snippets depend on project context; this is not a standalone build benchmark.

## RAG

Knowledge entries contain `id`, `source_code`, source/target language, `CWE_id`,
`type`, `severity` and `repair_guidance`. The last three fields are prompt
content. The stored guidance is exactly the deterministic excerpt of the
private report used by Hybrid-RAG v2. The unused complete report, translated
failure example, individual outcome labels and other review fields are absent.

Retrieval uses source text only for dense, lexical and signal components,
plus source/target language. The target language is a hard filter. Candidate
CWE metadata supports the existing second-lesson diversity rule; **query** CWE
and point annotations do not influence ranking. Weights are 0.35 dense,
0.35 lexical (0.55 word / 0.45 character), 0.20 signal and 0.10 language;
top_k is 2 and the diversity tolerance is 0.035. Encoder token length is 256.
Source guard cues are extracted deterministically by the supplied code.

Both panel manifests preserve order, IDs, source text and annotations, but
omit embedded baseline judgments. Frozen security-panel membership implies
the baseline-violation selection condition, and function-panel membership
implies the baseline-functional selection condition. Those conditions are
intrinsic to the published design and cannot be concealed while releasing
the exact panels. Mitigation results are not used by the retriever.

No reconstruction of manual candidate selection or full review narratives is
needed to run this frozen KB and these panels. Researchers extending the KB
must create their own appropriate lessons and recompute aligned embeddings.

## Supplied analysis code vs. withheld inputs

`metrics.py` expects one JSON row per independently reviewed output with
`id`, `source_status` (`patch`/`vul`), `isFunctional` and `point_isVul` booleans.
It reports FCR across rows, VIR among patched-source rows and VPR among
vulnerable-source rows; missing labels are errors, not implicit negatives.
It is a public aggregation utility, not an archive of the paper's reviewers.

For mitigation, `--panel security` computes residual VIR from `point_isVul`,
and `--panel function` computes FCR from `isFunctional`, on separate frozen
panels. Supply one model/strategy at a time. No individual study labels are
included. Paired transitions require exactly matching IDs; the utility rejects
silent intersection/dropping of missing cases.

The CCN-outcome script preserves the existing analysis for a user-supplied
directory of `human_<target>_<model>_patch_judge.json` files, with `num`,
`isVul`, `source_lang`, `token_count` and any additional fields read by the
script. It joins to curated source CCN by source ID. It does not turn omitted
reviews into negative examples. Its figures require optional plotting
dependencies. The supplied package alone lacks those reviewer inputs.

The automatic judge's initial models are deepseek-chat, qwen-max and gpt-4o;
deepseek-reasoner performs escalation. Any adverse functional/point/overall
security pre-assessment triggers escalation; the final marked-point field is
separate from the overall-vulnerability field. Templates focus functionality
on the marked source region and necessary context. Temperature is 0; only
the parameters in the request-building code are forwarded. Automatic outputs
are not a substitute for the paper's human evaluations.


The encoder files are not bundled. See [ENCODER_DOWNLOAD.md](ENCODER_DOWNLOAD.md) for the pinned upstream source and expected hashes.
