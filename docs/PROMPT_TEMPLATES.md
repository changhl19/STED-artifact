# Complete prompt templates

The [Prompt Templates document](Prompt_Templates.pdf) provides the complete
prompt presentation for *When Code Crosses Borders: A Security-Centric Study
of LLM-based Code Translation*. It can be read independently of the manuscript.
The [source archive](Prompt_Templates_Source.zip) contains its LaTeX source and
all included prompt files.

## Coverage

| Section | Listings | Contents |
| --- | --- | --- |
| A. Baseline and Naive Translation | 1–4 | Shared system message, complete baseline user template, JSON/code-block output variants, and Naive security instruction with assembly rules |
| B. LLM-as-a-Judge Reference Workflow | 5–8 | Shared system message, full initial and arbitration instructions, input/output fields, escalation rule, and CWE-89 patched-source one-shot example |
| C. RAG Translation | 9 | Complete RAG template, retrieved-lesson fields, source-side guard cues, and rules for optional and repeated blocks |

## Implementations and plain-text files

- [Baseline prompt construction](../scripts/translation/baseline_prompt.py)
- [Naive prompt construction](../scripts/translation/naive_prompt.py)
- [RAG prompt construction](../scripts/mitigation/hybrid_security_rag.py)
- [Judge reference workflow](../scripts/evaluation/reference_judge.py)
- [Initial judge instruction](../prompts/reference_judge/initial.txt)
- [Arbitration instruction](../prompts/reference_judge/arbitration.txt)
- [Illustrative one-shot example](../prompts/reference_judge/example_cwe89.json)

The document specifies placeholder substitution, source escaping, code fences,
and conditional blocks. The executable builders supply the exact request
formatting. The example is an illustrative CWE-89 patched-source case;
other groups use a disjoint CWE/status-matched demonstration, as explained in
the document and repository README. No new examples or evaluation labels are
introduced by this documentation.
