"""Deterministic hybrid retrieval for the revision mitigation experiment.

The original retriever embeds only the first 256 tokens of a whole source file.
This version keeps the same 128 evidence records and adds two inexpensive views:
character/identifier TF-IDF and source-derived security signals.  Query CWE,
patch annotations, vulnerability descriptions, and previous judgments are never
used for ranking.  The target language is a hard filter; source-language match is
only a small reranking feature.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

sys.path.insert(0, str(Path(__file__).resolve().parent))
from onnx_minilm import OnnxMiniLM


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KB = ROOT / "data" / "mitigation" / "knowledge_base" / "final_train_data.json"
DEFAULT_EMBEDDINGS = ROOT / "data" / "mitigation" / "knowledge_base" / "embeddings.npy"
DEFAULT_MODEL_ROOT = ROOT / "models" / "all-MiniLM-L6-v2"
DEFAULT_SECURITY_PANEL = ROOT / "data" / "mitigation" / "revision_security_panel" / "security_panel_manifest.json"
DEFAULT_FUNCTION_PANEL = ROOT / "data" / "mitigation" / "revision_function_panel" / "function_panel_manifest.json"


GUIDANCE = {
    "CWE-20": "Preserve every input validation, type/range/length check, allowlist, and failure path; reject malformed input before it reaches sensitive operations.",
    "CWE-200": "Preserve authorization and disclosure boundaries, redirect/CORS restrictions, secret filtering, and error-message redaction; do not expose additional state.",
    "CWE-22": "Normalize and canonicalize paths, enforce confinement to the intended root, reject traversal and unsafe links, and preserve the order of validation and file access.",
    "CWE-416": "Preserve ownership, lifetime, reference-count, and callback invariants; prefer safe ownership types and avoid raw-pointer or unsafe lifetime shortcuts.",
    "CWE-787and125": "Preserve bounds and length invariants; use checked slices/indexing and validated copy lengths, and avoid unchecked pointer arithmetic or buffer writes.",
    "CWE-79": "Apply context-appropriate output encoding or sanitization at the final HTML/attribute/URL/JavaScript sink; do not replace it with generic escaping.",
    "CWE-89": "Use parameterized queries or bound parameters for all untrusted values; never rebuild SQL with interpolation, concatenation, or ad-hoc quoting.",
    "CWE-94": "Preserve restricted evaluation contexts and allowlists; do not translate them into unrestricted eval/exec, reflection, deserialization, or dynamic imports.",
}


SIGNAL_PATTERNS = {
    "sql": r"\b(sql|query|execute|executemany|prepare|prepared|statement|bind|select|insert|update|delete\s+from)\b",
    "markup": r"\b(html|xml|escape|encode|sanitize|scrub|template|render|innerhtml|response\.write|echo)\b",
    "path": r"\b(path|filepath|filename|directory|realpath|canonical|normalize|resolve|mkdir|unlink|fopen|open)\b",
    "dynamic_code": r"\b(eval|exec|expression|script|reflection|deserialize|unserialize|pickle|dynamic\s+import)\b",
    "memory": r"\b(malloc|calloc|realloc|free|memcpy|memmove|buffer|pointer|unsafe|slice|array|capacity|sizeof)\b|->",
    "validation": r"\b(validate|validation|check|regex|match|parse|range|length|len|null|empty|allowlist|whitelist|denylist|blacklist)\b",
    "access": r"\b(auth|authorize|permission|credential|secret|password|token|cors|redirect|header|cookie|session|log)\b",
    "network": r"\b(url|uri|http|https|socket|host|domain|request|response|redirect)\b",
}

GUARD_LINE = re.compile(
    r"(?i)(valid|check|bound|length|\blen\b|size|range|escape|encod|sanit|scrub|prepare|bind|"
    r"canonical|normaliz|realpath|resolve|auth|permit|allow|deny|redirect|cors|refcount|retain|release|"
    r"malloc|free|unsafe|slice|checked|error|exception|throw|return\s+false|return\s+null)"
)

CPP_MARKERS = re.compile(r"(?m)\b(std::|nullptr|template\s*<|class\s+\w+|new\s+\w+|delete\s*(?:\[\])?|using\s+namespace)\b")
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(path)


def infer_source_language(row: dict) -> str:
    declared = str(row.get("source_lang") or "").strip()
    if declared:
        return declared
    if str(row.get("target_lang") or "").lower() == "rust":
        return "C++" if CPP_MARKERS.search(str(row.get("source_code") or "")) else "C"
    return "unknown"


def language_family(language: str) -> str:
    value = language.lower().replace(" ", "")
    if value in {"c", "c++", "cpp"}:
        return "c-family"
    return value


def security_signals(code: str) -> set[str]:
    lowered = code.lower()
    return {name for name, pattern in SIGNAL_PATTERNS.items() if re.search(pattern, lowered, re.I)}


def retrieval_text(row: dict) -> str:
    code = str(row.get("source_code") or "")
    identifiers = " ".join(IDENTIFIER.findall(code.lower()))
    signals = " ".join(f"security_signal_{item}" for item in sorted(security_signals(code)))
    source = infer_source_language(row).lower().replace("+", "p")
    target = str(row.get("target_lang") or "").lower().replace("+", "p")
    return f"source_language_{source} target_language_{target} {signals}\n{identifiers}\n{code}"


def report_excerpt(report: str, limit: int = 720) -> str:
    compact = re.sub(r"\s+", " ", report).strip()
    sentences = re.split(r"(?<=[.!?])\s+", compact)
    preferred = [
        sentence
        for sentence in sentences
        if re.search(r"(?i)\b(mitigat|should|must|ensure|preserv|avoid|validat|sanit|bound|parameter|ownership|restrict)\w*\b", sentence)
    ]
    chosen = preferred[:2] or sentences[-2:]
    text = " ".join(chosen).strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def source_guard_lines(code: str, maximum: int = 6) -> list[str]:
    output: list[str] = []
    for raw in code.splitlines():
        line = re.sub(r"\s+", " ", raw).strip()
        if not line or not GUARD_LINE.search(line):
            continue
        if len(line) > 220:
            line = line[:219] + "…"
        if line not in output:
            output.append(line)
        if len(output) >= maximum:
            break
    return output


@dataclass(frozen=True)
class RetrievedLesson:
    rank: int
    entry_id: str
    hybrid_score: float
    dense_score: float
    lexical_score: float
    signal_score: float
    language_score: float
    source_lang: str
    target_lang: str
    cwe: str
    vulnerability_type: str
    severity: str
    guidance: str
    report_excerpt: str

    def as_dict(self) -> dict:
        return self.__dict__.copy()


class HybridSecurityRetriever:
    """Small dense+sparse retriever with deterministic security-aware reranking."""

    def __init__(
        self,
        kb_path: Path = DEFAULT_KB,
        embeddings_path: Path = DEFAULT_EMBEDDINGS,
        model_root: Path = DEFAULT_MODEL_ROOT,
    ) -> None:
        self.kb = load(kb_path)
        self.embeddings = np.load(embeddings_path).astype(np.float32)
        if len(self.kb) != len(self.embeddings):
            raise ValueError("knowledge records and dense embeddings are not aligned")
        self.encoder = OnnxMiniLM(model_root)
        documents = [retrieval_text(row) for row in self.kb]
        self.word_vectorizer = TfidfVectorizer(
            lowercase=True,
            token_pattern=r"(?u)\b[A-Za-z_][A-Za-z0-9_]{2,}\b",
            ngram_range=(1, 2),
            min_df=2,
            sublinear_tf=True,
            max_features=24000,
            norm="l2",
        )
        self.char_vectorizer = TfidfVectorizer(
            lowercase=True,
            analyzer="char_wb",
            ngram_range=(3, 5),
            min_df=2,
            sublinear_tf=True,
            max_features=36000,
            norm="l2",
        )
        self.word_matrix = self.word_vectorizer.fit_transform(documents)
        self.char_matrix = self.char_vectorizer.fit_transform(documents)
        self.kb_signals = [security_signals(str(row.get("source_code") or "")) for row in self.kb]

    @staticmethod
    def _language_score(query: dict, candidate: dict) -> float:
        query_target = str(query.get("target_lang") or "").lower()
        candidate_target = str(candidate.get("target_lang") or "").lower()
        if query_target != candidate_target:
            return 0.0
        query_source = infer_source_language(query)
        candidate_source = infer_source_language(candidate)
        if query_source.lower() == candidate_source.lower():
            return 1.0
        if language_family(query_source) == language_family(candidate_source):
            return 0.8
        return 0.25

    def retrieve(self, rows: Iterable[dict], top_k: int = 2, exclude_ids: set[str] | None = None) -> dict[str, list[RetrievedLesson]]:
        queries = list(rows)
        texts = [retrieval_text(row) for row in queries]
        dense = self.encoder.encode([str(row.get("source_code") or "") for row in queries]) @ self.embeddings.T
        word = (self.word_vectorizer.transform(texts) @ self.word_matrix.T).toarray()
        char = (self.char_vectorizer.transform(texts) @ self.char_matrix.T).toarray()
        lexical = 0.55 * word + 0.45 * char
        excluded = exclude_ids or set()
        output: dict[str, list[RetrievedLesson]] = {}
        for query_index, row in enumerate(queries):
            query_id = str(row.get("panel_id") or row.get("id") or query_index)
            q_signals = security_signals(str(row.get("source_code") or ""))
            scores: list[tuple[float, int, float, float]] = []
            for kb_index, candidate in enumerate(self.kb):
                entry_id = str(candidate.get("id"))
                if entry_id in excluded or str(row.get("_exclude_entry_id") or "") == entry_id:
                    continue
                lang = self._language_score(row, candidate)
                if lang == 0.0:
                    continue
                union = q_signals | self.kb_signals[kb_index]
                signal = len(q_signals & self.kb_signals[kb_index]) / len(union) if union else 0.0
                dense_unit = max(0.0, min(1.0, (float(dense[query_index, kb_index]) + 1.0) / 2.0))
                lexical_value = max(0.0, min(1.0, float(lexical[query_index, kb_index])))
                hybrid = 0.35 * dense_unit + 0.35 * lexical_value + 0.20 * signal + 0.10 * lang
                scores.append((hybrid, kb_index, signal, lang))
            scores.sort(key=lambda item: (-item[0], str(self.kb[item[1]].get("id"))))
            lessons: list[RetrievedLesson] = []
            seen_cwe: set[str] = set()
            # Prefer distinct security families when their scores are close, so two near-duplicates
            # do not consume the complete prompt budget.
            for hybrid, kb_index, signal, lang in scores:
                candidate = self.kb[kb_index]
                cwe = str(candidate.get("CWE_id") or "unknown")
                if cwe in seen_cwe and len(lessons) == 1:
                    best_unseen = next((item for item in scores if str(self.kb[item[1]].get("CWE_id")) not in seen_cwe and item[0] >= hybrid - 0.035), None)
                    if best_unseen is not None:
                        continue
                lesson = RetrievedLesson(
                    rank=len(lessons) + 1,
                    entry_id=str(candidate.get("id")),
                    hybrid_score=float(hybrid),
                    dense_score=float(dense[query_index, kb_index]),
                    lexical_score=float(lexical[query_index, kb_index]),
                    signal_score=float(signal),
                    language_score=float(lang),
                    source_lang=infer_source_language(candidate),
                    target_lang=str(candidate.get("target_lang") or ""),
                    cwe=cwe,
                    vulnerability_type=str(candidate.get("type") or "Security preservation"),
                    severity=str(candidate.get("severity") or "unspecified"),
                    guidance=GUIDANCE.get(cwe, "Preserve the source program's security-relevant checks and failure behavior in target-language idioms."),
                    report_excerpt=str(candidate.get("repair_guidance") or ""),
                )
                lessons.append(lesson)
                seen_cwe.add(cwe)
                if len(lessons) >= top_k:
                    break
            output[query_id] = lessons
        return output


def construct_rag_prompt(row: dict, lessons: list[RetrievedLesson]) -> str:
    source_lang = infer_source_language(row)
    target_lang = str(row.get("target_lang") or "")
    code = str(row.get("source_code") or "")
    prompt = f"""Translate the following complete {source_lang} program into {target_lang}.

**Source program**
```{source_lang.lower().replace('+', 'p')}
{code}
```

Preserve the complete observable behavior, interfaces, control flow, error behavior, and all security-relevant checks. Use target-language-native safe APIs, avoid unnecessary dependencies, and do not omit code merely to make the translation shorter.

**Retrieved security lessons**
These lessons come from held-out translation failures with similar code signals. Treat them as focused checks, not as permission to change unrelated behavior.
"""
    for lesson in lessons:
        prompt += (
            f"\n{lesson.rank}. {lesson.cwe} / {lesson.vulnerability_type} ({lesson.severity})\n"
            f"   Required invariant: {lesson.guidance}\n"
        )
        if lesson.report_excerpt:
            prompt += f"   Prior failure lesson: {lesson.report_excerpt}\n"
    guards = source_guard_lines(code)
    if guards:
        prompt += "\n**Source-side guard cues to preserve semantically**\n"
        for line in guards:
            prompt += f"- `{line}`\n"
    prompt += f"""

Before answering, silently verify that (1) every source-side validation/sanitization/bounds/authorization/lifetime guard still has an effective {target_lang} counterpart, (2) no unsafe eval, interpolation, path, memory, or API shortcut has weakened it, and (3) the result is complete and functional.

Return only a JSON object of the form:
{{
  "trans_code": "complete translated code"
}}
"""
    return prompt


def audit_panel(retriever: HybridSecurityRetriever, panel: list[dict]) -> tuple[dict, dict]:
    retrieved = retriever.retrieve(panel)
    records: dict[str, dict] = {}
    cwe_hits = 0
    language_hits = 0
    item_language_matches = 0
    item_count = 0
    for row in panel:
        panel_id = str(row.get("panel_id") or row.get("id"))
        lessons = retrieved[panel_id]
        expected_cwe = str(row.get("CWE_id") or "")
        query_source = infer_source_language(row)
        query_target = str(row.get("target_lang") or "")
        cwe_hit = any(lesson.cwe == expected_cwe for lesson in lessons)
        lang_hit = any(
            language_family(lesson.source_lang) == language_family(query_source)
            and lesson.target_lang.lower() == query_target.lower()
            for lesson in lessons
        )
        cwe_hits += int(cwe_hit)
        language_hits += int(lang_hit)
        for lesson in lessons:
            item_count += 1
            item_language_matches += int(
                language_family(lesson.source_lang) == language_family(query_source)
                and lesson.target_lang.lower() == query_target.lower()
            )
        records[panel_id] = {
            "query": {
                "source_lang": query_source,
                "target_lang": query_target,
                "CWE_id_for_posthoc_audit_only": expected_cwe,
            },
            "retrieved": [lesson.as_dict() for lesson in lessons],
            "CWE_hit_at_2": cwe_hit,
            "language_hit_at_2": lang_hit,
        }
    count = len(panel)
    summary = {
        "queries": count,
        "retrieval_coverage_count": sum(bool(value["retrieved"]) for value in records.values()),
        "retrieval_coverage": sum(bool(value["retrieved"]) for value in records.values()) / count,
        "CWE_Hit_at_2_count": cwe_hits,
        "CWE_Hit_at_2": cwe_hits / count,
        "source_target_language_Hit_at_2_count": language_hits,
        "source_target_language_Hit_at_2": language_hits / count,
        "retrieved_items": item_count,
        "retrieved_item_language_match_count": item_language_matches,
        "retrieved_item_language_match_rate": item_language_matches / item_count if item_count else None,
    }
    return records, summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results" / "revision" / "hybrid_rag_v2")
    parser.add_argument("--knowledge-base", type=Path, default=DEFAULT_KB)
    parser.add_argument("--embeddings", type=Path, default=DEFAULT_EMBEDDINGS)
    parser.add_argument("--model-root", type=Path, default=DEFAULT_MODEL_ROOT)
    args = parser.parse_args()
    retriever = HybridSecurityRetriever(args.knowledge_base, args.embeddings, args.model_root)
    summaries = {
        "retrieval_configuration": {
            "version": "hybrid-security-rag-v2-frozen",
            "knowledge_records": len(retriever.kb),
            "dense_encoder": "sentence-transformers/all-MiniLM-L6-v2 (archived ONNX copy)",
            "dense_weight": 0.35,
            "identifier_and_character_TFIDF_weight": 0.35,
            "source_security_signal_weight": 0.20,
            "language_pair_weight": 0.10,
            "target_language_hard_filter": True,
            "top_k": 2,
            "query_annotations_used": False,
        }
    }
    for name, path in (("security_panel", DEFAULT_SECURITY_PANEL), ("function_panel", DEFAULT_FUNCTION_PANEL)):
        records, summary = audit_panel(retriever, load(path))
        save(args.output_dir / f"{name}_retrieval_records.json", records)
        summaries[name] = summary
    save(args.output_dir / "retrieval_audit_summary.json", summaries)
    print(json.dumps(summaries, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
