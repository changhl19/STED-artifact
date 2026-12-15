#!/usr/bin/env python3
"""Measure structural complexity of every STED source sample.

The sole structural metric family used by the manuscript is McCabe cyclomatic
complexity (CCN), as implemented by Lizard.  The official Lizard ``outside``
extension includes a file's top-level region as one analysis unit.  This
matters for PHP scripts and source fragments that contain executable logic
outside a named function.  The script records named functions/methods
separately from this global unit and retains aggregates over all analysis
units.  Mean and maximum CCN are complementary file-level aggregations of the
same metric: maximum CCN defines the primary outcome strata, while mean CCN is
used for a sensitivity check.  Thus every sample has a structural measure
without assigning a synthetic CCN of zero to files with no detected named
function.

This analysis is intentionally independent of translation outcomes.  NLOC and
Lizard token count are retained as size descriptors, not complexity proxies.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Sequence

import lizard


SUPPORTED_EXTENSIONS = {"c", "cc", "cpp", "cxx", "java", "php"}
EXPECTED_LIZARD_VERSION = "1.24.0"
LANGUAGE_LABELS = {
    "c": "C/C++",
    "cc": "C/C++",
    "cpp": "C/C++",
    "cxx": "C/C++",
    "java": "Java",
    "php": "PHP",
}
OUTSIDE_ANALYZER = lizard.FileAnalyzer(lizard.get_extensions(["outside"]))


def percentile(values: Sequence[float], probability: float) -> float | None:
    """Return a linearly interpolated percentile (NumPy's default method)."""

    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def distribution(values: Iterable[float | int | None]) -> dict[str, Any]:
    """Summarize a numeric distribution while excluding unavailable values."""

    cleaned = [float(value) for value in values if value is not None]
    if not cleaned:
        return {
            "n": 0,
            "mean": None,
            "standard_deviation": None,
            "minimum": None,
            "q1": None,
            "median": None,
            "q3": None,
            "maximum": None,
        }
    return {
        "n": len(cleaned),
        "mean": statistics.fmean(cleaned),
        "standard_deviation": statistics.stdev(cleaned)
        if len(cleaned) > 1
        else 0.0,
        "minimum": min(cleaned),
        "q1": percentile(cleaned, 0.25),
        "median": percentile(cleaned, 0.50),
        "q3": percentile(cleaned, 0.75),
        "maximum": max(cleaned),
    }


def normalize_extension(item: dict[str, Any]) -> tuple[str, str, bool]:
    """Resolve language, preferring the curated extension annotation."""

    declared = str(item.get("file_extension") or "").strip().lower().lstrip(".")
    filename_extension = Path(str(item.get("filename") or "")).suffix.lower().lstrip(
        "."
    )
    extension = declared or filename_extension
    if extension not in SUPPORTED_EXTENSIONS:
        raise ValueError(f"unsupported or missing source extension: {extension!r}")
    mismatch = bool(declared and filename_extension and declared != filename_extension)
    return extension, filename_extension, mismatch


def sample_status(path: Path) -> str:
    stem = path.stem.lower()
    if stem.endswith("_patch"):
        return "patched"
    if stem.endswith("_vul"):
        return "vulnerable"
    raise ValueError(f"cannot infer patched/vulnerable status from {path.name}")


def ccn_band(maximum_ccn: int | None) -> str:
    """Return a descriptive interval for an available maximum CCN."""

    if maximum_ccn is None:
        return "not_available"
    if maximum_ccn <= 10:
        return "1_10"
    if maximum_ccn <= 20:
        return "11_20"
    if maximum_ccn <= 50:
        return "21_50"
    return "over_50"


def analyze_sample(
    item: dict[str, Any], source_file: Path, source_root: Path, index: int
) -> dict[str, Any]:
    extension, filename_extension, extension_mismatch = normalize_extension(item)
    source_code = item.get("source_code")
    if not isinstance(source_code, str):
        raise ValueError("source_code must be a string")

    status = sample_status(source_file)
    cwe = source_file.parent.name
    sample_number = str(item.get("num", index))
    logical_filename = f"sted_sample.{extension}"
    analysis = OUTSIDE_ANALYZER.analyze_source_code(logical_filename, source_code)
    all_units = list(analysis.function_list)
    global_units = [unit for unit in all_units if unit.name == "*global*"]
    functions = [unit for unit in all_units if unit.name != "*global*"]
    if len(global_units) > 1:
        raise RuntimeError(
            f"expected at most one Lizard global analysis unit, found {len(global_units)}"
        )
    if not all_units:
        raise RuntimeError("Lizard returned no structural analysis unit")

    unit_ccns = [int(unit.cyclomatic_complexity) for unit in all_units]
    unit_nlocs = [int(unit.nloc) for unit in all_units]
    unit_tokens = [int(unit.token_count) for unit in all_units]
    function_ccns = [int(function.cyclomatic_complexity) for function in functions]
    function_nlocs = [int(function.nloc) for function in functions]
    function_tokens = [int(function.token_count) for function in functions]
    function_names = [str(function.long_name) for function in functions]

    maximum_ccn = max(unit_ccns)
    relative_source_file = source_file.relative_to(source_root).as_posix()
    return {
        "sample_id": f"{cwe}/{status}/{sample_number}/{extension}",
        "source_json": relative_source_file,
        "source_index": index,
        "sample_number": sample_number,
        "cwe_group": cwe,
        "status": status,
        "language": LANGUAGE_LABELS[extension],
        "extension_used": extension,
        "filename": str(item.get("filename") or ""),
        "filename_extension": filename_extension,
        "extension_mismatch": extension_mismatch,
        "cve_id": str(item.get("CVE_id") or ""),
        "source_sha256": hashlib.sha256(source_code.encode("utf-8")).hexdigest(),
        "nloc": int(analysis.nloc),
        "lizard_token_count": int(analysis.token_count),
        "detected_function_count": len(functions),
        "global_region_emitted": bool(global_units),
        "global_region_ccn": int(global_units[0].cyclomatic_complexity)
        if global_units
        else None,
        "analysis_unit_count": len(all_units),
        "total_ccn": sum(unit_ccns),
        "mean_ccn": statistics.fmean(unit_ccns),
        "median_ccn": statistics.median(unit_ccns),
        "maximum_ccn": maximum_ccn,
        "maximum_unit_nloc": max(unit_nlocs),
        "maximum_unit_tokens": max(unit_tokens),
        "total_function_ccn": sum(function_ccns) if function_ccns else None,
        "mean_function_ccn": statistics.fmean(function_ccns)
        if function_ccns
        else None,
        "median_function_ccn": statistics.median(function_ccns)
        if function_ccns
        else None,
        "maximum_function_ccn": maximum_ccn,
        "maximum_function_nloc": max(function_nlocs) if function_nlocs else None,
        "maximum_function_tokens": max(function_tokens) if function_tokens else None,
        "maximum_ccn_band": ccn_band(maximum_ccn),
        "analysis_status": "analyzed_with_functions"
        if functions
        else "analyzed_global_only",
        "analysis_unit_names_json": json.dumps(
            [str(unit.long_name) for unit in all_units], ensure_ascii=False
        ),
        "analysis_unit_ccns_json": json.dumps(unit_ccns),
        "function_names_json": json.dumps(function_names, ensure_ascii=False),
        "function_ccns_json": json.dumps(function_ccns),
        "function_nlocs_json": json.dumps(function_nlocs),
    }


def summarize_group(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    with_functions = [
        record
        for record in records
        if record["analysis_status"] == "analyzed_with_functions"
    ]
    return {
        "sample_count": len(records),
        "structurally_analyzed_sample_count": len(records),
        "structural_analysis_coverage_percent": 100.0 if records else None,
        "sample_with_detected_function_count": len(with_functions),
        "no_detected_function_count": sum(
            record["analysis_status"] == "analyzed_global_only" for record in records
        ),
        "function_detection_coverage_percent": 100.0 * len(with_functions) / len(records)
        if records
        else None,
        "global_region_emitted_count": sum(
            bool(record["global_region_emitted"]) for record in records
        ),
        "global_region_not_emitted_count": sum(
            not bool(record["global_region_emitted"]) for record in records
        ),
        "detected_function_count": distribution(
            record["detected_function_count"] for record in records
        ),
        "nloc": distribution(record["nloc"] for record in records),
        "lizard_token_count": distribution(
            record["lizard_token_count"] for record in records
        ),
        "global_region_ccn": distribution(
            record["global_region_ccn"] for record in records
        ),
        "analysis_unit_count": distribution(
            record["analysis_unit_count"] for record in records
        ),
        "mean_ccn": distribution(record["mean_ccn"] for record in records),
        "maximum_ccn": distribution(record["maximum_ccn"] for record in records),
        "total_ccn": distribution(record["total_ccn"] for record in records),
        "mean_function_ccn": distribution(
            record["mean_function_ccn"] for record in with_functions
        ),
        "maximum_function_ccn": distribution(
            record["maximum_function_ccn"] for record in with_functions
        ),
        "total_function_ccn": distribution(
            record["total_function_ccn"] for record in with_functions
        ),
        "maximum_ccn_band_counts": dict(
            sorted(Counter(record["maximum_ccn_band"] for record in records).items())
        ),
    }


def grouped_summary(
    records: Sequence[dict[str, Any]], key: str
) -> dict[str, dict[str, Any]]:
    groups: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        groups[str(record[key])].append(record)
    return {name: summarize_group(groups[name]) for name in sorted(groups)}


def write_csv(path: Path, records: Sequence[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(records[0])
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)


def main() -> None:
    artifact_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source-root",
        type=Path,
        default=artifact_root / "data" / "source_samples",
    )
    parser.add_argument(
        "--records-output",
        type=Path,
        default=artifact_root / "results" / "revision" / "source_complexity_records.csv",
    )
    parser.add_argument(
        "--summary-output",
        type=Path,
        default=artifact_root / "results" / "revision" / "source_complexity_summary.json",
    )
    parser.add_argument("--expected-count", type=int, default=720)
    args = parser.parse_args()

    try:
        lizard_version = importlib.metadata.version("lizard")
    except importlib.metadata.PackageNotFoundError as exc:
        raise RuntimeError("Lizard is not installed; install requirements.txt") from exc
    if lizard_version != EXPECTED_LIZARD_VERSION:
        raise RuntimeError(
            f"expected Lizard {EXPECTED_LIZARD_VERSION}, found {lizard_version}"
        )

    source_root = args.source_root.resolve()
    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for source_file in sorted(source_root.rglob("*.json")):
        with source_file.open(encoding="utf-8") as handle:
            items = json.load(handle)
        if not isinstance(items, list):
            raise ValueError(f"expected a JSON array in {source_file}")
        for index, item in enumerate(items, start=1):
            try:
                records.append(analyze_sample(item, source_file, source_root, index))
            except Exception as exc:  # retain the sample and make failures auditable
                errors.append(
                    {
                        "source_json": source_file.relative_to(source_root).as_posix(),
                        "source_index": str(index),
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                )

    if len(records) + len(errors) != args.expected_count:
        raise RuntimeError(
            f"expected {args.expected_count} samples, found {len(records) + len(errors)}"
        )

    records.sort(key=lambda record: record["sample_id"])
    if records:
        write_csv(args.records_output, records)

    try:
        source_root_display = source_root.relative_to(artifact_root).as_posix()
    except ValueError:
        source_root_display = source_root.as_posix()

    summary = {
        "schema_version": 1,
        "method": {
            "primary_metric": "McCabe cyclomatic complexity (CCN)",
            "implementation": "Lizard",
            "lizard_version": lizard_version,
            "lizard_extension": "outside",
            "unit": "detected function/method or the file-level global region",
            "file_aggregates": [
                "detected function count",
                "global-region CCN",
                "mean analysis-unit CCN",
                "median analysis-unit CCN",
                "maximum analysis-unit CCN",
                "total analysis-unit CCN",
            ],
            "manuscript_aggregation_policy": (
                "Mean and maximum analysis-unit CCN are reported as complementary "
                "file-level aggregations of the same McCabe CCN metric. Maximum "
                "CCN defines the primary outcome tiers; mean CCN is retained for "
                "the sensitivity analysis."
            ),
            "size_descriptors": ["NLOC", "Lizard token count"],
            "top_level_policy": (
                "Lizard's official outside extension analyzes top-level code as "
                "one global unit. Named-function-only aggregates remain null when "
                "no named function or method is detected; whole-file aggregates "
                "include the global unit and are available for every sample."
            ),
            "outcome_linkage": "none; source-corpus characterization only",
        },
        "source_root": source_root_display,
        "expected_sample_count": args.expected_count,
        "successfully_processed_sample_count": len(records),
        "analysis_error_count": len(errors),
        "extension_annotation_mismatch_count": sum(
            bool(record["extension_mismatch"]) for record in records
        ),
        "overall": summarize_group(records),
        "by_language": grouped_summary(records, "language"),
        "by_status": grouped_summary(records, "status"),
        "by_cwe_group": grouped_summary(records, "cwe_group"),
        "errors": errors,
    }
    args.summary_output.parent.mkdir(parents=True, exist_ok=True)
    with args.summary_output.open("w", encoding="utf-8") as handle:
        json.dump(summary, handle, ensure_ascii=False, indent=2)
        handle.write("\n")

    if errors:
        raise RuntimeError(
            f"complexity analysis failed for {len(errors)} of {args.expected_count} samples; "
            f"see {args.summary_output}"
        )

    print(json.dumps(summary["overall"], ensure_ascii=False, indent=2))
    print(f"records: {args.records_output}")
    print(f"summary: {args.summary_output}")


if __name__ == "__main__":
    main()
