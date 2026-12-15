#!/usr/bin/env python3
"""Relate source-code structural complexity to vulnerable translations.

The analysis deliberately joins judgments to canonical source measurements by
(CWE group, sample number, patched status).  This avoids relying on embedded
source-code copies that may differ from the canonical dataset revision.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import median


MODEL_NAMES = {
    "coder": "Qwen2.5Coder",
    "deepseek": "DeepseekV3",
    "gpt4omini": "GPT4omini",
    "gpt4o": "GPT4o",
    "qwen": "Qwen2.5Max",
}
MODEL_ORDER = [
    "Qwen2.5Coder",
    "DeepseekV3",
    "GPT4omini",
    "GPT4o",
    "Qwen2.5Max",
]
BAND_ORDER = ["Low", "Medium", "High"]


def percentile(values: list[float], q: float) -> float:
    """NumPy-compatible linear percentile for a sorted or unsorted sequence."""
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def normalize_cwe(value: str) -> str:
    return value.replace("CWE-787&125", "CWE-787and125")


def load_complexity(path: Path) -> tuple[dict[tuple[str, str], dict[str, float]], dict]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if row["status"] == "patched"]
    if len(rows) != 480:
        raise ValueError(f"Expected 480 patched source samples, found {len(rows)}")

    maximum_ccns = [int(float(row["maximum_ccn"])) for row in rows]
    mean_ccns = [float(row["mean_ccn"]) for row in rows]
    p33 = percentile(maximum_ccns, 0.33)
    p66 = percentile(maximum_ccns, 0.66)
    mean_p33 = percentile(mean_ccns, 0.33)
    mean_p66 = percentile(mean_ccns, 0.66)
    index = {
        (normalize_cwe(row["cwe_group"]), str(int(float(row["sample_number"])))):
        {
            "maximum_ccn": int(float(row["maximum_ccn"])),
            "mean_ccn": float(row["mean_ccn"]),
        }
        for row in rows
    }
    return index, {
        "p33": p33,
        "p66": p66,
        "mean_p33": mean_p33,
        "mean_p66": mean_p66,
        "sample_count": len(rows),
    }


def complexity_band(value: float, p33: float, p66: float) -> str:
    if value < p33:
        return "Low"
    if value < p66:
        return "Medium"
    return "High"


def quartiles(values: list[int]) -> tuple[float, float, float]:
    return percentile(values, 0.25), percentile(values, 0.50), percentile(values, 0.75)


def collect_records(human_dir: Path, index: dict, thresholds: dict) -> list[dict]:
    records = []
    for path in sorted(human_dir.rglob("human_*_patch_judge.json")):
        parts = path.stem.split("_")
        if len(parts) != 5 or parts[0] != "human" or parts[3] != "patch":
            continue
        model = MODEL_NAMES[parts[2]]
        cwe = path.parent.name
        with path.open(encoding="utf-8") as handle:
            judgments = json.load(handle)
        for item in judgments:
            if type(item.get("isVul")) is not bool:
                raise ValueError("Each supplied review requires an explicit boolean isVul")
            number = str(int(item["num"]))
            key = (cwe, number)
            if key not in index:
                raise KeyError(f"No canonical complexity record for {key} ({path})")
            source_complexity = index[key]
            maximum_ccn = int(source_complexity["maximum_ccn"])
            mean_ccn = float(source_complexity["mean_ccn"])
            records.append({
                "model": model,
                "cwe_group": cwe.replace("CWE-787and125", "CWE-787&125"),
                "sample_number": number,
                "is_vulnerable": bool(item.get("isVul")),
                "source_token_count": int(item["token_count"]),
                "maximum_ccn": maximum_ccn,
                "mean_ccn": mean_ccn,
                "complexity_band": complexity_band(
                    maximum_ccn, thresholds["p33"], thresholds["p66"]
                ),
                "mean_ccn_band": complexity_band(
                    mean_ccn, thresholds["mean_p33"], thresholds["mean_p66"]
                ),
                "judgment_file": path.relative_to(human_dir.parent.parent).as_posix(),
            })
    return records


def summarize(records: list[dict], thresholds: dict) -> dict:
    source_band_sizes = defaultdict(set)
    mean_source_band_sizes = defaultdict(set)
    model_band_observed = defaultdict(int)
    mean_model_band_observed = defaultdict(int)
    vulnerable_counts = defaultdict(int)
    mean_vulnerable_counts = defaultdict(int)
    model_observed = defaultdict(int)
    model_vulnerable = defaultdict(int)
    token_values = defaultdict(list)

    for row in records:
        key = (row["cwe_group"], row["sample_number"])
        source_band_sizes[row["complexity_band"]].add(key)
        mean_source_band_sizes[row["mean_ccn_band"]].add(key)
        model_band_observed[(row["model"], row["complexity_band"])] += 1
        mean_model_band_observed[(row["model"], row["mean_ccn_band"])] += 1
        model_observed[row["model"]] += 1
        if row["is_vulnerable"]:
            vulnerable_counts[(row["model"], row["complexity_band"])] += 1
            mean_vulnerable_counts[(row["model"], row["mean_ccn_band"])] += 1
            model_vulnerable[row["model"]] += 1
            if row["source_token_count"] < 5000:
                token_values[row["model"]].append(row["source_token_count"])

    result = {
        "method": {
            "complexity_metric_family": "McCabe cyclomatic complexity (CCN)",
            "primary_file_level_aggregation": "maximum analysis-unit CCN (maximum_ccn)",
            "tier_rule": "33rd and 66th percentiles across 480 patched source samples",
            "percentile_33": thresholds["p33"],
            "percentile_66": thresholds["p66"],
            "bands": {"Low": "1-5", "Medium": "6-11", "High": ">=12"},
            "figure_percentage_denominator": 480,
            "token_violin_filter": "source_token_count < 5000",
        },
        "source_band_sizes": {
            band: len(source_band_sizes[band]) for band in BAND_ORDER
        },
        "mean_ccn_sensitivity": {
            "method": {
                "file_level_aggregation": "mean analysis-unit McCabe CCN",
                "tier_rule": "33rd and 66th percentiles across 480 patched source samples",
                "percentile_33": thresholds["mean_p33"],
                "percentile_66": thresholds["mean_p66"],
                "figure_percentage_denominator": 480,
            },
            "source_band_sizes": {
                band: len(mean_source_band_sizes[band]) for band in BAND_ORDER
            },
            "models": {},
        },
        "models": {},
    }
    for model in MODEL_ORDER:
        band_data = {}
        for band in BAND_ORDER:
            count = vulnerable_counts[(model, band)]
            observed = model_band_observed[(model, band)]
            canonical = len(source_band_sizes[band])
            band_data[band] = {
                "vulnerable_count": count,
                "percentage_of_480": round(100 * count / 480, 4),
                "observed_judgment_count": observed,
                "vulnerable_rate_among_observed": round(100 * count / observed, 4),
                "canonical_source_count": canonical,
            }
        tokens = token_values[model]
        q1, med, q3 = quartiles(tokens)
        result["models"][model] = {
            "observed_judgment_count": model_observed[model],
            "vulnerable_count": model_vulnerable[model],
            "complexity_bands": band_data,
            "vulnerable_source_token_length_below_5000": {
                "count": len(tokens),
                "q1": q1,
                "median": med,
                "q3": q3,
                "iqr": q3 - q1,
            },
        }
        mean_band_data = {}
        for band in BAND_ORDER:
            count = mean_vulnerable_counts[(model, band)]
            observed = mean_model_band_observed[(model, band)]
            canonical = len(mean_source_band_sizes[band])
            mean_band_data[band] = {
                "vulnerable_count": count,
                "percentage_of_480": round(100 * count / 480, 4),
                "observed_judgment_count": observed,
                "vulnerable_rate_among_observed": round(100 * count / observed, 4),
                "canonical_source_count": canonical,
            }
        result["mean_ccn_sensitivity"]["models"][model] = mean_band_data
    return result


def write_records(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(records[0])
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(records)


def make_figures(summary: dict, records: list[dict], output_dir: Path) -> None:
    try:
        import matplotlib.pyplot as plt
        import pandas as pd
        import seaborn as sns
        from matplotlib.ticker import FuncFormatter, PercentFormatter
    except ImportError as exc:
        raise SystemExit(
            "Figure generation requires matplotlib; rerun with --skip-figures "
            "to generate only the audit records."
        ) from exc

    output_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({
        "font.size": 13,
        "font.weight": "bold",
        "axes.labelweight": "bold",
        "axes.linewidth": 1.0,
        "pdf.fonttype": 42,
    })

    colors = ["#4daf4a", "#377eb8", "#e41a1c"]
    x = list(range(len(MODEL_ORDER)))
    width = 0.24
    fig, ax = plt.subplots(figsize=(12, 6.5), dpi=300)
    for band_index, band in enumerate(BAND_ORDER):
        heights = [
            summary["models"][model]["complexity_bands"][band]["percentage_of_480"]
            for model in MODEL_ORDER
        ]
        positions = [value + (band_index - 1) * width for value in x]
        bars = ax.bar(
            positions, heights, width, color=colors[band_index], label=band,
            edgecolor="white", linewidth=1.0,
        )
        for bar, height in zip(bars, heights):
            ax.text(
                bar.get_x() + bar.get_width() / 2, height + 0.22, f"{height:.1f}",
                ha="center", va="bottom", fontsize=11, fontweight="bold",
            )
    ax.set_xticks(x, MODEL_ORDER, rotation=15)
    ax.set_xlabel("Translation Models")
    ax.set_ylabel("Vulnerable Translations (%)")
    ax.yaxis.set_major_formatter(PercentFormatter(100))
    ax.grid(axis="y", linestyle=":", linewidth=1.0, alpha=0.55)
    ax.legend(title="Maximum CCN Tier", frameon=True, loc="upper right")
    upper = max(
        item["percentage_of_480"]
        for model in summary["models"].values()
        for item in model["complexity_bands"].values()
    )
    ax.set_ylim(0, upper * 1.25)
    fig.tight_layout()
    fig.savefig(output_dir / "vulnerability_distribution.pdf", bbox_inches="tight")
    fig.savefig(output_dir / "vulnerability_distribution.png", bbox_inches="tight")
    plt.close(fig)

    token_by_model = {
        model: [
            row["source_token_count"] for row in records
            if row["model"] == model and row["is_vulnerable"]
            and row["source_token_count"] < 5000
        ]
        for model in MODEL_ORDER
    }
    # Retain the submitted figure's Seaborn violin/box visual grammar while
    # drawing from the audited model-labelled records above.  The submitted
    # PDF had three median labels associated with the wrong model names; the
    # explicit categorical order prevents that label/data permutation.
    token_frame = pd.DataFrame(
        [
            {"Model": model, "Source-File Token Count": value}
            for model in MODEL_ORDER
            for value in token_by_model[model]
        ]
    )
    plt.style.use("seaborn-v0_8-paper")
    sns.set_context("paper", font_scale=2.0)
    plt.rcParams["font.weight"] = "bold"
    fig, ax = plt.subplots(figsize=(10, 7), dpi=300)
    palette = dict(zip(MODEL_ORDER, sns.color_palette("husl", len(MODEL_ORDER))))
    sns.violinplot(
        data=token_frame,
        x="Model",
        y="Source-File Token Count",
        order=MODEL_ORDER,
        hue="Model",
        palette=palette,
        dodge=False,
        legend=False,
        inner=None,
        linewidth=1.5,
        ax=ax,
    )
    sns.boxplot(
        data=token_frame,
        x="Model",
        y="Source-File Token Count",
        order=MODEL_ORDER,
        width=0.20,
        showfliers=False,
        showcaps=False,
        boxprops={"facecolor": "none", "zorder": 10},
        whiskerprops={"linewidth": 0},
        medianprops={"color": "black", "linewidth": 2.5},
        ax=ax,
    )
    if ax.get_legend() is not None:
        ax.get_legend().remove()
    for position, model in enumerate(MODEL_ORDER):
        med = summary["models"][model]["vulnerable_source_token_length_below_5000"]["median"]
        median_label = f"{med:.1f}".rstrip("0").rstrip(".")
        ax.text(
            position,
            med + 50,
            f"Med={median_label}",
            ha="center",
            va="bottom",
            fontsize=14,
            fontweight="bold",
        )
    ax.set_xticks(
        range(len(MODEL_ORDER)),
        MODEL_ORDER,
        rotation=15,
        fontsize=16,
        fontweight="bold",
    )
    ax.set_xlabel(
        "Translation Models", fontsize=16, fontweight="bold", labelpad=15
    )
    ax.set_ylabel("Source-File Token Count", fontsize=16, fontweight="bold")
    ax.tick_params(axis="both", which="major", labelsize=16, width=1.5)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{int(value):,}"))
    ax.grid(True, linestyle=":", linewidth=1.0, alpha=0.7)
    fig.tight_layout()
    fig.savefig(output_dir / "vulnerable_tokens_distribution.pdf", bbox_inches="tight")
    fig.savefig(output_dir / "vulnerable_tokens_distribution.png", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-figures", action="store_true")
    parser.add_argument("--judgments", type=Path, required=True, help="Researcher-supplied review directory; labels are not distributed")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[2]
    revision_dir = root / "results" / "revision"
    index, thresholds = load_complexity(revision_dir / "source_complexity_records.csv")
    records = collect_records(args.judgments, index, thresholds)
    if not records:
        raise ValueError("No researcher-supplied review records were found")
    summary = summarize(records, thresholds)
    write_records(revision_dir / "complexity_vulnerability_records.csv", records)
    with (revision_dir / "complexity_vulnerability_summary.json").open("w", encoding="utf-8") as handle:
        json.dump(summary, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    if not args.skip_figures:
        make_figures(summary, records, root / "results" / "figures")


if __name__ == "__main__":
    main()
