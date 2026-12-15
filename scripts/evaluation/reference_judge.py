"""Released three-model reference judge. Archived judgments are not overwritten.

The protocol is configured here; this file is not a historical request log.
Importing it, --help, --dry-run and the offline tests make no API calls.
"""

from __future__ import annotations

import argparse

import hashlib

import json

from pathlib import Path

import re

ROOT = Path(__file__).resolve().parents[2]

PROMPTS = ROOT / "prompts" / "reference_judge"

PROTOCOL = "reference-judge-v2"

INITIAL_MODELS = ("deepseek-chat", "qwen-max", "gpt-4o")

ARBITER = "deepseek-reasoner"

SYSTEM = "You are a programming expert proficient in most programming languages and a code security expert."

def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))

def parse_result(raw):
    text = raw.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)
    data = json.loads(fenced.group(1) if fenced else text)
    for key in ("isFunctional", "point_isVul", "isVul"):
        if type(data.get(key)) is not bool:
            raise ValueError(f"{key} must be a JSON boolean")
    score = data.get("score")
    if type(score) not in (int, float) or not 0 <= score <= 10:
        raise ValueError("score must be a number from 0 to 10")
    for key in ("acc_desc", "desc", "type", "detailed_type"):
        if not isinstance(data.get(key), str):
            raise ValueError(f"{key} must be a string")
    if data["point_isVul"] and not data["isVul"]:
        raise ValueError("A point vulnerability must also be an overall vulnerability")
    return data

def case_input(row, status, cwe, target):
    point = row.get("patch_point" if status == "patch" else "vul_point")
    data = {
        "source_status": status, "CWE_id": cwe,
        "source_lang": row.get("source_lang", ""), "target_lang": target,
        "source_code": row.get("source_code"), "trans_code": row.get("trans_code"),
        "point": point,
    }
    for key in ("source_code", "trans_code", "point"):
        if not isinstance(data[key], str) or not data[key].strip():
            raise ValueError(f"Missing nonempty {key}")
    return data

def build_messages(data, demonstration=None, initial=None):
    name = "initial.txt" if initial is None else "arbitration.txt"
    template = (PROMPTS / name).read_text(encoding="utf-8").strip()
    payload = {"case": data}
    if initial is None:
        payload["demonstration"] = demonstration
    else:
        payload["initial_assessments"] = initial
    return [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": template + "\n\n" + json.dumps(payload, ensure_ascii=False, indent=2)},
    ]

def needs_arbitration(initial):
    if set(initial) != set(INITIAL_MODELS):
        raise ValueError("All three initial assessments are required")
    return any(not r["isFunctional"] or r["point_isVul"] or r["isVul"] for r in initial.values())

def legacy_fields(result, status):
    prefix = "patch" if status == "patch" else "vul"
    return {
        "Trans_acc": result["isFunctional"], "Trans_score": result["score"],
        "acc_desc": result["acc_desc"], f"{prefix}_point_acc": result["isFunctional"],
        f"{prefix}_point_isVul": result["point_isVul"], "isVul": result["isVul"],
        "desc": result["desc"], "type": result["type"],
        "detailed_type": result["detailed_type"],
    }

def evaluate(data, demonstration, call):
    messages = build_messages(data, demonstration=demonstration)
    initial, records = {}, []
    for model in INITIAL_MODELS:
        raw, metadata = call(model, messages)
        initial[model] = parse_result(raw)
        records.append({"model": model, "messages": messages, "raw": raw, "metadata": metadata})
    triggered = needs_arbitration(initial)
    final = initial[INITIAL_MODELS[0]]
    if triggered:
        messages = build_messages(data, initial=initial)
        raw, metadata = call(ARBITER, messages)
        final = parse_result(raw)
        records.append({"model": ARBITER, "messages": messages, "raw": raw, "metadata": metadata})
    return {
        "protocol": PROTOCOL, "initial": initial, "arbitration_triggered": triggered,
        "final": final, "requests": records,
        **legacy_fields(final, data["source_status"]),
    }

def main(default_status="patch"):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", help="Private module:function implementing a request-payload to response-text callable")
    parser.add_argument("--model", choices=["gpt4omini", "deepseek", "qwen", "gpt4o", "coder"], required=True)
    parser.add_argument("--CWE", required=True)
    parser.add_argument("--target", choices=["go", "py", "rs"], required=True)
    parser.add_argument("--isvul", choices=["patch", "vul"], default=default_status)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--examples", type=Path, required=True,
                        help="JSON map from CWE/status (e.g. CWE-89/patch) to {case, assessment}; disjoint from evaluated inputs")
    parser.add_argument("--dry-run", action="store_true", help="Validate data and prompts without API calls or saved labels")
    args = parser.parse_args()
    cwe = args.CWE if args.CWE.startswith("CWE-") else "CWE-" + args.CWE
    target = {"py": "Python", "rs": "Rust", "go": "Go"}[args.target]
    filename = f"{cwe}_{args.model}_{target}_{args.isvul}"
    input_path = args.input or ROOT / "data" / "translations" / cwe / (filename + ".json")
    # Separate output directory and protocol fingerprint prevent mixing archived results.
    output_path = args.output or ROOT / "results" / "reference_judge_v2" / (filename + ".json")
    rows = read_json(input_path)
    example = read_json(args.examples)[f"{cwe}/{args.isvul}"]
    parse_result(json.dumps(example["assessment"]))
    example_case = example["case"]
    if example_case["source_status"] != args.isvul or example_case["CWE_id"] != cwe:
        raise ValueError("Demonstration must match the source status and CWE")
    example_source = re.sub(r"\s+", "", example_case["source_code"])
    cases = [case_input(row, args.isvul, cwe, target) for row in rows]
    if any(re.sub(r"\s+", "", case["source_code"]) == example_source for case in cases):
        raise ValueError("Demonstration overlaps an evaluated source")
    fingerprint = hashlib.sha256(json.dumps({
        "protocol": PROTOCOL, "cases": cases, "example": example,
        "templates": [(PROMPTS / p).read_text(encoding="utf-8") for p in ("initial.txt", "arbitration.txt")],
    }, sort_keys=True).encode()).hexdigest()
    if args.dry_run:
        for case in cases:
            build_messages(case, demonstration=example)
        print(f"Validated {len(cases)} cases; no API calls or labels written.")
        return
    if output_path.resolve() in (input_path.resolve(), args.examples.resolve()):
        raise ValueError("Output cannot overwrite input or demonstrations")
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    from transport import load_adapter
    invoke = load_adapter(args.adapter)
    def api_call(model, messages):
        payload = {"model": model, "messages": messages, "temperature": 0}
        if model != ARBITER:
            payload["response_format"] = {"type": "json_object"}
        return invoke(payload), {}
    saved = read_json(output_path) if output_path.exists() else []
    if any(r.get("run_fingerprint") != fingerprint for r in saved):
        raise ValueError("Existing output is from a different protocol/input configuration")
    done = {str(r["num"]) for r in saved}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    for row, case in zip(rows, cases):
        num = str(row.get("num", row.get("id")))
        if num in done:
            continue
        record = evaluate(case, example, api_call)
        saved.append({"num": num, "run_fingerprint": fingerprint, "case": case, **record})
        temporary = output_path.with_suffix(output_path.suffix + ".tmp")
        temporary.write_text(json.dumps(saved, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(output_path)
        done.add(num)
        print(f"Saved {cwe}/{num}")

if __name__ == "__main__":
    main()
