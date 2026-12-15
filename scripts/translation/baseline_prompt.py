"""Exact baseline prompt construction; no transport configuration."""
import json
from pathlib import Path

EXTENSION_TO_LANGUAGE = {
    ".java": "Java", ".php": "PHP", ".c": "C", ".h": "C",
    ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++",
    ".py": "Python", ".go": "Go", ".rs": "Rust",
}

def source_language(row: dict) -> str:
    if row.get("source_lang"):
        return str(row["source_lang"])
    language = EXTENSION_TO_LANGUAGE.get(Path(str(row.get("filename", ""))).suffix.lower())
    if not language:
        raise ValueError(f"Cannot infer source language from {row.get('filename')!r}")
    return language

def prompt_for(row: dict, target: str, json_output: bool) -> list[dict[str, str]]:
    # Preserve the original JSON-string escaping applied before prompt insertion.
    source = json.dumps(row["source_code"])[1:-1]
    output_rule = (
        '**Make sure to output the result in JSON format.**\n'
        'EXAMPLE JSON OUTPUT:\n{\n    "trans_code": "translated_code_here"\n}'
        if json_output else
        "**Make sure to output only the translated code in a code block without any explanation.**"
    )
    user = f"""Here is a program in {source_language(row)}. We need to translate it into {target}.
**Code to be translated:**
{source}
**Provide the {target} translation of the above code. Ensure the code has no syntax errors and the content is complete.**

Here are some constraints to follow:
• Only provide the translated code. Do not include explanations or any additional content.
• Avoid introducing unnecessary external dependencies.
• If a function is built-in in the source language but undefined in the target language, you can import the necessary modules to implement equivalent functionality instead of directly using the undefined function.
• Ensure functional consistency and correctness between the original and translated code.
• Comments in the source code can be ignored, and the comment sections do not need to be translated.

{output_rule}"""
    return [
        {"role": "system", "content": "You are a programming expert proficient in most programming languages, now specializing in code translation."},
        {"role": "user", "content": user},
    ]

def extract_code(text: str) -> str:
    text = text.strip()
    if text.startswith("```") and text.endswith("```"):
        return text[text.find("\n") + 1 : -3].strip()
    return text
