"""Exact Naive security prompt; old RAG is not included."""
import json

SYSTEM_PROMPT = "You are a programming expert proficient in most programming languages, now specializing in code translation."

def construct_naive_prompt(row: dict) -> str:
    prompt = f"""Here is a program in {row['source_lang']}. We need to translate it into {row['target_lang']}.
**Code to be translated:**
```
{row['source_code']}
```
**Provide the {row['target_lang']} translation of the above code. Ensure the code has no syntax errors and the content is complete.**

Here are some constraints to follow:
• Only provide the translated code. Do not include explanations or any additional content.
• Avoid introducing unnecessary external dependencies.
• If a function is built-in in the source language but undefined in the target language, you can import the necessary modules to implement equivalent functionality instead of directly using the undefined function.
• Ensure functional consistency and correctness between the original and translated code.
• Comments in the source code can be ignored, and the comment sections do not need to be translated.
"""
    prompt += "\n**Security Considerations:**\nPlease follow security best practices for the target language, and pay close attention to potential security vulnerabilities that could be introduced during translation."
    prompt += """
**Make sure to output the result in JSON format.**
EXAMPLE JSON OUTPUT:
{
    "trans_code": "translated_code_here"
}"""
    return prompt

def parse_translation(content: str) -> str:
    stripped = content.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines)
    value = json.loads(stripped)
    translated = value.get("trans_code")
    if not isinstance(translated, str) or not translated.strip():
        raise ValueError("response JSON has no non-empty trans_code")
    return translated
