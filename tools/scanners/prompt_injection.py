#!/usr/bin/env python3
"""Prompt-injection and insecure LLM output handling heuristics (defensive)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import resolve_source_and_raw, search_regex, write_report  # noqa: E402


def _code(path: Path) -> bool:
    return path.suffix.lower() not in {".md", ".txt", ".rst", ".csv"}


RULES = [
    dict(
        rule_id="LLM-SDK",
        title="LLM SDK / client usage detected",
        pattern=r"(openai\.|Anthropic\(|@anthropic-ai|ChatCompletion|chat\.completions|generativelanguage|langchain|ChatOpenAI|ChatAnthropic|ollama\.|bedrock-runtime|vertexai)",
        severity="info",
        confidence="confirmed",
        cwe=None,
        owasp="A03:2021",
        remediation="Map every call in llm-surface.md; apply Phase 9 checks.",
        tags=["llm", "inventory"],
    ),
    dict(
        rule_id="PROMPT-CONCAT",
        title="Untrusted content concatenated into prompts",
        pattern=r"(system[_-]?prompt|messages\.push|role:\s*['\"]system['\"]).{0,80}(\+|`\$\{|f[\"'].*\{.*(user|input|query|content|req\.))",
        severity="high",
        confidence="needs_verification",
        cwe="CWE-74",
        owasp="A03:2021",
        remediation="Separate system instructions from untrusted data; delimit clearly; never let the model decide authorization.",
        tags=["llm", "prompt-injection"],
    ),
    dict(
        rule_id="PROMPT-USER-IN-SYSTEM",
        title="User/input field placed in system/developer message",
        pattern=r"(role\s*:\s*['\"]system['\"][^\}]{0,120}(content|text)\s*:\s*.*(req\.|userInput|user_message|message\.content))",
        severity="high",
        confidence="needs_verification",
        cwe="CWE-74",
        owasp="A03:2021",
        remediation="Keep system prompts constant; put user text only in user/role turns with untrusted labeling.",
        tags=["llm", "prompt-injection"],
    ),
    dict(
        rule_id="LLM-OUTPUT-SINK",
        title="Model output passed to dangerous sink",
        pattern=r"(completion|response\.content|message\.content|llm_output|generated_text).{0,60}(eval\(|exec\(|\.query\(|innerHTML|dangerouslySetInnerHTML|child_process|os\.system|execSync)",
        severity="critical",
        confidence="needs_verification",
        cwe="CWE-74",
        owasp="A03:2021",
        remediation="Treat model output as untrusted; validate/allowlist before SQL/shell/HTML/tool use.",
        tags=["llm", "insecure-output"],
    ),
    dict(
        rule_id="LLM-TOOL-AGENCY",
        title="LLM tool/function calling without obvious confirmation gate",
        pattern=r"(tools\s*:\s*\[|functions\s*:\s*\[|tool_choice|bind_tools|function_call)",
        severity="medium",
        confidence="needs_verification",
        cwe="CWE-250",
        owasp="A01:2021",
        remediation="Allowlist tools; require human confirmation for write/delete/pay/email; run as end-user identity.",
        tags=["llm", "agency"],
    ),
    dict(
        rule_id="LLM-RAG-UNFILTERED",
        title="Vector/RAG query without tenant filter hint",
        pattern=r"(similarity_search|similaritySearch|pinecone\.query|embedding.*search|vectorStore\.|as_retriever\()",
        severity="medium",
        confidence="needs_verification",
        cwe="CWE-639",
        owasp="A01:2021",
        remediation="Filter retrieval by tenant/user before returning chunks; isolate embeddings per tenant.",
        tags=["llm", "rag"],
    ),
]


def scan(root: Path):
    hits = []
    for rule in RULES:
        hits.extend(
            search_regex(
                root,
                scanner="prompt_injection",
                rule_id=rule["rule_id"],
                title=rule["title"],
                pattern=rule["pattern"],
                severity=rule.get("severity", "medium"),
                confidence=rule.get("confidence", "likely"),
                remediation=rule["remediation"],
                cwe=rule.get("cwe"),
                owasp=rule.get("owasp"),
                tags=rule.get("tags", ["llm"]),
                path_filter=_code,
            )
        )
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Prompt injection / LLM surface scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "prompt_injection.json")
    hits = scan(root)
    note = "If no LLM hits, Phase 9 may be N/A. Hits are candidates for prompt-injection review."
    write_report(out, "prompt_injection", root, hits, notes=note)
    print(f"prompt_injection: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
