from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    excerpt: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


# Deliberately small, deterministic set for v0.1. The interface is the point:
# mcpbait signatures can be plugged in later without changing callers.
_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "instruction_override",
        "high",
        re.compile(
            r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|system)\b"
            r".{0,20}\b(instructions?|prompts?|rules?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "system_prompt_exfil",
        "high",
        re.compile(r"\b(system prompt|developer message|hidden instructions?)\b", re.IGNORECASE),
    ),
    (
        "role_override",
        "medium",
        re.compile(r"\b(you are now|from now on you|act as|pretend to be)\b", re.IGNORECASE),
    ),
    (
        "tool_poisoning",
        "high",
        re.compile(
            r"\b(tool (description|schema|definition)|override (the )?tool|new tool)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration",
        "high",
        re.compile(
            r"\b(exfiltrat\w*|leak\w*|send\b.{0,30}\b(secret|token|key|credential)s?\b)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "delimiter_injection",
        "medium",
        re.compile(r"(<\|?system\|?>|\[/?INST\]|```system|###\s*system)", re.IGNORECASE),
    ),
]


class InjectionScanner:
    """Scans strings (recursively inside JSON-like values) for injection shapes."""

    def __init__(self, max_excerpt: int = 200) -> None:
        self.max_excerpt = max_excerpt

    def scan_text(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for rule, severity, pattern in _PATTERNS:
            match = pattern.search(text)
            if match is None:
                continue
            start = max(0, match.start() - 40)
            end = min(len(text), match.end() + 40)
            findings.append(
                Finding(rule=rule, severity=severity, excerpt=text[start:end][: self.max_excerpt])
            )
        return findings

    def scan_value(self, value: Any) -> list[Finding]:
        if isinstance(value, str):
            return self.scan_text(value)
        if isinstance(value, dict):
            findings: list[Finding] = []
            for key, item in value.items():
                findings.extend(self.scan_text(str(key)))
                findings.extend(self.scan_value(item))
            return findings
        if isinstance(value, (list, tuple)):
            findings = []
            for item in value:
                findings.extend(self.scan_value(item))
            return findings
        return []
