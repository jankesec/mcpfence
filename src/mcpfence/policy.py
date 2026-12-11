from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .scanner import Finding, InjectionScanner

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


@dataclass
class Decision:
    allowed: bool
    reason: str
    findings: list[Finding] = field(default_factory=list)


def _extract_hosts(value: Any) -> set[str]:
    hosts: set[str] = set()
    if isinstance(value, str):
        for match in _URL_RE.finditer(value):
            host = urlparse(match.group(0)).hostname
            if host:
                hosts.add(host.lower().rstrip("."))
        return hosts
    if isinstance(value, dict):
        for item in value.values():
            hosts |= _extract_hosts(item)
        return hosts
    if isinstance(value, (list, tuple)):
        for item in value:
            hosts |= _extract_hosts(item)
    return hosts


def _host_allowed(host: str, rules: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for rule in rules:
        rule = rule.lower().rstrip(".")
        if rule.startswith("*."):
            if host.endswith(rule[1:]):
                return True
        elif host == rule:
            return True
    return False


class Policy:
    """Fail-closed allowlist policy for tools, hosts and injection shapes."""

    def __init__(
        self,
        allowed_tools: list[str],
        allowed_hosts: list[str],
        scanner: InjectionScanner | None = None,
        block_on_injection: bool = True,
    ) -> None:
        if not allowed_tools:
            raise ValueError("allowed_tools must not be empty")
        self.allowed_tools = set(allowed_tools)
        self.allowed_hosts = list(allowed_hosts)
        self.scanner = scanner or InjectionScanner()
        self.block_on_injection = block_on_injection

    def check_tool_call(self, tool: str, arguments: Any) -> Decision:
        if tool not in self.allowed_tools:
            return Decision(False, f"tool '{tool}' is not allowlisted")

        findings = self.scanner.scan_value(arguments)
        if findings and self.block_on_injection:
            return Decision(
                False,
                f"injection pattern detected: {findings[0].rule}",
                findings,
            )

        if self.allowed_hosts:
            denied = sorted(
                host
                for host in _extract_hosts(arguments)
                if not _host_allowed(host, self.allowed_hosts)
            )
            if denied:
                return Decision(False, f"host not allowlisted: {', '.join(denied)}", findings)

        return Decision(True, "allowed", findings)
