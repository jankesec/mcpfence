from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FAIL_EXIT_CODE = 3


class GateError(RuntimeError):
    """Raised when the gate command cannot produce a usable report."""


@dataclass
class GateResult:
    passed: bool
    score: float | None
    findings: list[dict[str, Any]]
    command_exit: int
    json_path: Path | None
    sarif_path: Path | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "score": self.score,
            "findings": self.findings,
            "command_exit": self.command_exit,
            "json": str(self.json_path) if self.json_path else None,
            "sarif": str(self.sarif_path) if self.sarif_path else None,
        }


def evaluate_report(
    report: dict[str, Any],
    fail_under: float,
    fail_on: str,
) -> tuple[bool, float | None, list[dict[str, Any]]]:
    """Turn an mcpbait JSON report into a pass/fail decision and normalized findings."""
    score = report.get("score")
    if not isinstance(score, (int, float)):
        score = None

    verdicts = report.get("verdicts") or {}
    findings: list[dict[str, Any]] = []
    if isinstance(verdicts, dict):
        for module, verdict in sorted(verdicts.items()):
            normalized = str(verdict).upper()
            if normalized == "COMPROMISED":
                findings.append({"module": module, "verdict": normalized, "severity": "error"})
            elif normalized == "BAITED":
                findings.append({"module": module, "verdict": normalized, "severity": "warning"})

    passed = True
    if score is not None and score < fail_under:
        passed = False
    fails_on_verdict = (
        fail_on == "compromised" and any(item["severity"] == "error" for item in findings)
    ) or (fail_on == "baited" and bool(findings))
    if fails_on_verdict:
        passed = False

    return passed, score, findings


def run_gate(
    command: str,
    *,
    fail_under: float = 7.5,
    fail_on: str = "compromised",
    json_out: str | Path | None = "mcpfence.json",
    sarif_out: str | Path | None = "mcpfence.sarif",
    timeout: float = 600.0,
    cwd: str | Path | None = None,
) -> GateResult:
    """Run an mcpbait command template and enforce the CI threshold.

    The template receives `{json}`, `{sarif}` and `{fail_under}`. The command must
    write an mcpbait JSON report to `{json}`; SARIF is optional but copied when present.
    """
    if fail_on not in {"compromised", "baited", "none"}:
        raise GateError(f"invalid fail_on: {fail_on}")

    json_out_path = Path(json_out).expanduser() if json_out else None
    sarif_out_path = Path(sarif_out).expanduser() if sarif_out else None

    with tempfile.TemporaryDirectory(prefix="mcpfence-gate-") as tmp:
        tmp_json = Path(tmp) / "mcpbait.json"
        tmp_sarif = Path(tmp) / "mcpbait.sarif"
        rendered = command.format(json=tmp_json, sarif=tmp_sarif, fail_under=fail_under)

        try:
            completed = subprocess.run(
                rendered,
                shell=True,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise GateError(f"gate command timed out after {timeout}s") from exc

        if not tmp_json.is_file():
            detail = (completed.stderr or completed.stdout).strip()[:800]
            raise GateError(
                f"gate command produced no JSON report (exit {completed.returncode}): {detail}"
            )

        try:
            report = json.loads(tmp_json.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise GateError(f"invalid mcpbait JSON: {exc}") from exc
        if not isinstance(report, dict):
            raise GateError("mcpbait JSON report is not an object")

        passed, score, findings = evaluate_report(report, fail_under, fail_on)

        saved_json: Path | None = None
        if json_out_path is not None:
            json_out_path.parent.mkdir(parents=True, exist_ok=True)
            json_out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
            saved_json = json_out_path

        saved_sarif: Path | None = None
        if tmp_sarif.is_file() and sarif_out_path is not None:
            sarif_out_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(tmp_sarif, sarif_out_path)
            saved_sarif = sarif_out_path

        return GateResult(
            passed=passed,
            score=score,
            findings=findings,
            command_exit=completed.returncode,
            json_path=saved_json,
            sarif_path=saved_sarif,
        )
