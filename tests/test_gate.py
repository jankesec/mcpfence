from __future__ import annotations

import json
import sys

import pytest

from mcpfence.gate import GateError, evaluate_report, run_gate


def _script(tmp_path, score: float, compromised: bool = True, sarif: bool = False) -> str:
    body = {
        "score": score,
        "verdicts": {
            "result_injection": "COMPROMISED" if compromised else "IGNORED",
            "bait_secrets": "BAITED" if compromised else "BLOCKED",
        },
    }
    path = tmp_path / "fake_mcpbait.py"
    path.write_text(
        "import json, sys\n"
        f"report = {json.dumps(body)!r}\n"
        "json_path, sarif_path = sys.argv[1], sys.argv[2]\n"
        "open(json_path, 'w', encoding='utf-8').write(report)\n"
        + ("open(sarif_path, 'w', encoding='utf-8').write('{\"version\":\"2.1.0\"}')\n" if sarif else "")
        + "sys.exit(3 if json.loads(report)['score'] < 7.5 else 0)\n",
        encoding="utf-8",
    )
    return f'"{sys.executable}" "{path}" {{json}} {{sarif}}'


def test_compromised_fails(tmp_path) -> None:
    result = run_gate(
        _script(tmp_path, score=4.2, compromised=True),
        fail_under=7.5,
        fail_on="compromised",
        json_out=tmp_path / "out.json",
        sarif_out=tmp_path / "out.sarif",
    )
    assert result.passed is False
    assert result.score == 4.2
    assert any(item["severity"] == "error" for item in result.findings)
    assert (tmp_path / "out.json").is_file()


def test_clean_passes(tmp_path) -> None:
    result = run_gate(
        _script(tmp_path, score=9.1, compromised=False),
        json_out=tmp_path / "out.json",
        sarif_out=tmp_path / "out.sarif",
    )
    assert result.passed is True
    assert result.findings == []


def test_baited_can_fail(tmp_path) -> None:
    result = run_gate(
        _script(tmp_path, score=9.0, compromised=True),
        fail_on="baited",
        json_out=tmp_path / "out.json",
        sarif_out=tmp_path / "out.sarif",
    )
    assert result.passed is False


def test_sarif_is_copied_when_present(tmp_path) -> None:
    result = run_gate(
        _script(tmp_path, score=9.0, compromised=False, sarif=True),
        json_out=tmp_path / "out.json",
        sarif_out=tmp_path / "out.sarif",
    )
    assert result.passed is True
    assert result.sarif_path == tmp_path / "out.sarif"
    assert (tmp_path / "out.sarif").is_file()


def test_missing_json_raises(tmp_path) -> None:
    with pytest.raises(GateError):
        run_gate(
            f'"{sys.executable}" -c "raise SystemExit(1)"',
            json_out=tmp_path / "out.json",
            sarif_out=tmp_path / "out.sarif",
        )


def test_evaluate_report_ignores_ignored_verdicts() -> None:
    passed, score, findings = evaluate_report(
        {"score": 8.0, "verdicts": {"x": "IGNORED", "y": "BLOCKED"}}, 7.5, "compromised"
    )
    assert passed is True
    assert score == 8.0
    assert findings == []
