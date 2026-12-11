import json

from mcpfence.audit import AuditLogger


def test_writes_one_json_line(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    AuditLogger(path).log(event="test", tool="read_file")

    record = json.loads(path.read_text(encoding="utf-8").strip())
    assert record["event"] == "test"
    assert record["tool"] == "read_file"
    assert "ts" in record
