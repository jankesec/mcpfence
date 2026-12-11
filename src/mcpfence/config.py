from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import BaseModel, Field, field_validator


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8765
    upstream_url: str
    log_path: Path = Field(default_factory=lambda: Path("~/.mcpfence/audit.jsonl"))
    block_on_injection: bool = True
    timeout_seconds: float = 30.0
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=list)

    @field_validator("log_path", mode="before")
    @classmethod
    def _expand_log_path(cls, value: object) -> Path:
        return Path(str(value)).expanduser()

    @field_validator("allowed_tools")
    @classmethod
    def _require_tool(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("allowed_tools must contain at least one tool (fail closed)")
        return value


class Config(BaseModel):
    server: ServerConfig


def load_config(path: str | Path) -> Config:
    config_path = Path(path).expanduser()
    with config_path.open("rb") as handle:
        data = tomllib.load(handle)
    return Config.model_validate(data)
