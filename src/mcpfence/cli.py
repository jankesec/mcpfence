from __future__ import annotations

import argparse
import json

import uvicorn

from .config import load_config
from .proxy import create_app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpfence")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="run the MCP proxy")
    serve.add_argument("--config", default="config.toml")

    check = subparsers.add_parser("check", help="validate the config and print it")
    check.add_argument("--config", default="config.toml")

    args = parser.parse_args(argv)
    config = load_config(args.config)

    if args.command == "check":
        print(json.dumps(config.model_dump(mode="json"), indent=2))
        return 0

    uvicorn.run(create_app(config), host=config.server.host, port=config.server.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
