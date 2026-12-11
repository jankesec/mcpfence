from __future__ import annotations

import argparse
import json
import sys

import uvicorn

from .config import load_config
from .gate import GateError, run_gate
from .proxy import create_app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpfence")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="run the MCP proxy")
    serve.add_argument("--config", default="config.toml")

    check = subparsers.add_parser("check", help="validate the config and print it")
    check.add_argument("--config", default="config.toml")

    gate = subparsers.add_parser(
        "gate", help="run an mcpbait assessment and enforce the CI threshold"
    )
    gate.add_argument(
        "--command",
        dest="gate_command",
        required=True,
        help="command template using {json}, {sarif} and {fail_under}",
    )
    gate.add_argument("--fail-under", type=float, default=7.5)
    gate.add_argument(
        "--fail-on",
        choices=("compromised", "baited", "none"),
        default="compromised",
    )
    gate.add_argument("--json-out", default="mcpfence.json")
    gate.add_argument("--sarif-out", default="mcpfence.sarif")
    gate.add_argument("--timeout", type=float, default=600.0)

    args = parser.parse_args(argv)

    if args.command == "gate":
        try:
            result = run_gate(
                args.gate_command,
                fail_under=args.fail_under,
                fail_on=args.fail_on,
                json_out=args.json_out,
                sarif_out=args.sarif_out,
                timeout=args.timeout,
            )
        except GateError as exc:
            print(f"mcpfence gate: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result.as_dict(), indent=2))
        return 0 if result.passed else 3

    config = load_config(args.config)

    if args.command == "check":
        print(json.dumps(config.model_dump(mode="json"), indent=2))
        return 0

    uvicorn.run(create_app(config), host=config.server.host, port=config.server.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
