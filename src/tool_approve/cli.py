"""``tool-approve verify-token``: check an approval token kept as evidence."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

from tool_approve._version import __version__
from tool_approve.model import TokenError, verify_token


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tool-approve", description="Tools for tool-approve.")
    parser.add_argument("--version", action="version", version=f"tool-approve {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify-token", help="check an approval token's signature and print its claims")
    check.add_argument("token")
    check.add_argument("--key-env", metavar="NAME", required=True, help="environment variable holding the token key")
    check.add_argument("--tool", help="the token must approve this tool")
    args = parser.parse_args(argv)
    key = os.environ.get(args.key_env)
    if not key:
        print(f"error: environment variable {args.key_env} is not set", file=sys.stderr)
        return 2
    try:
        claims = verify_token(args.token, key, tool=args.tool)
    except (TokenError, ValueError) as exc:
        print(f"invalid: {exc}")
        return 1
    print(json.dumps(claims, indent=2, sort_keys=True, ensure_ascii=False))
    return 0
