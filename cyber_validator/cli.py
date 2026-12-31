"""Command-line interface for Cyber Validator."""

import argparse
import json
import sys
from typing import Any

from cyber_validator.batch import run_batch
from cyber_validator.domain_check import check_domain
from cyber_validator.email_check import check_email
from cyber_validator.phone_check import check_phone
from cyber_validator.web import serve_web


def _print_pretty(data: dict[str, Any], indent: int = 0) -> None:
    """Print nested dictionaries/lists in a clean human-readable format."""
    pad = "  " * indent
    for key, value in data.items():
        if isinstance(value, dict):
            print(f"{pad}{key}:")
            _print_pretty(value, indent + 1)
        elif isinstance(value, list):
            if not value:
                print(f"{pad}{key}: []")
            else:
                print(f"{pad}{key}:")
                for item in value:
                    print(f"{pad}  - {item}")
        else:
            print(f"{pad}{key}: {value}")


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="cyber-validator",
        description="Validate emails, domains, and phone numbers using public/standard checks.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    email_p = subparsers.add_parser("email", help="Validate an email address")
    email_p.add_argument("target", help="Email address to validate")
    email_p.add_argument("--json", action="store_true", help="Output as JSON")

    domain_p = subparsers.add_parser("domain", help="Inspect a domain (DNS, TLS, WHOIS)")
    domain_p.add_argument("target", help="Domain name to inspect")
    domain_p.add_argument("--json", action="store_true", help="Output as JSON")

    phone_p = subparsers.add_parser("phone", help="Validate a phone number")
    phone_p.add_argument("target", help="Phone number (e.g. +14155552671)")
    phone_p.add_argument("--region", default=None, help="Optional 2-letter default region code")
    phone_p.add_argument("--json", action="store_true", help="Output as JSON")

    batch_p = subparsers.add_parser("batch", help="Validate targets from a text file (one per line)")
    batch_p.add_argument("type", choices=["email", "domain", "phone"], help="Type of targets in file")
    batch_p.add_argument("file", help="Path to input text file")
    batch_p.add_argument("--json", action="store_true", help="Output as JSON")

    web_p = subparsers.add_parser("web", help="Start the local web UI")
    web_p.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    web_p.add_argument("--port", type=int, default=8000, help="Port to bind (default: 8000)")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "email":
        result: Any = check_email(args.target)
    elif args.command == "domain":
        result = check_domain(args.target)
    elif args.command == "phone":
        result = check_phone(args.target, default_region=args.region)
    elif args.command == "batch":
        result = run_batch(args.file, args.type)
    elif args.command == "web":
        serve_web(host=args.host, port=args.port)
        return 0
    else:
        parser.print_help()
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
    elif isinstance(result, list):
        for item in result:
            _print_pretty(item)
            print("-" * 40)
    else:
        _print_pretty(result)

    return 0


if __name__ == "__main__":
    sys.exit(main())
