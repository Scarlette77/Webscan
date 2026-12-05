"""Command line entry point.

    python -m src http://localhost:8000
    python -m src http://localhost:8000 --json report.json
"""
import argparse
import sys

from .models import Severity
from .report import exit_code, to_console, to_json
from .safety import NotAllowed
from .scanner import scan


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="webscan",
        description="Passive security configuration scanner. Only scan targets you control.",
    )
    ap.add_argument("url", help="e.g. http://localhost:8000")
    ap.add_argument("--json", metavar="FILE", help="also write a JSON report here")
    ap.add_argument("--delay", type=float, default=0.3, help="seconds between requests (default 0.3)")
    ap.add_argument("--no-colour", action="store_true")
    ap.add_argument(
        "--i-have-permission",
        action="store_true",
        help="assert you own this host or hold WRITTEN permission to test it",
    )
    args = ap.parse_args()

    try:
        findings = scan(args.url, permission_given=args.i_have_permission, delay=args.delay)
    except NotAllowed as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 2
    except (ConnectionError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(to_console(findings, args.url, colour=not args.no_colour))
    if args.json:
        with open(args.json, "w") as fh:
            fh.write(to_json(findings, args.url))
        print(f"\nJSON report written to {args.json}")
    return exit_code(findings, fail_on=Severity.HIGH)


if __name__ == "__main__":
    sys.exit(main())
