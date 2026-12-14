"""Command-line interface."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from linaudit import __version__
from linaudit.checks import ALL_CHECKS, CHECKS_BY_NAME
from linaudit.models import AuditContext, Finding, Severity
from linaudit.report import render_json, render_text

SEVERITY_CHOICES = [s.name.lower() for s in Severity]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linaudit",
        description="Audit a Linux system for common security misconfigurations.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("/"),
        help="filesystem root to audit (default: /). Useful for mounted images and tests.",
    )
    parser.add_argument(
        "-c", "--check", action="append", choices=sorted(CHECKS_BY_NAME), help="run only this check (can be repeated)"
    )
    parser.add_argument(
        "--min-severity",
        choices=SEVERITY_CHOICES,
        default="low",
        help="hide findings below this severity (default: low)",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITY_CHOICES,
        default="high",
        help="exit with code 1 if any finding is at least this severe (default: high)",
    )
    parser.add_argument("--json", action="store_true", help="output JSON instead of text")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("--list-checks", action="store_true", help="list available checks and exit")
    parser.add_argument("--version", action="version", version=f"linaudit {__version__}")
    return parser


def run_checks(ctx: AuditContext, names: list[str] | None = None) -> list[Finding]:
    checks = [CHECKS_BY_NAME[n] for n in names] if names else ALL_CHECKS
    findings: list[Finding] = []
    for check in checks:
        try:
            findings.extend(check.run(ctx))
        except Exception as exc:  # one broken check shouldn't stop the others
            findings.append(
                Finding(
                    check=check.NAME,
                    severity=Severity.INFO,
                    title="Check failed to run",
                    detail=f"{type(exc).__name__}: {exc}",
                )
            )
    return findings


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_checks:
        for check in ALL_CHECKS:
            print(f"{check.NAME:<16} {check.DESCRIPTION}")
        return 0

    if not args.root.is_dir():
        print(f"linaudit: root '{args.root}' is not a directory", file=sys.stderr)
        return 2

    if args.root == Path("/") and hasattr(os, "geteuid") and os.geteuid() != 0:
        print(
            "linaudit: not running as root, so some files can't be checked. Use sudo for a full audit.", file=sys.stderr
        )

    ctx = AuditContext(root=args.root.resolve())
    findings = run_checks(ctx, args.check)

    min_severity = Severity[args.min_severity.upper()]
    shown = [f for f in findings if f.severity >= min_severity]

    if args.json:
        print(render_json(shown))
    else:
        colour = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(render_text(shown, colour=colour))

    fail_on = Severity[args.fail_on.upper()]
    return 1 if any(f.severity >= fail_on for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
