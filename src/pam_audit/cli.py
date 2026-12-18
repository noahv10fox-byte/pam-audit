"""Command-line interface for pam-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import replace

from . import __version__
from .core import PamAuditError, audit_target
from .gate import (
    GateError,
    add_ci_options,
    build_sarif,
    emit_format,
    finalize,
    suppression_line,
)
from .report import render_text, report_to_dict

TOOL = "pam-audit"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pam-audit",
        description="Audit PAM configuration files offline for weak modules and options.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("target", help="PAM configuration file or directory such as /etc/pam.d")
    parser.add_argument("--json", action="store_true", help="emit the audit as JSON")
    add_ci_options(parser, "exit with status 2 when the audit has findings")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = audit_target(args.target)
    except PamAuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    records = [
        {
            "path": args.target,
            "line": finding.line,
            "code": finding.code,
            "severity": finding.severity,
            "message": f"{finding.service}: {finding.message}",
        }
        for finding in result.findings
    ]
    try:
        outcome = finalize(records, args, tool=TOOL, version=__version__)
    except GateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    kept = tuple(
        finding for index, finding in enumerate(result.findings) if index in outcome.kept_ids
    )
    filtered = replace(result, findings=kept)

    fmt = emit_format(args)
    if fmt == "sarif":
        print(
            json.dumps(
                build_sarif(
                    TOOL, __version__, outcome.kept, suppressed_count=len(outcome.suppressed)
                ),
                indent=2,
            )
        )
    elif fmt == "json":
        payload: dict[str, object] = report_to_dict(filtered)
        if outcome.suppressed:
            payload["suppressed_count"] = len(outcome.suppressed)
        print(json.dumps(payload, indent=2))
    else:
        print(render_text(filtered))
        if outcome.suppressed:
            print(suppression_line(outcome))

    if outcome.should_fail():
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
