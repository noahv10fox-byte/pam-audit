"""Human-readable and JSON reports for pam-audit."""

from __future__ import annotations

from typing import Any

from .core import AuditResult, Finding


def _severity_counts(findings: tuple[Finding, ...]) -> dict[str, int]:
    return {
        "high": sum(1 for finding in findings if finding.severity == "high"),
        "medium": sum(1 for finding in findings if finding.severity == "medium"),
        "low": sum(1 for finding in findings if finding.severity == "low"),
    }


def render_text(result: AuditResult) -> str:
    rules_count = sum(len(audit.rules) for audit in result.files)
    lines = [
        f"target: {result.target}",
        f"files: {len(result.files)}",
        f"rules: {rules_count}",
        f"findings: {len(result.findings)}",
    ]
    for finding in result.findings:
        lines.append(
            f"  [{finding.severity}] {finding.service}:{finding.line} "
            f"{finding.code}: {finding.message}"
        )
    return "\n".join(lines)


def report_to_dict(result: AuditResult) -> dict[str, Any]:
    counts = _severity_counts(result.findings)
    return {
        "target": result.target,
        "files": [
            {
                "path": audit.path,
                "service": audit.service,
                "rules": [
                    {
                        "line": rule.line,
                        "type": rule.kind,
                        "control": rule.control,
                        "module": rule.module,
                        "args": list(rule.args),
                    }
                    for rule in audit.rules
                ],
                "findings": [
                    {
                        "line": finding.line,
                        "severity": finding.severity,
                        "code": finding.code,
                        "message": finding.message,
                    }
                    for finding in audit.findings
                ],
            }
            for audit in result.files
        ],
        "summary": {
            "files": len(result.files),
            "rules": sum(len(audit.rules) for audit in result.files),
            "findings": len(result.findings),
            **counts,
        },
        "findings": [
            {
                "service": finding.service,
                "line": finding.line,
                "severity": finding.severity,
                "code": finding.code,
                "message": finding.message,
            }
            for finding in result.findings
        ],
    }
