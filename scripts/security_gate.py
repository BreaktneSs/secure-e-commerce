#!/usr/bin/env python3
"""
Centralized Security Gate.

Consumes the structured results already produced by the four independent
scanners (Semgrep, Trivy, Gitleaks, OWASP ZAP) - it never re-runs any of
them - normalizes their findings to one common shape, applies a single
severity policy, prints a consolidated summary (and writes it to
$GITHUB_STEP_SUMMARY when running in GitHub Actions), and exits non-zero
when the result is blocking.

See docs/security-pipeline.md for the full design rationale, including
why each severity mapping below is what it is (every native scale differs
- this file is the single place that reconciles them).
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------
# Severity policy
# --------------------------------------------------------------------------

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

DEFAULT_POLICY: dict[str, str] = {
    "CRITICAL": "BLOCK",
    "HIGH": "BLOCK",
    "MEDIUM": "WARN",
    "LOW": "INFO",
    "INFO": "INFO",
}

# Gitleaks has no native severity scale at all (verified: no `level` field,
# no severity tag anywhere in its SARIF output). Every finding is mapped to
# this fixed severity instead of inventing a per-finding distinction the
# tool itself doesn't make. A real exposed secret is treated as serious
# without being inflated to CRITICAL, which the tool never asserts either.
GITLEAKS_FIXED_SEVERITY = "HIGH"


# --------------------------------------------------------------------------
# Per-tool normalization
#
# Each function below reflects the *actual* structure of that tool's
# output, verified by generating and inspecting real SARIF/JSON from this
# project's own vulnerable app - not assumed from documentation.
# --------------------------------------------------------------------------


def _sarif_results_and_rules(sarif: dict[str, Any]) -> tuple[list[dict], dict[str, dict]]:
    run = sarif.get("runs", [{}])[0]
    results = run.get("results", [])
    rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
    return results, rules


def _location_from_sarif_result(result: dict[str, Any]) -> str:
    locations = result.get("locations") or [{}]
    physical = locations[0].get("physicalLocation", {})
    uri = physical.get("artifactLocation", {}).get("uri", "unknown")
    line = physical.get("region", {}).get("startLine")
    return f"{uri}:{line}" if line else uri


def normalize_semgrep(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    """Semgrep SARIF: severity lives on the *rule* (defaultConfiguration.level),
    not on the result. CWE is embedded as a free-text tag on the rule."""
    level_to_severity = {"error": "HIGH", "warning": "MEDIUM", "note": "INFO"}
    results, rules = _sarif_results_and_rules(sarif)

    findings = []
    for result in results:
        rule = rules.get(result.get("ruleId", ""), {})
        level = rule.get("defaultConfiguration", {}).get("level", "warning")
        severity = level_to_severity.get(level, "MEDIUM")

        tags = rule.get("properties", {}).get("tags", [])
        cwe = next((t.split(":")[0].strip() for t in tags if t.startswith("CWE-")), None)

        message = result.get("message", {}).get("text", "")
        title = message.split(".")[0].strip()[:160] or result.get("ruleId", "Semgrep finding")

        findings.append(
            {
                "tool": "semgrep",
                "severity": severity,
                "raw_severity": level,
                "title": title,
                "location": _location_from_sarif_result(result),
                "rule_id": result.get("ruleId"),
                "cwe": cwe,
                "fix_available": None,
                "status": "open",
            }
        )
    return findings


def normalize_trivy(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    """Trivy SARIF: `result.level` is always "error" regardless of CRITICAL vs
    HIGH vs MEDIUM - the real severity is a literal tag on the rule
    (properties.tags contains e.g. "HIGH"). Fix availability is only present
    as free text in the result message ("Fixed Version: X", empty if none) -
    there is no separate structured field for it."""
    known_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    results, rules = _sarif_results_and_rules(sarif)

    findings = []
    for result in results:
        rule = rules.get(result.get("ruleId", ""), {})
        tags = rule.get("properties", {}).get("tags", [])
        severity = next((t for t in tags if t in known_severities), "INFO")

        message_text = result.get("message", {}).get("text", "")
        # `.` does not match newlines by default, so this stays on one line -
        # a naive `\s*` here would cross into the next "Key: value" line
        # when Fixed Version is blank and wrongly capture it as a version.
        fix_match = re.search(r"Fixed Version:(.*)", message_text)
        fix_available = bool(fix_match and fix_match.group(1).strip())

        title = rule.get("shortDescription", {}).get("text") or result.get("ruleId", "Trivy finding")

        findings.append(
            {
                "tool": "trivy",
                "severity": severity,
                "raw_severity": severity,
                "title": title,
                "location": _location_from_sarif_result(result),
                "rule_id": result.get("ruleId"),
                "cwe": None,
                "fix_available": fix_available,
                "status": "open",
            }
        )
    return findings


def normalize_gitleaks(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    """Gitleaks SARIF: confirmed to carry no severity information whatsoever
    (no `level`, no severity tag). Every finding uses GITLEAKS_FIXED_SEVERITY."""
    results, _rules = _sarif_results_and_rules(sarif)

    findings = []
    for result in results:
        rule_id = result.get("ruleId", "unknown-rule")
        findings.append(
            {
                "tool": "gitleaks",
                "severity": GITLEAKS_FIXED_SEVERITY,
                "raw_severity": None,
                "title": f"Potential secret ({rule_id})",
                "location": _location_from_sarif_result(result),
                "rule_id": rule_id,
                "cwe": "CWE-798",
                "fix_available": None,
                "status": "open",
            }
        )
    return findings


def normalize_zap(report: dict[str, Any]) -> list[dict[str, Any]]:
    """ZAP native JSON (zap-api-scan.py -J output): severity is `riskcode`
    (0-3, string). ZAP has no CRITICAL tier - its scale tops out at High."""
    riskcode_to_severity = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}

    findings = []
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            severity = riskcode_to_severity.get(str(alert.get("riskcode")), "INFO")

            cweid = str(alert.get("cweid", "-1"))
            cwe = f"CWE-{cweid}" if cweid not in ("-1", "0", "") else None

            instances = alert.get("instances") or []
            location = instances[0].get("uri") if instances else site.get("@name", "unknown")

            findings.append(
                {
                    "tool": "zap",
                    "severity": severity,
                    "raw_severity": alert.get("riskdesc"),
                    "title": alert.get("name") or alert.get("alert") or "ZAP finding",
                    "location": location,
                    "rule_id": alert.get("pluginid"),
                    "cwe": cwe,
                    "fix_available": None,
                    "status": "open",
                }
            )
    return findings


# --------------------------------------------------------------------------
# Policy engine
# --------------------------------------------------------------------------


def count_by_severity(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return counts


def count_by_tool_and_severity(findings: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    per_tool: dict[str, dict[str, int]] = {}
    for finding in findings:
        tool_counts = per_tool.setdefault(finding["tool"], {})
        tool_counts[finding["severity"]] = tool_counts.get(finding["severity"], 0) + 1
    return per_tool


def apply_policy(
    findings: list[dict[str, Any]],
    policy: dict[str, str] | None = None,
    missing_tools: list[str] | None = None,
) -> dict[str, Any]:
    """
    Decide PASS/FAIL from a list of already-normalized findings.

    Fail-closed: if a scanner's results could not be read at all
    (`missing_tools`), the gate blocks regardless of what findings *were*
    parsed - a missing report is never silently treated as "no findings".
    """
    policy = policy or DEFAULT_POLICY
    missing_tools = missing_tools or []

    totals = count_by_severity(findings)
    blocking_severities = [
        severity for severity in SEVERITY_ORDER
        if policy.get(severity) == "BLOCK" and totals.get(severity, 0) > 0
    ]

    reasons = [f"{totals[sev]} {sev} finding(s)" for sev in blocking_severities]
    if missing_tools:
        reasons.append(
            "missing/unreadable results for: " + ", ".join(sorted(missing_tools))
        )

    passed = not blocking_severities and not missing_tools

    return {
        "passed": passed,
        "totals": totals,
        "blocking_severities": blocking_severities,
        "missing_tools": missing_tools,
        "reasons": reasons,
    }


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def render_summary(
    findings: list[dict[str, Any]],
    decision: dict[str, Any],
    policy: dict[str, str] | None = None,
) -> str:
    policy = policy or DEFAULT_POLICY
    per_tool = count_by_tool_and_severity(findings)

    lines = ["# SECURITY GATE", ""]

    tool_order = ["semgrep", "trivy", "gitleaks", "zap"]
    for tool in tool_order:
        lines.append(f"## {tool.capitalize()}")
        tool_counts = per_tool.get(tool, {})
        if tool in decision["missing_tools"]:
            lines.append("- ⚠️ results missing or unreadable")
        elif not tool_counts:
            lines.append("- No findings")
        else:
            for severity in SEVERITY_ORDER:
                count = tool_counts.get(severity, 0)
                if count:
                    lines.append(f"- {severity}: {count}")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## TOTAL")
    for severity in SEVERITY_ORDER:
        count = decision["totals"].get(severity, 0)
        if count:
            lines.append(f"- {severity}: {count}")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## POLICY")
    for severity in SEVERITY_ORDER:
        lines.append(f"- {severity} -> {policy.get(severity, 'INFO')}")
    lines.append("")

    fix_notes = [
        f["title"] for f in findings
        if f["tool"] == "trivy" and f["severity"] in ("CRITICAL", "HIGH") and f["fix_available"] is False
    ]
    if fix_notes:
        lines.append("## NOTE: no upstream fix available yet (still blocking)")
        for title in fix_notes:
            lines.append(f"- ⚠️ {title}")
        lines.append("")

    lines.append("---")
    lines.append("")
    if decision["passed"]:
        lines.append("## RESULT: ✅ SECURITY GATE PASSED")
    else:
        lines.append("## RESULT: ❌ SECURITY GATE FAILED")
        lines.append("")
        lines.append("Reason:")
        for reason in decision["reasons"]:
            lines.append(f"- {reason}")
    lines.append("")

    return "\n".join(lines)


# --------------------------------------------------------------------------
# File loading / CLI entrypoint
# --------------------------------------------------------------------------

# (results_subdir, filename, normalizer, tool_label)
RESULT_SOURCES = [
    ("semgrep", "semgrep-results.sarif", normalize_semgrep, "semgrep"),
    ("trivy-fs", "trivy-fs-results.sarif", normalize_trivy, "trivy"),
    ("trivy-image", "trivy-image-results.sarif", normalize_trivy, "trivy"),
    ("gitleaks", "gitleaks-results.sarif", normalize_gitleaks, "gitleaks"),
    ("zap", "zap-report.json", normalize_zap, "zap"),
]


def load_findings_from_dir(results_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    missing_tools: set[str] = set()

    for subdir, filename, normalizer, tool_label in RESULT_SOURCES:
        path = results_dir / subdir / filename
        if not path.is_file():
            missing_tools.add(tool_label)
            continue
        try:
            data = json.loads(path.read_text())
            findings.extend(normalizer(data))
        except (json.JSONDecodeError, KeyError, IndexError):
            missing_tools.add(tool_label)

    return findings, sorted(missing_tools)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", default="results", help="Directory containing downloaded scanner artifacts")
    args = parser.parse_args(argv)

    results_dir = Path(args.results_dir)
    findings, missing_tools = load_findings_from_dir(results_dir)

    decision = apply_policy(findings, missing_tools=missing_tools)
    summary = render_summary(findings, decision)

    print(summary)

    step_summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary_path:
        with open(step_summary_path, "a") as f:
            f.write(summary)

    return 0 if decision["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
