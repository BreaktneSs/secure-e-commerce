"""
Unit tests for the Security Gate normalization/policy engine.

No network, no Docker, no GitHub Actions required - these test pure
functions against fixture data shaped exactly like the real SARIF/JSON
each tool produces (verified by hand against real scans; see
docs/security-pipeline.md).

Run with either:
    python3 -m unittest scripts.test_security_gate
    pytest scripts/test_security_gate.py
"""

import unittest

from security_gate import (
    DEFAULT_POLICY,
    apply_policy,
    normalize_gitleaks,
    normalize_semgrep,
    normalize_trivy,
    normalize_zap,
    render_summary,
)


def _semgrep_sarif(level: str, cwe_tag: str | None = "CWE-89: SQL Injection") -> dict:
    tags = ["security"]
    if cwe_tag:
        tags.insert(0, cwe_tag)
    return {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "python.sqlalchemy.security.audit.avoid-sqlalchemy-text",
                                "defaultConfiguration": {"level": level},
                                "properties": {"tags": tags},
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "python.sqlalchemy.security.audit.avoid-sqlalchemy-text",
                        "message": {"text": "sqlalchemy.text passes the constructed SQL statement unchanged."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/repositories/product_repository.py"},
                                    "region": {"startLine": 20},
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _trivy_sarif(severity: str, fixed_version: str) -> dict:
    return {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "CVE-2026-32597",
                                "shortDescription": {"text": "pyjwt: some vulnerability"},
                                "properties": {"tags": ["vulnerability", "security", severity]},
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "CVE-2026-32597",
                        "level": "error",
                        "message": {
                            "text": (
                                f"Package: PyJWT\nInstalled Version: 2.9.0\n"
                                f"Vulnerability CVE-2026-32597\nSeverity: {severity}\n"
                                f"Fixed Version: {fixed_version}\nLink: ..."
                            )
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "requirements.txt"},
                                    "region": {"startLine": 9},
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _gitleaks_sarif(num_results: int) -> dict:
    results = [
        {
            "ruleId": "generic-api-key",
            "message": {"text": "generic-api-key has detected secret for file docs/foo.md."},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "docs/foo.md"},
                        "region": {"startLine": 79},
                    }
                }
            ],
        }
        for _ in range(num_results)
    ]
    return {"runs": [{"tool": {"driver": {"rules": []}}, "results": results}]}


def _zap_report(alerts: list[dict]) -> dict:
    return {"site": [{"@name": "http://localhost:8000", "alerts": alerts}]}


class NormalizeSemgrepTests(unittest.TestCase):
    def test_error_level_maps_to_high(self):
        findings = normalize_semgrep(_semgrep_sarif("error"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(findings[0]["tool"], "semgrep")
        self.assertEqual(findings[0]["location"], "app/repositories/product_repository.py:20")

    def test_warning_level_maps_to_medium(self):
        findings = normalize_semgrep(_semgrep_sarif("warning"))
        self.assertEqual(findings[0]["severity"], "MEDIUM")

    def test_note_level_maps_to_info(self):
        findings = normalize_semgrep(_semgrep_sarif("note"))
        self.assertEqual(findings[0]["severity"], "INFO")

    def test_cwe_extracted_from_rule_tags(self):
        findings = normalize_semgrep(_semgrep_sarif("error"))
        self.assertEqual(findings[0]["cwe"], "CWE-89")

    def test_cwe_absent_when_no_cwe_tag(self):
        findings = normalize_semgrep(_semgrep_sarif("error", cwe_tag=None))
        self.assertIsNone(findings[0]["cwe"])

    def test_fix_available_is_not_applicable(self):
        findings = normalize_semgrep(_semgrep_sarif("error"))
        self.assertIsNone(findings[0]["fix_available"])


class NormalizeTrivyTests(unittest.TestCase):
    def test_severity_read_from_rule_tag_not_result_level(self):
        findings = normalize_trivy(_trivy_sarif("CRITICAL", "2.12.0"))
        self.assertEqual(findings[0]["severity"], "CRITICAL")
        self.assertEqual(findings[0]["tool"], "trivy")

    def test_fix_available_true_when_fixed_version_present(self):
        findings = normalize_trivy(_trivy_sarif("HIGH", "2.12.0"))
        self.assertTrue(findings[0]["fix_available"])

    def test_fix_available_false_when_fixed_version_empty(self):
        findings = normalize_trivy(_trivy_sarif("CRITICAL", ""))
        self.assertFalse(findings[0]["fix_available"])

    def test_cwe_not_provided_by_trivy(self):
        findings = normalize_trivy(_trivy_sarif("HIGH", "2.12.0"))
        self.assertIsNone(findings[0]["cwe"])


class NormalizeGitleaksTests(unittest.TestCase):
    def test_every_finding_gets_fixed_high_severity(self):
        findings = normalize_gitleaks(_gitleaks_sarif(2))
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["severity"] == "HIGH" for f in findings))
        self.assertTrue(all(f["tool"] == "gitleaks" for f in findings))

    def test_no_findings_when_sarif_empty(self):
        findings = normalize_gitleaks(_gitleaks_sarif(0))
        self.assertEqual(findings, [])

    def test_cwe_798_assigned(self):
        findings = normalize_gitleaks(_gitleaks_sarif(1))
        self.assertEqual(findings[0]["cwe"], "CWE-798")


class NormalizeZapTests(unittest.TestCase):
    def test_riskcode_3_maps_to_high(self):
        alert = {"riskcode": "3", "name": "SQL Injection", "cweid": "89", "instances": [{"uri": "http://x/y"}]}
        findings = normalize_zap(_zap_report([alert]))
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(findings[0]["cwe"], "CWE-89")
        self.assertEqual(findings[0]["location"], "http://x/y")

    def test_riskcode_0_maps_to_info(self):
        alert = {"riskcode": "0", "name": "Informational alert", "cweid": "-1", "instances": []}
        findings = normalize_zap(_zap_report([alert]))
        self.assertEqual(findings[0]["severity"], "INFO")
        self.assertIsNone(findings[0]["cwe"])

    def test_zap_has_no_critical_tier(self):
        # Sanity check on the mapping table itself: no riskcode value ever
        # produces CRITICAL, because ZAP's own scale doesn't go that high.
        for riskcode in ["0", "1", "2", "3"]:
            alert = {"riskcode": riskcode, "name": "x", "instances": []}
            findings = normalize_zap(_zap_report([alert]))
            self.assertNotEqual(findings[0]["severity"], "CRITICAL")


class ApplyPolicyTests(unittest.TestCase):
    def test_no_findings_passes(self):
        decision = apply_policy([])
        self.assertTrue(decision["passed"])
        self.assertEqual(decision["blocking_severities"], [])

    def test_low_only_passes(self):
        findings = [{"tool": "zap", "severity": "LOW"}]
        decision = apply_policy(findings)
        self.assertTrue(decision["passed"])

    def test_medium_only_passes_under_default_policy(self):
        # Default policy: MEDIUM -> WARN, not BLOCK.
        findings = [{"tool": "semgrep", "severity": "MEDIUM"}]
        decision = apply_policy(findings)
        self.assertTrue(decision["passed"])

    def test_high_fails(self):
        findings = [{"tool": "trivy", "severity": "HIGH"}]
        decision = apply_policy(findings)
        self.assertFalse(decision["passed"])
        self.assertIn("HIGH", decision["blocking_severities"])

    def test_critical_fails(self):
        findings = [{"tool": "trivy", "severity": "CRITICAL"}]
        decision = apply_policy(findings)
        self.assertFalse(decision["passed"])
        self.assertIn("CRITICAL", decision["blocking_severities"])

    def test_multiple_tools_consolidated_decision(self):
        findings = [
            {"tool": "semgrep", "severity": "HIGH"},
            {"tool": "trivy", "severity": "CRITICAL"},
            {"tool": "trivy", "severity": "MEDIUM"},
            {"tool": "gitleaks", "severity": "HIGH"},
            {"tool": "zap", "severity": "LOW"},
        ]
        decision = apply_policy(findings)
        self.assertFalse(decision["passed"])
        self.assertEqual(decision["totals"]["CRITICAL"], 1)
        self.assertEqual(decision["totals"]["HIGH"], 2)
        self.assertEqual(decision["totals"]["MEDIUM"], 1)
        self.assertEqual(decision["totals"]["LOW"], 1)
        self.assertCountEqual(decision["blocking_severities"], ["CRITICAL", "HIGH"])

    def test_missing_tool_results_fail_closed(self):
        # A scanner whose results could not be read must never be silently
        # treated as "no findings" - that would let a broken scan pass.
        decision = apply_policy([], missing_tools=["zap"])
        self.assertFalse(decision["passed"])
        self.assertIn("zap", decision["missing_tools"])

    def test_custom_policy_can_block_medium(self):
        stricter_policy = dict(DEFAULT_POLICY, MEDIUM="BLOCK")
        findings = [{"tool": "semgrep", "severity": "MEDIUM"}]
        decision = apply_policy(findings, policy=stricter_policy)
        self.assertFalse(decision["passed"])


class RenderSummaryTests(unittest.TestCase):
    def test_summary_contains_result_and_totals(self):
        findings = [{"tool": "trivy", "severity": "CRITICAL", "title": "x", "fix_available": False}]
        decision = apply_policy(findings)
        summary = render_summary(findings, decision)
        self.assertIn("SECURITY GATE FAILED", summary)
        self.assertIn("CRITICAL: 1", summary)

    def test_summary_shows_pass_when_clean(self):
        decision = apply_policy([])
        summary = render_summary([], decision)
        self.assertIn("SECURITY GATE PASSED", summary)

    def test_summary_flags_missing_tools(self):
        decision = apply_policy([], missing_tools=["gitleaks"])
        summary = render_summary([], decision)
        self.assertIn("results missing or unreadable", summary)


if __name__ == "__main__":
    unittest.main()
