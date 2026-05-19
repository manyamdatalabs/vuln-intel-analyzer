"""Comprehensive tests for the AI Vulnerability Intelligence Analyzer."""

import json
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime
from pathlib import Path

from models import (CVSSSeverity, CVSSVector, Vulnerability, RiskFinding,
                    ExecutiveSummary, VulnIntelReport, severity_from_score)
from utils.cvss import compute_risk_score, prioritize_vulnerabilities, cvss_score_to_timeline
from parsers.json_parser import JSONParser
from parsers.router import parse_scan_file


# ── Fixtures ──────────────────────────────────────────────────────────────────

def make_vuln(vuln_id="CVE-2024-0001", score=9.8, host="10.0.0.1",
              sev=CVSSSeverity.CRITICAL, network=True) -> Vulnerability:
    vector = CVSSVector(
        attack_vector="NETWORK" if network else "LOCAL",
        privileges_required="NONE",
        user_interaction="NONE",
        base_score=score,
    )
    return Vulnerability(
        vuln_id=vuln_id, title=f"Test Vuln {vuln_id}",
        description="Test vulnerability description.",
        cvss_score=score, severity=sev,
        cvss_vector=vector, affected_host=host,
        solution="Apply patch immediately.", source_tool="test",
    )


# ── Model tests ───────────────────────────────────────────────────────────────

class TestSeverityMapping:
    def test_critical_threshold(self):
        assert severity_from_score(9.0)  == CVSSSeverity.CRITICAL
        assert severity_from_score(10.0) == CVSSSeverity.CRITICAL
        assert severity_from_score(9.8)  == CVSSSeverity.CRITICAL

    def test_high_threshold(self):
        assert severity_from_score(7.0) == CVSSSeverity.HIGH
        assert severity_from_score(8.9) == CVSSSeverity.HIGH

    def test_medium_threshold(self):
        assert severity_from_score(4.0) == CVSSSeverity.MEDIUM
        assert severity_from_score(6.9) == CVSSSeverity.MEDIUM

    def test_low_threshold(self):
        assert severity_from_score(0.1) == CVSSSeverity.LOW
        assert severity_from_score(3.9) == CVSSSeverity.LOW

    def test_none_threshold(self):
        assert severity_from_score(0.0) == CVSSSeverity.NONE


class TestVulnerabilityModel:
    def test_is_critical_or_high(self):
        v_crit = make_vuln(sev=CVSSSeverity.CRITICAL)
        v_high = make_vuln(sev=CVSSSeverity.HIGH, score=7.5)
        v_med  = make_vuln(sev=CVSSSeverity.MEDIUM, score=5.0)
        assert v_crit.is_critical_or_high is True
        assert v_high.is_critical_or_high is True
        assert v_med.is_critical_or_high is False

    def test_exploitability_label_network_no_auth(self):
        v = make_vuln(network=True)
        assert "Network-exploitable" in v.exploitability_label
        assert "no authentication" in v.exploitability_label

    def test_exploitability_label_local(self):
        v = make_vuln(network=False)
        assert "Local" in v.exploitability_label

    def test_to_dict_structure(self):
        v = make_vuln()
        d = v.to_dict()
        assert d["vuln_id"] == "CVE-2024-0001"
        assert d["severity"] == "CRITICAL"
        assert d["cvss_score"] == 9.8
        assert "exploitability" in d


class TestCVSSVector:
    def test_network_exploitable(self):
        v = CVSSVector(attack_vector="NETWORK")
        assert v.is_network_exploitable is True

    def test_local_not_network_exploitable(self):
        v = CVSSVector(attack_vector="LOCAL")
        assert v.is_network_exploitable is False

    def test_requires_no_auth(self):
        v = CVSSVector(privileges_required="NONE", user_interaction="NONE")
        assert v.requires_no_auth is True

    def test_requires_auth(self):
        v = CVSSVector(privileges_required="LOW", user_interaction="NONE")
        assert v.requires_no_auth is False


# ── CVSS utility tests ────────────────────────────────────────────────────────

class TestRiskScore:
    def test_empty_list_returns_zero(self):
        assert compute_risk_score([]) == 0.0

    def test_critical_vulns_score_higher(self):
        crit = [make_vuln(score=9.8, sev=CVSSSeverity.CRITICAL)]
        low  = [make_vuln(score=2.0, sev=CVSSSeverity.LOW)]
        assert compute_risk_score(crit) > compute_risk_score(low)

    def test_score_capped_at_100(self):
        vulns = [make_vuln(f"CVE-{i}", 9.8) for i in range(30)]
        assert compute_risk_score(vulns) <= 100.0

    def test_score_positive_for_any_vuln(self):
        vulns = [make_vuln(score=5.0, sev=CVSSSeverity.MEDIUM)]
        assert compute_risk_score(vulns) > 0.0

    def test_exploitability_bonus_increases_score(self):
        network_vuln = make_vuln(network=True)
        local_vuln   = make_vuln(network=False)
        assert compute_risk_score([network_vuln]) > compute_risk_score([local_vuln])


class TestPrioritization:
    def test_higher_cvss_ranked_first(self):
        vulns = [
            make_vuln("CVE-A", score=5.0, sev=CVSSSeverity.MEDIUM),
            make_vuln("CVE-B", score=9.8, sev=CVSSSeverity.CRITICAL),
            make_vuln("CVE-C", score=7.5, sev=CVSSSeverity.HIGH),
        ]
        result = prioritize_vulnerabilities(vulns)
        assert result[0].vuln_id == "CVE-B"
        assert result[1].vuln_id == "CVE-C"

    def test_network_exploitable_ranked_above_same_score_local(self):
        net   = make_vuln("NET", score=7.5, sev=CVSSSeverity.HIGH, network=True)
        local = make_vuln("LOC", score=7.5, sev=CVSSSeverity.HIGH, network=False)
        result = prioritize_vulnerabilities([local, net])
        assert result[0].vuln_id == "NET"


class TestTimeline:
    def test_critical_immediate(self):
        assert "24 hours" in cvss_score_to_timeline(9.8)

    def test_high_7_days(self):
        assert "7 days" in cvss_score_to_timeline(7.5)

    def test_medium_30_days(self):
        assert "30 days" in cvss_score_to_timeline(5.0)


# ── Parser tests ──────────────────────────────────────────────────────────────

class TestJSONParser:
    def test_parse_valid_json(self, tmp_path):
        data = [
            {"id": "CVE-2024-0001", "title": "Test Vuln", "description": "desc",
             "cvss_score": 9.8, "severity": "CRITICAL",
             "affected_host": "10.0.0.1", "solution": "Patch now."}
        ]
        f = tmp_path / "scan.json"
        f.write_text(json.dumps(data))
        vulns = JSONParser().parse(f)
        assert len(vulns) == 1
        assert vulns[0].vuln_id == "CVE-2024-0001"
        assert vulns[0].severity == CVSSSeverity.CRITICAL

    def test_derives_severity_from_score_when_missing(self, tmp_path):
        data = [{"id": "CVE-X", "title": "T", "description": "d", "cvss_score": 9.0}]
        f = tmp_path / "scan.json"
        f.write_text(json.dumps(data))
        vulns = JSONParser().parse(f)
        assert vulns[0].severity == CVSSSeverity.CRITICAL

    def test_handles_wrapped_json(self, tmp_path):
        data = {"vulnerabilities": [
            {"id": "CVE-W", "title": "T", "description": "d", "cvss_score": 7.5}
        ]}
        f = tmp_path / "scan.json"
        f.write_text(json.dumps(data))
        vulns = JSONParser().parse(f)
        assert len(vulns) == 1

    def test_skips_malformed_records(self, tmp_path):
        data = [
            {"id": "CVE-A", "title": "OK", "cvss_score": "not-a-number"},
            {"id": "CVE-B", "title": "OK2", "cvss_score": 7.0},
        ]
        f = tmp_path / "scan.json"
        f.write_text(json.dumps(data))
        # Should parse at least the valid one
        vulns = JSONParser().parse(f)
        assert any(v.vuln_id == "CVE-B" for v in vulns)

    def test_file_not_found_raises(self):
        with pytest.raises(FileNotFoundError):
            JSONParser().parse("/nonexistent/path/scan.json")


class TestParserRouter:
    def test_unsupported_format_raises(self, tmp_path):
        f = tmp_path / "scan.txt"
        f.write_text("data")
        with pytest.raises(ValueError, match="Unsupported format"):
            parse_scan_file(f)


# ── Analyzer tests (mocked LLM) ───────────────────────────────────────────────

class TestHallucinationGuard:
    def test_removes_hallucinated_cve_ids(self):
        from analyzers.analyzer import _validate_hallucinations
        valid_ids = {"CVE-2024-0001", "CVE-2024-0002"}
        ai_response = {
            "executive_summary": {},
            "risk_findings": [
                {"vuln_id": "CVE-2024-0001", "title": "Real"},
                {"vuln_id": "CVE-9999-9999", "title": "Hallucinated"},
            ],
        }
        cleaned, removed = _validate_hallucinations(ai_response, valid_ids)
        assert len(cleaned["risk_findings"]) == 1
        assert "CVE-9999-9999" in removed

    def test_keeps_valid_findings(self):
        from analyzers.analyzer import _validate_hallucinations
        valid_ids = {"CVE-2024-0001"}
        ai_response = {
            "executive_summary": {},
            "risk_findings": [{"vuln_id": "CVE-2024-0001", "title": "Valid"}],
        }
        cleaned, removed = _validate_hallucinations(ai_response, valid_ids)
        assert len(cleaned["risk_findings"]) == 1
        assert len(removed) == 0


class TestAnalyzer:
    @patch("analyzers.analyzer.llm_complete")
    def test_analyze_returns_report(self, mock_llm):
        mock_llm.return_value = json.dumps({
            "executive_summary": {
                "overall_risk_level": "CRITICAL",
                "risk_score": 85.0,
                "top_risks": ["RCE on production firewall"],
                "immediate_actions": ["Patch CVE-2024-0001 immediately"],
                "strategic_guidance": "Critical vulnerabilities require board attention.",
                "scan_coverage": "Production network",
                "analyst_note": "",
            },
            "risk_findings": [{
                "rank": 1, "vuln_id": "CVE-2024-0001",
                "title": "Critical RCE", "business_impact": "Full compromise",
                "technical_detail": "RCE via network, no auth",
                "remediation": "Patch within 24 hours",
                "confidence": "HIGH", "grounding_refs": [],
            }]
        })

        from analyzers.analyzer import VulnIntelAnalyzer
        vulns = [make_vuln("CVE-2024-0001")]
        report = VulnIntelAnalyzer().analyze(vulns, source_files=["test.json"])

        assert report.report_id
        assert report.executive_summary.risk_score == 85.0
        assert len(report.findings) == 1
        assert report.findings[0].vuln_id == "CVE-2024-0001"
        assert len(report.hallucination_controls) > 0

    @patch("analyzers.analyzer.llm_complete")
    def test_fallback_on_invalid_json(self, mock_llm):
        mock_llm.return_value = "This is not valid JSON"
        from analyzers.analyzer import VulnIntelAnalyzer
        vulns = [make_vuln()]
        report = VulnIntelAnalyzer().analyze(vulns)
        # Should not raise — uses fallback analysis
        assert report is not None
        assert report.executive_summary is not None


# ── Reporter tests ────────────────────────────────────────────────────────────

class TestMarkdownReporter:
    def _make_report(self):
        es = ExecutiveSummary(
            overall_risk_level=CVSSSeverity.CRITICAL, risk_score=82.0,
            total_vulns=10, critical_count=3, high_count=4,
            medium_count=2, low_count=1,
            top_risks=["RCE on production firewall"],
            immediate_actions=["Patch CVE-2024-0001 immediately"],
            strategic_guidance="Critical vulnerabilities require board attention.",
            scan_coverage="Production network",
        )
        return VulnIntelReport(
            report_id="test-001", generated_at=datetime.utcnow(),
            source_files=["test.json"], vulnerabilities=[],
            findings=[], executive_summary=es,
        )

    def test_renders_markdown(self):
        from reporters.reporters import MarkdownReporter
        report = self._make_report()
        md = MarkdownReporter().render(report)
        assert "# AI Vulnerability Intelligence Report" in md
        assert "CRITICAL" in md
        assert "82.0" in md

    def test_renders_html(self):
        from reporters.reporters import ExecutiveHTMLReporter
        report = self._make_report()
        html = ExecutiveHTMLReporter().render(report)
        assert "<!DOCTYPE html>" in html
        assert "CRITICAL" in html
        assert "Risk Score" in html
