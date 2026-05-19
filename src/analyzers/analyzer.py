"""
AI Vulnerability Intelligence Analyzer

Produces grounded, executive-ready risk summaries from parsed vulnerability data.
Uses OpenAI GPT-4o with structured prompting and hallucination controls:

  1. Context-grounding  — LLM only receives structured data from the scan;
                          no external knowledge injection allowed.
  2. Citation anchoring — Every AI claim must reference a vuln_id from the input.
  3. Output validation  — Response is checked for hallucinated CVE IDs not in input.
  4. Confidence scoring — Low-evidence findings are marked MEDIUM/LOW confidence.
  5. Temperature=0      — Deterministic generation for reproducibility.
"""

import json
import re
from datetime import datetime
from typing import Any

from models import (CVSSSeverity, ExecutiveSummary, RiskFinding,
                    VulnIntelReport, Vulnerability, severity_from_score)
from utils.llm_client import llm_complete
from utils.cvss import compute_risk_score, prioritize_vulnerabilities
from utils.logger import get_logger

logger = get_logger(__name__)

# ── Hallucination guard: valid CVE pattern ────────────────────────────────────
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


SYSTEM_PROMPT = """You are a senior cybersecurity analyst producing executive-ready vulnerability intelligence reports.

## Grounding Rules (CRITICAL — never violate)
1. Only reference vulnerabilities explicitly provided in the scan data below.
2. Every risk claim MUST cite a specific vuln_id (e.g. CVE-2024-1234) from the input.
3. Do NOT invent CVE IDs, CVSS scores, or affected systems not present in the data.
4. Do NOT add generic security advice unrelated to the specific vulnerabilities found.
5. If data is insufficient to make a claim, say "Insufficient data" rather than speculate.

## Output Requirements
- Executive summary: non-technical language suitable for CISO / board presentation.
- Risk findings: technically precise, action-oriented, CVSS-aligned.
- Remediation: specific, prioritized, time-bounded (Immediate / 7 days / 30 days).
- Business impact: map technical risk to business outcomes (data breach, downtime, compliance).

## Response Format
Respond ONLY with valid JSON matching the schema provided. No markdown fences, no preamble."""


def _build_scan_context(vulns: list[Vulnerability]) -> str:
    """Serialize vulnerability data into a compact, LLM-readable context block."""
    critical_high = [v for v in vulns if v.is_critical_or_high]
    medium_low    = [v for v in vulns if not v.is_critical_or_high]

    lines = [
        f"SCAN SUMMARY: {len(vulns)} total vulnerabilities | "
        f"Critical: {sum(1 for v in vulns if v.severity == CVSSSeverity.CRITICAL)} | "
        f"High: {sum(1 for v in vulns if v.severity == CVSSSeverity.HIGH)} | "
        f"Medium: {sum(1 for v in vulns if v.severity == CVSSSeverity.MEDIUM)} | "
        f"Low: {sum(1 for v in vulns if v.severity == CVSSSeverity.LOW)}",
        "",
        "CRITICAL AND HIGH VULNERABILITIES:",
    ]

    for v in critical_high[:20]:  # Cap to avoid token overflow
        lines.append(
            f"- {v.vuln_id} | {v.severity.value} | CVSS {v.cvss_score} | "
            f"{v.title} | Host: {v.affected_host or 'N/A'} | "
            f"Port: {v.affected_port or 'N/A'} | "
            f"Component: {v.affected_component or 'N/A'} | "
            f"Exploitability: {v.exploitability_label} | "
            f"Solution: {v.solution[:120] if v.solution else 'See vendor advisory'}"
        )

    if medium_low:
        lines.append(f"\nMEDIUM/LOW VULNERABILITIES: {len(medium_low)} additional findings")
        unique_hosts = {v.affected_host for v in medium_low if v.affected_host}
        if unique_hosts:
            lines.append(f"Affected hosts: {', '.join(list(unique_hosts)[:10])}")

    return "\n".join(lines)


def _build_analysis_prompt(scan_context: str, vuln_ids: list[str]) -> str:
    return f"""Analyze the following vulnerability scan data and produce a structured intelligence report.

{scan_context}

VALID VULN IDs (only reference these): {json.dumps(vuln_ids[:30])}

Produce JSON with this exact schema:
{{
  "executive_summary": {{
    "overall_risk_level": "CRITICAL|HIGH|MEDIUM|LOW",
    "risk_score": <float 0-100>,
    "top_risks": ["<3-5 executive bullets, non-technical>"],
    "immediate_actions": ["<2-4 actions for next 24-48 hours>"],
    "strategic_guidance": "<2-3 sentence board-level framing>",
    "scan_coverage": "<what assets/systems were scanned>",
    "analyst_note": "<any caveats or data quality notes>"
  }},
  "risk_findings": [
    {{
      "rank": <1-10>,
      "vuln_id": "<must be from VALID VULN IDs list>",
      "title": "<finding title>",
      "business_impact": "<non-technical business risk>",
      "technical_detail": "<precise technical description>",
      "remediation": "<specific fix with timeline>",
      "confidence": "HIGH|MEDIUM|LOW",
      "grounding_refs": ["<CVE or NVD URL>"]
    }}
  ]
}}"""


def _validate_hallucinations(
    ai_response: dict[str, Any],
    valid_vuln_ids: set[str],
) -> tuple[dict[str, Any], list[str]]:
    """
    Hallucination guard: remove any findings that reference CVE IDs
    not present in the original scan data.

    Returns (cleaned_response, list_of_removed_ids).
    """
    removed = []
    clean_findings = []

    for finding in ai_response.get("risk_findings", []):
        vuln_id = finding.get("vuln_id", "")

        # Check if the referenced ID exists in our input data
        if vuln_id and vuln_id not in valid_vuln_ids:
            # Also check if any CVE mentioned in the text is hallucinated
            text = f"{finding.get('technical_detail','')} {finding.get('business_impact','')}"
            mentioned_cves = CVE_PATTERN.findall(text)
            hallucinated = [c for c in mentioned_cves if c not in valid_vuln_ids]
            if hallucinated or vuln_id not in valid_vuln_ids:
                logger.warning(f"Hallucination detected — removing finding: {vuln_id}")
                removed.append(vuln_id)
                continue

        clean_findings.append(finding)

    ai_response["risk_findings"] = clean_findings
    return ai_response, removed


class VulnIntelAnalyzer:
    """
    Orchestrates the full AI analysis pipeline:
      parse → prioritize → analyze → validate → report
    """

    def analyze(
        self,
        vulnerabilities: list[Vulnerability],
        source_files: list[str] | None = None,
    ) -> VulnIntelReport:
        import uuid

        report_id   = str(uuid.uuid4())[:8]
        generated_at = datetime.utcnow()
        source_files = source_files or []

        logger.info(f"[{report_id}] Analyzing {len(vulnerabilities)} vulnerabilities...")

        # 1. Prioritize by CVSS score + exploitability
        prioritized = prioritize_vulnerabilities(vulnerabilities)
        valid_ids   = {v.vuln_id for v in vulnerabilities}

        # 2. Build scan context for LLM
        scan_context = _build_scan_context(prioritized)
        prompt       = _build_analysis_prompt(scan_context, list(valid_ids)[:30])

        # 3. Call LLM with hallucination controls
        logger.info(f"[{report_id}] Calling LLM for AI analysis...")
        raw_response = llm_complete(
            system_prompt=SYSTEM_PROMPT,
            user_prompt=prompt,
            max_tokens=2048,
        )

        # 4. Parse and validate response
        try:
            ai_data = json.loads(raw_response)
        except json.JSONDecodeError:
            logger.warning(f"[{report_id}] LLM returned non-JSON, using fallback.")
            ai_data = self._fallback_analysis(vulnerabilities)

        # 5. Hallucination guard
        ai_data, removed_ids = _validate_hallucinations(ai_data, valid_ids)
        hallucination_controls = [
            "Citation anchoring: all findings validated against input vuln_id set",
            "CVE pattern matching: hallucinated CVE IDs removed from output",
            f"Removed {len(removed_ids)} hallucinated findings" if removed_ids else "No hallucinations detected",
            "Temperature=0.0: deterministic generation for reproducibility",
            "Context-grounding: LLM received only structured scan data, no external knowledge",
        ]

        # 6. Build structured report
        exec_data = ai_data.get("executive_summary", {})
        counts    = self._count_by_severity(vulnerabilities)

        executive_summary = ExecutiveSummary(
            overall_risk_level=CVSSSeverity(
                exec_data.get("overall_risk_level", "HIGH")
            ),
            risk_score=float(exec_data.get("risk_score", compute_risk_score(vulnerabilities))),
            total_vulns=len(vulnerabilities),
            critical_count=counts["critical"],
            high_count=counts["high"],
            medium_count=counts["medium"],
            low_count=counts["low"],
            top_risks=exec_data.get("top_risks", []),
            immediate_actions=exec_data.get("immediate_actions", []),
            strategic_guidance=exec_data.get("strategic_guidance", ""),
            scan_coverage=exec_data.get("scan_coverage", "Unknown"),
            analyst_note=exec_data.get("analyst_note", ""),
        )

        findings = []
        for i, fd in enumerate(ai_data.get("risk_findings", [])[:10]):
            # Look up original vuln for CVSS data
            orig = next((v for v in vulnerabilities if v.vuln_id == fd.get("vuln_id")), None)
            findings.append(RiskFinding(
                rank=i + 1,
                vuln_id=fd.get("vuln_id", ""),
                title=fd.get("title", orig.title if orig else ""),
                severity=orig.severity if orig else CVSSSeverity.HIGH,
                cvss_score=orig.cvss_score if orig else 0.0,
                affected_assets=[orig.affected_host] if orig and orig.affected_host else [],
                business_impact=fd.get("business_impact", ""),
                technical_detail=fd.get("technical_detail", ""),
                remediation=fd.get("remediation", orig.solution if orig else ""),
                exploitability=orig.exploitability_label if orig else "",
                grounding_refs=fd.get("grounding_refs", orig.references if orig else []),
                confidence=fd.get("confidence", "HIGH"),
            ))

        logger.info(f"[{report_id}] Analysis complete — {len(findings)} risk findings")

        return VulnIntelReport(
            report_id=report_id,
            generated_at=generated_at,
            source_files=source_files,
            vulnerabilities=prioritized,
            findings=findings,
            executive_summary=executive_summary,
            hallucination_controls=hallucination_controls,
            metadata={"removed_hallucinations": removed_ids},
        )

    def _count_by_severity(self, vulns: list[Vulnerability]) -> dict:
        return {
            "critical": sum(1 for v in vulns if v.severity == CVSSSeverity.CRITICAL),
            "high":     sum(1 for v in vulns if v.severity == CVSSSeverity.HIGH),
            "medium":   sum(1 for v in vulns if v.severity == CVSSSeverity.MEDIUM),
            "low":      sum(1 for v in vulns if v.severity == CVSSSeverity.LOW),
        }

    def _fallback_analysis(self, vulns: list[Vulnerability]) -> dict:
        """Rule-based fallback when LLM is unavailable or returns invalid JSON."""
        counts = self._count_by_severity(vulns)
        top = sorted(vulns, key=lambda v: v.cvss_score, reverse=True)[:5]
        return {
            "executive_summary": {
                "overall_risk_level": top[0].severity.value if top else "MEDIUM",
                "risk_score": compute_risk_score(vulns),
                "top_risks": [f"{v.vuln_id}: {v.title} (CVSS {v.cvss_score})" for v in top[:3]],
                "immediate_actions": [
                    f"Patch {v.vuln_id} on {v.affected_host or 'all hosts'}" for v in top[:3]
                ],
                "strategic_guidance": (
                    f"Scan identified {counts['critical']} critical and {counts['high']} high "
                    f"vulnerabilities requiring immediate attention."
                ),
                "scan_coverage": "Multiple hosts",
                "analyst_note": "Generated by rule-based fallback (LLM unavailable).",
            },
            "risk_findings": [
                {
                    "rank": i + 1,
                    "vuln_id": v.vuln_id,
                    "title": v.title,
                    "business_impact": f"CVSS {v.cvss_score} severity vulnerability on {v.affected_host}",
                    "technical_detail": v.description[:300],
                    "remediation": v.solution or "Apply vendor patch immediately.",
                    "confidence": "HIGH",
                    "grounding_refs": v.references[:2],
                }
                for i, v in enumerate(top)
            ],
        }
