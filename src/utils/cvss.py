"""
CVSS Utility Functions — NIST-aligned scoring and prioritization.
"""

from models import CVSSSeverity, Vulnerability

# NIST NVD severity weights for composite risk score
SEVERITY_WEIGHTS = {
    CVSSSeverity.CRITICAL: 10.0,
    CVSSSeverity.HIGH:      6.0,
    CVSSSeverity.MEDIUM:    3.0,
    CVSSSeverity.LOW:       1.0,
    CVSSSeverity.NONE:      0.0,
}

# Exploitability bonus when network-reachable and no auth required
EXPLOITABILITY_BONUS = 1.5


def compute_risk_score(vulns: list[Vulnerability]) -> float:
    """
    Compute a composite 0–100 risk score from a list of vulnerabilities.

    Weights:
      - CVSS severity band weight × count
      - Bonus for network-exploitable, no-auth vulnerabilities
    """
    if not vulns:
        return 0.0

    total = 0.0
    for v in vulns:
        weight = SEVERITY_WEIGHTS.get(v.severity, 0.0)
        if v.cvss_vector and v.cvss_vector.is_network_exploitable and v.cvss_vector.requires_no_auth:
            weight *= EXPLOITABILITY_BONUS
        total += weight

    # Normalize to 0–100 (assumes ~20 critical vulns = score of 100)
    normalized = min((total / (20 * SEVERITY_WEIGHTS[CVSSSeverity.CRITICAL] * EXPLOITABILITY_BONUS)) * 100, 100.0)
    return round(normalized, 1)


def prioritize_vulnerabilities(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """
    Sort vulnerabilities by a priority score combining:
      1. CVSS base score (primary)
      2. Network exploitability (secondary)
      3. No authentication required (tertiary)
    """
    def priority_key(v: Vulnerability) -> tuple:
        exploit_bonus = 0
        if v.cvss_vector:
            if v.cvss_vector.is_network_exploitable:
                exploit_bonus += 2
            if v.cvss_vector.requires_no_auth:
                exploit_bonus += 1
        return (-v.cvss_score, -exploit_bonus, v.vuln_id)

    return sorted(vulns, key=priority_key)


def cvss_score_to_timeline(cvss_score: float) -> str:
    """Map CVSS score to recommended remediation timeline."""
    if cvss_score >= 9.0: return "Immediate (within 24 hours)"
    if cvss_score >= 7.0: return "Urgent (within 7 days)"
    if cvss_score >= 4.0: return "Standard (within 30 days)"
    return "Scheduled (next maintenance window)"


def format_cvss_for_report(v: Vulnerability) -> str:
    """Format CVSS information for inclusion in reports."""
    parts = [f"CVSS {v.cvss_score} ({v.severity.value})"]
    if v.cvss_vector:
        parts.append(v.exploitability_label)
        if v.cvss_vector.raw_vector:
            parts.append(v.cvss_vector.raw_vector)
    return " | ".join(parts)
