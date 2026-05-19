"""
Nessus .nessus XML Parser

Parses Nessus scan export files (.nessus format, which is XML).
Extracts vulnerability records with CVSS scores, plugin metadata,
affected hosts/ports, and remediation guidance.
"""

import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from models import CVSSVector, CVSSSeverity, Vulnerability, severity_from_score
from utils.logger import get_logger

logger = get_logger(__name__)

# Nessus severity integer → CVSS band mapping
NESSUS_SEV_MAP = {
    4: CVSSSeverity.CRITICAL,
    3: CVSSSeverity.HIGH,
    2: CVSSSeverity.MEDIUM,
    1: CVSSSeverity.LOW,
    0: CVSSSeverity.NONE,
}


def _parse_cvss_vector(vector_str: str) -> CVSSVector | None:
    """Parse a CVSS v3 vector string into a CVSSVector object."""
    if not vector_str or "CVSS:3" not in vector_str:
        return None
    try:
        parts = {}
        segments = vector_str.split("/")
        for seg in segments[1:]:  # skip CVSS:3.x prefix
            k, v = seg.split(":")
            parts[k] = v

        expand = {
            "N": "NETWORK", "A": "ADJACENT", "L": "LOCAL", "P": "PHYSICAL",
            "H": "HIGH", "M": "MEDIUM", "Lo": "LOW", "C": "CHANGED",
            "U": "UNCHANGED", "R": "REQUIRED", "No": "NONE",
        }

        def e(val):
            return expand.get(val, val)

        return CVSSVector(
            attack_vector=e(parts.get("AV", "N")),
            attack_complexity=e(parts.get("AC", "L")),
            privileges_required=e(parts.get("PR", "N")),
            user_interaction=e(parts.get("UI", "N")),
            scope=e(parts.get("S", "U")),
            confidentiality=e(parts.get("C", "N")),
            integrity=e(parts.get("I", "N")),
            availability=e(parts.get("A", "N")),
            raw_vector=vector_str,
        )
    except Exception as exc:
        logger.warning(f"Could not parse CVSS vector '{vector_str}': {exc}")
        return None


class NessusParser:
    """
    Parses .nessus XML export files into Vulnerability records.

    Supports both single-host and multi-host scan exports.
    Skips informational (severity=0) items by default.
    """

    def __init__(self, skip_info: bool = True):
        self.skip_info = skip_info

    def parse(self, file_path: str | Path) -> list[Vulnerability]:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Nessus file not found: {path}")

        logger.info(f"Parsing Nessus file: {path.name}")
        tree = ET.parse(path)
        root = tree.getroot()

        vulns: list[Vulnerability] = []

        for report_host in root.iter("ReportHost"):
            hostname = report_host.get("name", "unknown")

            # Extract host properties
            host_ip = ""
            for prop in report_host.iter("tag"):
                if prop.get("name") == "host-ip":
                    host_ip = prop.text or ""

            host_label = host_ip or hostname

            for item in report_host.iter("ReportItem"):
                severity_int = int(item.get("severity", "0"))
                if self.skip_info and severity_int == 0:
                    continue

                plugin_id   = item.get("pluginID", "")
                plugin_name = item.get("pluginName", "Unknown")
                port        = int(item.get("port", "0")) or None
                protocol    = item.get("protocol", "")
                svc_name    = item.get("svc_name", "")

                description = (item.findtext("description") or "").strip()
                solution    = (item.findtext("solution")    or "").strip()
                synopsis    = (item.findtext("synopsis")    or "").strip()

                # CVSS
                cvss3_score  = float(item.findtext("cvss3_base_score")  or
                                     item.findtext("cvss_base_score")   or 0.0)
                cvss3_vector = item.findtext("cvss3_vector") or item.findtext("cvss_vector") or ""

                # CVE references
                cve_ids = [cve.text for cve in item.iter("cve") if cve.text]
                refs = [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cve_ids]

                # Severity
                if cvss3_score > 0:
                    sev = severity_from_score(cvss3_score)
                else:
                    sev = NESSUS_SEV_MAP.get(severity_int, CVSSSeverity.LOW)
                    cvss3_score = {
                        CVSSSeverity.CRITICAL: 9.5,
                        CVSSSeverity.HIGH:     7.5,
                        CVSSSeverity.MEDIUM:   5.0,
                        CVSSSeverity.LOW:      2.0,
                    }.get(sev, 0.0)

                vuln_id = cve_ids[0] if cve_ids else f"NESSUS-{plugin_id}"

                vulns.append(Vulnerability(
                    vuln_id=vuln_id,
                    title=plugin_name,
                    description=description or synopsis,
                    cvss_score=cvss3_score,
                    severity=sev,
                    cvss_vector=_parse_cvss_vector(cvss3_vector),
                    affected_host=host_label,
                    affected_port=port,
                    affected_component=f"{svc_name}/{protocol}" if svc_name else protocol,
                    plugin_id=plugin_id,
                    solution=solution,
                    references=refs,
                    source_tool="nessus",
                    raw_data={"plugin_id": plugin_id, "hostname": hostname},
                ))

        logger.info(f"Parsed {len(vulns)} vulnerabilities from {path.name}")
        return vulns
