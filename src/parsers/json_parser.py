"""
JSON Vulnerability Parser

Ingests vulnerability data from a generic JSON format.
Supports output from custom scanners, SIEM exports, and aggregated feeds.

Expected JSON schema:
[
  {
    "id": "CVE-2024-1234",
    "title": "Remote Code Execution in OpenSSL",
    "description": "...",
    "cvss_score": 9.8,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "severity": "CRITICAL",          // optional — derived from score if absent
    "affected_host": "10.0.1.5",
    "affected_port": 443,
    "affected_component": "openssl",
    "solution": "Upgrade to OpenSSL 3.2.1",
    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"]
  }
]
"""

import csv
import json
from pathlib import Path
from typing import Any

from models import CVSSVector, CVSSSeverity, Vulnerability, severity_from_score
from utils.logger import get_logger

logger = get_logger(__name__)


def _parse_cvss_vector(vector_str: str) -> CVSSVector | None:
    if not vector_str or "CVSS" not in vector_str:
        return None
    try:
        parts = {}
        for seg in vector_str.split("/")[1:]:
            k, v = seg.split(":")
            parts[k] = v
        expand = {
            "N": "NETWORK", "A": "ADJACENT", "L": "LOCAL", "P": "PHYSICAL",
            "H": "HIGH", "L": "LOW", "C": "CHANGED", "U": "UNCHANGED",
            "R": "REQUIRED",
        }
        def e(val): return expand.get(val, val)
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
    except Exception:
        return None


class JSONParser:
    """Parses generic JSON vulnerability export files."""

    def parse(self, file_path: str | Path) -> list[Vulnerability]:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"JSON file not found: {path}")

        logger.info(f"Parsing JSON file: {path.name}")
        data: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))

        if isinstance(data, dict):
            # Handle wrapped formats: {"vulnerabilities": [...]}
            data = data.get("vulnerabilities", data.get("results", data.get("items", [])))

        vulns = []
        for i, item in enumerate(data):
            try:
                score  = float(item.get("cvss_score", item.get("cvss3_score", 0.0)))
                sev_str = item.get("severity", "").upper()
                try:
                    sev = CVSSSeverity(sev_str)
                except ValueError:
                    sev = severity_from_score(score)

                vulns.append(Vulnerability(
                    vuln_id=item.get("id", item.get("cve_id", f"JSON-{i+1:04d}")),
                    title=item.get("title", item.get("name", "Unknown")),
                    description=item.get("description", ""),
                    cvss_score=score,
                    severity=sev,
                    cvss_vector=_parse_cvss_vector(item.get("cvss_vector", "")),
                    affected_host=item.get("affected_host", item.get("host", "")),
                    affected_port=item.get("affected_port", item.get("port")),
                    affected_component=item.get("affected_component", item.get("component", "")),
                    solution=item.get("solution", item.get("remediation", "")),
                    references=item.get("references", []),
                    source_tool="json",
                    raw_data=item,
                ))
            except Exception as exc:
                logger.warning(f"Skipping malformed JSON record {i}: {exc}")

        logger.info(f"Parsed {len(vulns)} vulnerabilities from {path.name}")
        return vulns


class CSVParser:
    """
    Parses CSV vulnerability exports.

    Expected columns (case-insensitive):
    id/cve_id, title/name, description, cvss_score, severity,
    affected_host/host, affected_port/port, solution/remediation
    """

    FIELD_ALIASES = {
        "vuln_id":            ["id", "cve_id", "vuln_id", "vulnerability_id"],
        "title":              ["title", "name", "vulnerability_name"],
        "description":        ["description", "details", "summary"],
        "cvss_score":         ["cvss_score", "cvss3_score", "score", "cvss"],
        "severity":           ["severity", "risk", "risk_level"],
        "affected_host":      ["affected_host", "host", "ip", "hostname", "asset"],
        "affected_port":      ["affected_port", "port"],
        "affected_component": ["affected_component", "component", "service", "plugin"],
        "solution":           ["solution", "remediation", "fix", "recommendation"],
    }

    def _map_headers(self, headers: list[str]) -> dict[str, str]:
        """Map CSV column names to canonical field names."""
        lower_headers = {h.lower().strip(): h for h in headers}
        mapping = {}
        for field, aliases in self.FIELD_ALIASES.items():
            for alias in aliases:
                if alias in lower_headers:
                    mapping[field] = lower_headers[alias]
                    break
        return mapping

    def parse(self, file_path: str | Path) -> list[Vulnerability]:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"CSV file not found: {path}")

        logger.info(f"Parsing CSV file: {path.name}")
        vulns = []

        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            headers = reader.fieldnames or []
            col_map = self._map_headers(list(headers))

            def get(row, field, default=""):
                col = col_map.get(field)
                return row.get(col, default).strip() if col else default

            for i, row in enumerate(reader):
                try:
                    score = float(get(row, "cvss_score", "0") or 0)
                    sev_str = get(row, "severity", "").upper()
                    try:
                        sev = CVSSSeverity(sev_str)
                    except ValueError:
                        sev = severity_from_score(score)

                    port_str = get(row, "affected_port")
                    port = int(port_str) if port_str.isdigit() else None

                    vulns.append(Vulnerability(
                        vuln_id=get(row, "vuln_id") or f"CSV-{i+1:04d}",
                        title=get(row, "title", "Unknown"),
                        description=get(row, "description"),
                        cvss_score=score,
                        severity=sev,
                        affected_host=get(row, "affected_host"),
                        affected_port=port,
                        affected_component=get(row, "affected_component"),
                        solution=get(row, "solution"),
                        source_tool="csv",
                        raw_data=dict(row),
                    ))
                except Exception as exc:
                    logger.warning(f"Skipping malformed CSV row {i+1}: {exc}")

        logger.info(f"Parsed {len(vulns)} vulnerabilities from {path.name}")
        return vulns
