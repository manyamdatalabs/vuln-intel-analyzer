"""
Parser Router — auto-detects scanner output format and routes to the correct parser.
Supports: .nessus (XML), .json, .csv
"""

from pathlib import Path
from models import Vulnerability
from parsers.nessus import NessusParser
from parsers.json_parser import JSONParser, CSVParser
from utils.logger import get_logger

logger = get_logger(__name__)

SUPPORTED_FORMATS = {".nessus": "Nessus XML", ".xml": "Nessus XML",
                     ".json": "JSON", ".csv": "CSV"}


def parse_scan_file(file_path: str | Path) -> list[Vulnerability]:
    """
    Auto-detect the scan file format and parse it into Vulnerability records.

    Args:
        file_path: Path to the scan output file.

    Returns:
        List of Vulnerability objects.

    Raises:
        ValueError: If the file format is not supported.
        FileNotFoundError: If the file does not exist.
    """
    path = Path(file_path)
    suffix = path.suffix.lower()

    if suffix not in SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported format '{suffix}'. "
            f"Supported: {', '.join(SUPPORTED_FORMATS.keys())}"
        )

    logger.info(f"Routing {path.name} → {SUPPORTED_FORMATS[suffix]} parser")

    if suffix in (".nessus", ".xml"):
        return NessusParser().parse(path)
    elif suffix == ".json":
        return JSONParser().parse(path)
    elif suffix == ".csv":
        return CSVParser().parse(path)


def parse_multiple(file_paths: list[str | Path]) -> list[Vulnerability]:
    """Parse multiple scan files and merge results, deduplicating by vuln_id + host."""
    all_vulns: list[Vulnerability] = []
    seen: set[str] = set()

    for fp in file_paths:
        try:
            vulns = parse_scan_file(fp)
            for v in vulns:
                key = f"{v.vuln_id}::{v.affected_host}"
                if key not in seen:
                    seen.add(key)
                    all_vulns.append(v)
        except Exception as exc:
            logger.error(f"Failed to parse {fp}: {exc}")

    logger.info(f"Total unique vulnerabilities after merge: {len(all_vulns)}")
    return all_vulns
