"""
AI Vulnerability Intelligence Analyzer — CLI Entry Point
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from analyzers.analyzer import VulnIntelAnalyzer
from parsers.router import parse_scan_file, parse_multiple, SUPPORTED_FORMATS
from reporters.reporters import MarkdownReporter, ExecutiveHTMLReporter
from utils.logger import get_logger

logger = get_logger(__name__)


def main():
    parser = argparse.ArgumentParser(
        description="AI Vulnerability Intelligence Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Supported input formats: {', '.join(SUPPORTED_FORMATS.keys())}

Examples:
  python src/main.py analyze scan.nessus --format html --output report.html
  python src/main.py analyze scan.json scan2.csv --format markdown
  python src/main.py serve --port 8080
        """,
    )
    sub = parser.add_subparsers(dest="command")

    # analyze
    ap = sub.add_parser("analyze", help="Analyze scan file(s) and produce intelligence report")
    ap.add_argument("files", nargs="+", help="Scan output files (.nessus, .json, .csv)")
    ap.add_argument("--output", "-o", default="report", help="Output file base name (no extension)")
    ap.add_argument("--format", "-f", choices=["json", "markdown", "html"], default="json")

    # serve
    sp = sub.add_parser("serve", help="Start REST API server")
    sp.add_argument("--host", default="0.0.0.0")
    sp.add_argument("--port", type=int, default=8080)
    sp.add_argument("--reload", action="store_true")

    args = parser.parse_args()

    if args.command == "analyze":
        logger.info(f"Parsing {len(args.files)} file(s)...")
        vulns = parse_multiple(args.files)

        if not vulns:
            print("No vulnerabilities found in input files.")
            sys.exit(0)

        print(f"✅ Parsed {len(vulns)} vulnerabilities. Running AI analysis...")
        report = VulnIntelAnalyzer().analyze(vulns, source_files=args.files)

        es = report.executive_summary
        print(f"\n📊 Risk Score: {es.risk_score}/100 ({es.overall_risk_level.value})")
        print(f"   Critical: {es.critical_count} | High: {es.high_count} | "
              f"Medium: {es.medium_count} | Low: {es.low_count}")
        print(f"   Findings: {len(report.findings)} risk findings generated\n")

        if args.format == "json":
            out_path = f"{args.output}.json"
            Path(out_path).write_text(json.dumps(report.to_dict(), indent=2))
        elif args.format == "markdown":
            out_path = f"{args.output}.md"
            Path(out_path).write_text(MarkdownReporter().render(report))
        elif args.format == "html":
            out_path = f"{args.output}.html"
            Path(out_path).write_text(ExecutiveHTMLReporter().render(report))

        print(f"📄 Report saved to {out_path}")

    elif args.command == "serve":
        import uvicorn
        from api.app import create_app
        uvicorn.run(create_app, host=args.host, port=args.port,
                    reload=args.reload, factory=True)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
