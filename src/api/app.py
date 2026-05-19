"""FastAPI application for the AI Vulnerability Intelligence Analyzer."""

import json
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from analyzers.analyzer import VulnIntelAnalyzer
from parsers.router import parse_scan_file, SUPPORTED_FORMATS


def create_app() -> FastAPI:
    app = FastAPI(
        title="AI Vulnerability Intelligence Analyzer",
        description=(
            "Ingests vulnerability scan outputs and produces grounded, executive-ready "
            "risk summaries with hallucination controls and CVSS-aligned scoring."
        ),
        version="1.0.0",
    )
    app.add_middleware(CORSMiddleware, allow_origins=["*"],
                       allow_methods=["*"], allow_headers=["*"])

    @app.get("/health")
    async def health():
        return {"status": "ok", "version": "1.0.0",
                "supported_formats": list(SUPPORTED_FORMATS.keys())}

    @app.post("/api/v1/analyze/upload",
              summary="Upload a scan file and get an AI intelligence report")
    async def analyze_upload(file: UploadFile = File(...)):
        suffix = Path(file.filename).suffix.lower()
        if suffix not in SUPPORTED_FORMATS:
            raise HTTPException(400, f"Unsupported format '{suffix}'. "
                                     f"Supported: {', '.join(SUPPORTED_FORMATS)}")

        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
            tmp.write(await file.read())
            tmp_path = tmp.name

        try:
            vulns = parse_scan_file(tmp_path)
            report = VulnIntelAnalyzer().analyze(vulns, source_files=[file.filename])
            return report.to_dict()
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    @app.post("/api/v1/analyze/upload/html",
              response_class=HTMLResponse,
              summary="Upload scan file and get executive HTML report")
    async def analyze_html(file: UploadFile = File(...)):
        suffix = Path(file.filename).suffix.lower()
        if suffix not in SUPPORTED_FORMATS:
            raise HTTPException(400, f"Unsupported format '{suffix}'.")

        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
            tmp.write(await file.read())
            tmp_path = tmp.name

        try:
            vulns = parse_scan_file(tmp_path)
            report = VulnIntelAnalyzer().analyze(vulns, source_files=[file.filename])
            from reporters.reporters import ExecutiveHTMLReporter
            return ExecutiveHTMLReporter().render(report)
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    return app
