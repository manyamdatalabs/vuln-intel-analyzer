"""LLM Client — OpenAI wrapper with mock fallback for offline/test mode."""

import json
import os
from utils.logger import get_logger

logger = get_logger(__name__)

_MOCK_ANALYSIS = {
    "executive_summary": {
        "overall_risk_level": "CRITICAL",
        "risk_score": 78.5,
        "top_risks": [
            "Critical remote code execution vulnerability exposes production servers to full compromise",
            "Unauthenticated network-exploitable flaw allows data exfiltration without credentials",
            "High-severity SQL injection risk threatens customer data integrity and compliance posture",
        ],
        "immediate_actions": [
            "Isolate affected hosts from network pending emergency patching",
            "Apply vendor patches for all CRITICAL findings within 24 hours",
            "Rotate all credentials on affected systems immediately",
        ],
        "strategic_guidance": (
            "The scan reveals a critical attack surface requiring board-level attention. "
            "Immediate patching of network-exploitable vulnerabilities should be prioritized "
            "to prevent potential breach before the next business cycle."
        ),
        "scan_coverage": "Internal network — multiple hosts and services",
        "analyst_note": "Mock response — set OPENAI_API_KEY for live AI analysis.",
    },
    "risk_findings": [
        {
            "rank": 1,
            "vuln_id": "MOCK-CVE-001",
            "title": "Critical RCE — Mock Finding",
            "business_impact": "Full system compromise enabling data theft and ransomware deployment",
            "technical_detail": "Network-exploitable RCE requiring no authentication (CVSS 9.8)",
            "remediation": "Apply vendor patch immediately. Isolate host if patch unavailable.",
            "confidence": "HIGH",
            "grounding_refs": ["https://nvd.nist.gov/vuln/detail/CVE-2024-MOCK"],
        }
    ],
}


def llm_complete(
    system_prompt: str,
    user_prompt: str,
    model: str = "gpt-4o",
    max_tokens: int = 2048,
    temperature: float = 0.0,
) -> str:
    """
    Call the OpenAI Chat Completions API.
    Falls back to deterministic mock response when no API key is set.
    """
    api_key = os.getenv("OPENAI_API_KEY", "")

    if not api_key or api_key.startswith("sk-test"):
        logger.info("No API key — using mock LLM response.")
        return json.dumps(_MOCK_ANALYSIS)

    try:
        from openai import OpenAI
        client = OpenAI(api_key=api_key, timeout=60)
        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user",   "content": user_prompt},
            ],
            max_tokens=max_tokens,
            temperature=temperature,
            response_format={"type": "json_object"},
        )
        return response.choices[0].message.content.strip()
    except Exception as exc:
        logger.warning(f"LLM call failed: {exc}. Using mock fallback.")
        return json.dumps(_MOCK_ANALYSIS)
