from __future__ import annotations
import json
import os
from typing import Optional

from argus.core.models import ArgusConfig, Finding, ScanResult, Severity

SUPPORTED_PROVIDERS = ("anthropic", "openai", "groq")

ANALYSIS_PROMPT = """You are an expert penetration tester analyzing security scan findings.

Target: {target}

Findings (JSON):
{findings_json}

Your tasks:
1. Re-score each finding's severity if needed (critical/high/medium/low/info)
2. Detect attack chains — findings that combine into a bigger threat
3. Write specific, actionable remediation for each finding (not generic advice)
4. Write an executive summary (2-3 sentences, non-technical)
5. Give an overall risk score 0-100

Respond ONLY with valid JSON, no markdown, no explanation:
{{
  "executive_summary": "...",
  "risk_score": 75,
  "findings": [
    {{
      "title": "original title",
      "severity": "high",
      "remediation": "specific fix steps",
      "ai_note": "optional extra context"
    }}
  ],
  "attack_chains": [
    {{
      "title": "chain name",
      "severity": "critical",
      "description": "how these findings combine",
      "involved": ["finding title 1", "finding title 2"]
    }}
  ]
}}"""

def _get_api_key(provider: str, config: ArgusConfig) -> str:
    if config.ai_api_key:
        return config.ai_api_key
    env_map = {
        "anthropic": "ANTHROPIC_API_KEY",
        "openai":    "OPENAI_API_KEY",
        "groq":      "GROQ_API_KEY",
    }
    key = os.environ.get(env_map.get(provider, ""), "")
    if not key:
        raise ValueError(
            f"No API key for {provider}. "
            f"Set --ai-key or export {env_map[provider]}=your_key"
        )
    return key

async def _call_anthropic(prompt: str, api_key: str) -> str:
    import httpx
    async with httpx.AsyncClient() as client:
        r = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": "claude-3-5-sonnet-20241022",
                "max_tokens": 4096,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=60,
        )
        r.raise_for_status()
        return r.json()["content"][0]["text"]

async def _call_openai(prompt: str, api_key: str, model: str = "gpt-4o") -> str:
    import httpx
    async with httpx.AsyncClient() as client:
        r = await client.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": 4096,
                "messages": [{"role": "user", "content": prompt}],
                "response_format": {"type": "json_object"},
            },
            timeout=60,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

async def _call_groq(prompt: str, api_key: str, model: str = "llama-3.3-70b-versatile") -> str:
    import httpx
    async with httpx.AsyncClient() as client:
        r = await client.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": 4096,
                "messages": [{"role": "user", "content": prompt}],
                "response_format": {"type": "json_object"},
            },
            timeout=60,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

async def _call_llm(prompt: str, config: ArgusConfig) -> str:
    provider = config.ai_provider.lower()
    api_key  = _get_api_key(provider, config)

    if provider == "anthropic":
        return await _call_anthropic(prompt, api_key)
    elif provider == "openai":
        model = config.ai_model or "gpt-4o"
        return await _call_openai(prompt, api_key, model)
    elif provider == "groq":
        model = config.ai_model or "llama-3.3-70b-versatile"
        return await _call_groq(prompt, api_key, model)
    else:
        raise ValueError(f"Unknown provider: {provider}. Use: anthropic, openai, groq")

def _parse_llm_response(raw: str) -> Optional[dict]:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        text = "\n".join(lines[1:-1] if lines[-1] == "```" else lines[1:])
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None

def _apply_analysis(result: ScanResult, analysis: dict) -> None:
    result.metadata["ai_analysis"] = {
        "executive_summary": analysis.get("executive_summary", ""),
        "risk_score":        analysis.get("risk_score", 0),
        "provider":          "ai",
    }

    llm_findings = {f["title"]: f for f in analysis.get("findings", [])}

    for finding in result.findings:
        if finding.title in llm_findings:
            lf = llm_findings[finding.title]
            try:
                finding.severity = Severity(lf["severity"])
            except (ValueError, KeyError):
                pass
            if lf.get("remediation"):
                finding.remediation = lf["remediation"]
            if lf.get("ai_note"):
                finding.description += f"\n\nAI note: {lf['ai_note']}"

    for chain in analysis.get("attack_chains", []):
        try:
            sev = Severity(chain.get("severity", "high"))
        except ValueError:
            sev = Severity.HIGH
        result.add_finding(Finding(
            title=f"[Attack Chain] {chain['title']}",
            severity=sev,
            description=chain.get("description", ""),
            evidence="Involves: " + ", ".join(chain.get("involved", [])),
            remediation="Address all involved findings to break the chain.",
            module="ai_analyzer",
        ))

async def run(config: ArgusConfig, result: ScanResult) -> ScanResult:
    if not result.findings:
        return result

    non_info = [f for f in result.findings if f.severity != Severity.INFO]
    if not non_info:
        return result

    findings_json = json.dumps(
        [f.to_dict() for f in result.findings],
        indent=2
    )
    prompt = ANALYSIS_PROMPT.format(
        target=result.target,
        findings_json=findings_json,
    )

    try:
        raw = await _call_llm(prompt, config)
        analysis = _parse_llm_response(raw)
        if analysis:
            _apply_analysis(result, analysis)
    except Exception as e:
        result.metadata["ai_analysis"] = {"error": str(e)}

    return result
