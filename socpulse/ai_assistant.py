#!/usr/bin/env python3
"""Dynamic AI Triage & Defensive Command Assistant for SOCPulse."""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional
import urllib.request


def _discover_ai() -> Optional[Dict[str, str]]:
    ollama = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
    try:
        with urllib.request.urlopen(f"{ollama}/api/tags", timeout=1.5) as r:
            d = json.loads(r.read().decode("utf-8", errors="replace"))
            models = [m.get("name") for m in (d.get("models") or []) if m.get("name")]
            if models:
                # Prefer fast non-reasoning models first so interactive SOC triage stays responsive.
                ordered = sorted(models, key=lambda n: ("-r1" in n.lower() or "thinking" in n.lower(), len(n)))
                return {"provider": "ollama", "endpoint": ollama, "model": ordered[0]}
    except Exception:
        pass
    for env_k, pid, ep, mod_env in (
        ("GROQ_API_KEY", "groq", "https://api.groq.com/openai/v1", "GROQ_MODEL"),
        ("OPENROUTER_API_KEY", "openrouter", "https://openrouter.ai/api/v1", "OPENROUTER_MODEL"),
        ("OPENAI_API_KEY", "openai", "https://api.openai.com/v1", "OPENAI_MODEL"),
    ):
        key = os.environ.get(env_k, "").strip()
        if key:
            return {"provider": pid, "endpoint": ep, "model": os.environ.get(mod_env, ""), "key": key}
    gem = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    if gem:
        return {"provider": "gemini", "endpoint": "https://generativelanguage.googleapis.com/v1beta", "model": os.environ.get("GEMINI_MODEL", "gemini-2.5-flash"), "key": gem}
    return None


def _deterministic_fallback(context: Dict[str, Any], note: str = "") -> Dict[str, Any]:
    inc_lines = "; ".join(f"[{i.get('severity')}] {i.get('title')}" for i in context.get("incidents", [])[:5]) or "None"
    iocs = " | ".join(context.get("iocs", {}).get("external_ips", [])[:5]) or "none"
    prefix = f"({note})\n" if note else ""
    return {
        "provider": "deterministic-fallback",
        "model": "socpulse-rules",
        "analysis": (
            f"{prefix}Analyzed {context['events']} events ({context['suppressed_noise']} benign suppressed), "
            f"{len(context['alerts'])} actionable alert(s), and {len(context['incidents'])} correlated incident(s).\n"
            f"Correlated Incidents: {inc_lines}\n"
            "Recommended triage & hunting commands:\n"
            "- Linux auth/journal: `journalctl -u ssh -n 200 --no-pager`\n"
            "- Active sockets: `ss -tunap | grep ESTAB`\n"
            f"- Splunk/IOC filter: `index=* ({iocs})`"
        ),
    }


def analyze_soc_triage_with_ai(summary: Dict[str, Any], question: str = "") -> Dict[str, Any]:
    """Explain verified SOCPulse alerts, correlated incidents, IOCs, and propose triage commands."""
    context = {
        "events": summary.get("events", 0),
        "suppressed_noise": summary.get("suppressed_benign_events", 0),
        "incidents": summary.get("incidents_detail", [])[:8],
        "alerts": summary.get("alerts_detail", [])[:15],
        "iocs": summary.get("iocs", {}),
    }
    prompt = (
        "You are SOCPulse AI Analyst. Analyze ONLY the verified telemetry below without inventing any IP, Event ID, or alert. "
        "Provide: (1) concise root-cause & MITRE ATT&CK chain analysis, (2) immediate containment steps, and (3) exact read-only host triage / Splunk SPL commands.\n\n"
        f"Question: {question or 'Analyze detected alerts and incidents.'}\n\n"
        f"Telemetry JSON:\n{json.dumps(context, indent=2)}"
    )
    target = _discover_ai()
    if not target:
        return _deterministic_fallback(context)
    try:
        if target["provider"] == "ollama":
            req = urllib.request.Request(
                f"{target['endpoint']}/api/generate",
                data=json.dumps({
                    "model": target["model"],
                    "prompt": prompt,
                    "stream": False,
                    "options": {"num_predict": 450, "temperature": 0.2},
                }).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=60) as r:
                d = json.loads(r.read().decode())
                txt = re.sub(r"<think>.*?</think>", "", d.get("response", ""), flags=re.DOTALL).strip()
                if txt:
                    return {"provider": "ollama", "model": target["model"], "analysis": txt}
        if target["provider"] == "gemini":
            req = urllib.request.Request(
                f"{target['endpoint']}/models/{target['model']}:generateContent",
                data=json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode(),
                headers={"Content-Type": "application/json", "X-goog-api-key": target["key"]},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30) as r:
                d = json.loads(r.read().decode())
                txt = d["candidates"][0]["content"]["parts"][0]["text"]
                return {"provider": "gemini", "model": target["model"], "analysis": txt.strip()}
        if target["provider"] in ("groq", "openrouter", "openai"):
            model_name = target["model"] or (
                "llama-3.3-70b-versatile" if target["provider"] == "groq"
                else "meta-llama/llama-3.3-70b-instruct:free" if target["provider"] == "openrouter"
                else "gpt-4o-mini"
            )
            req = urllib.request.Request(
                f"{target['endpoint']}/chat/completions",
                data=json.dumps({"model": model_name, "messages": [{"role": "user", "content": prompt}]}).encode(),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {target['key']}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30) as r:
                d = json.loads(r.read().decode())
                txt = d["choices"][0]["message"]["content"]
                return {"provider": target["provider"], "model": model_name, "analysis": txt.strip()}
    except Exception as exc:
        return _deterministic_fallback(context, note=f"LLM unavailable: {exc}")
    return _deterministic_fallback(context)
