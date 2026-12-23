"""Optional online AI and threat-intelligence URL checkers.

All providers are configured via environment variables (never hardcoded):
  - GEMINI_API_KEY                 (Google Gemini AI analysis; optional GEMINI_MODEL)
  - GOOGLE_SAFE_BROWSING_API_KEY   (Google Safe Browsing Lookup API v4)
  - VIRUSTOTAL_API_KEY             (VirusTotal v3 URL report lookup)
"""

import base64
import json
import os
from typing import Any, Dict, List, Optional

try:
    import httpx
except ImportError:
    httpx = None

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
_ALLOWED_PREDICTIONS = {"benign", "phishing", "malware", "defacement"}


def get_configured_providers() -> List[str]:
    """Return names of external check providers that have API keys configured."""
    providers: List[str] = []
    if os.environ.get("GEMINI_API_KEY", "").strip():
        providers.append("gemini")
    if os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip():
        providers.append("google_safe_browsing")
    if os.environ.get("VIRUSTOTAL_API_KEY", "").strip():
        providers.append("virustotal")
    return providers


def _parse_json_object(raw_text: str) -> Optional[Dict[str, Any]]:
    text = (raw_text or "").strip()
    if not text:
        return None
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(text[start : end + 1])
                return parsed if isinstance(parsed, dict) else None
            except Exception:
                return None
    return None


def check_google_safe_browsing(url: str, api_key: str, timeout: float = 4.0) -> Optional[Dict[str, Any]]:
    """Query Google Safe Browsing API v4 for known phishing/malware threats."""
    if httpx is None or not api_key:
        return None
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "malicious-website-detection", "clientVersion": "2.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return {
                    "provider": "google_safe_browsing",
                    "status": "error",
                    "summary": f"Safe Browsing API returned HTTP {resp.status_code}.",
                }
            data = resp.json()
    except Exception as exc:
        return {
            "provider": "google_safe_browsing",
            "status": "error",
            "summary": f"Safe Browsing lookup failed: {type(exc).__name__}.",
        }

    matches = data.get("matches") or []
    if not matches:
        return {
            "provider": "google_safe_browsing",
            "status": "ok",
            "prediction": "benign",
            "is_safe": True,
            "confidence": 0.85,
            "threat_types": [],
            "summary": "No known threats reported by Google Safe Browsing.",
        }

    threat_types = sorted({str(m.get("threatType", "UNKNOWN")) for m in matches})
    prediction = "phishing" if "SOCIAL_ENGINEERING" in threat_types else "malware"
    return {
        "provider": "google_safe_browsing",
        "status": "ok",
        "prediction": prediction,
        "is_safe": False,
        "confidence": 0.98,
        "threat_types": threat_types,
        "summary": f"Flagged by Google Safe Browsing ({', '.join(threat_types)}).",
    }


def check_virustotal(url: str, api_key: str, timeout: float = 4.0) -> Optional[Dict[str, Any]]:
    """Lookup an existing URL report on VirusTotal API v3."""
    if httpx is None or not api_key:
        return None
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(endpoint, headers={"x-apikey": api_key})
            if resp.status_code == 404:
                return {
                    "provider": "virustotal",
                    "status": "ok",
                    "prediction": None,
                    "is_safe": None,
                    "confidence": 0.0,
                    "summary": "No existing VirusTotal report found for this URL.",
                }
            if resp.status_code != 200:
                return {
                    "provider": "virustotal",
                    "status": "error",
                    "summary": f"VirusTotal API returned HTTP {resp.status_code}.",
                }
            data = resp.json()
    except Exception as exc:
        return {
            "provider": "virustotal",
            "status": "error",
            "summary": f"VirusTotal lookup failed: {type(exc).__name__}.",
        }

    stats = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    total = malicious + suspicious + harmless + int(stats.get("undetected", 0))

    if malicious >= 2 or (malicious >= 1 and suspicious >= 2):
        return {
            "provider": "virustotal",
            "status": "ok",
            "prediction": "malware",
            "is_safe": False,
            "confidence": min(0.99, 0.70 + 0.05 * malicious),
            "stats": stats,
            "summary": f"Flagged by {malicious}/{max(total, 1)} VirusTotal engines ({suspicious} suspicious).",
        }
    if malicious == 1 or suspicious >= 2:
        return {
            "provider": "virustotal",
            "status": "ok",
            "prediction": "phishing",
            "is_safe": False,
            "confidence": 0.65,
            "stats": stats,
            "summary": f"Marked suspicious/malicious by {malicious} malicious and {suspicious} suspicious VirusTotal engines.",
        }
    return {
        "provider": "virustotal",
        "status": "ok",
        "prediction": "benign",
        "is_safe": True,
        "confidence": 0.80,
        "stats": stats,
        "summary": f"Clean across VirusTotal report ({malicious} malicious, {harmless} harmless out of {max(total, 1)} engines).",
    }


def check_gemini_ai(
    url: str,
    page_info: Optional[Dict[str, Any]],
    api_key: str,
    timeout: float = 5.0,
) -> Optional[Dict[str, Any]]:
    """Ask Google Gemini to analyze a URL and its live metadata as an independent second opinion."""
    if httpx is None or not api_key:
        return None
    model = os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    meta_lines: List[str] = []
    if page_info:
        if page_info.get("live_status"):
            meta_lines.append(f"Reachability: {page_info['live_status']}")
        if page_info.get("status_code") is not None:
            meta_lines.append(f"HTTP Status: {page_info['status_code']}")
        if page_info.get("final_url") and page_info.get("final_url") != url:
            meta_lines.append(f"Final Redirect URL: {page_info['final_url']}")
        if page_info.get("title"):
            meta_lines.append(f"Page Title: {page_info['title']}")
        if page_info.get("description"):
            meta_lines.append(f"Meta Description: {page_info['description']}")

    meta_block = "\n".join(meta_lines) if meta_lines else "No live page metadata available."
    prompt = (
        "You are a cybersecurity URL threat analyst. Independently evaluate whether the following "
        "website is safe or risky (phishing, malware/trojan/cracked-software/piracy downloads, "
        "defacement, or scam). Note that cracked-game, warez, keygen, and pirated software download "
        "sites should be classified as 'malware' with is_safe=false due to high malware/clone risk.\n\n"
        f"URL: {url}\n{meta_block}\n\n"
        "Respond ONLY with a valid JSON object with these exact keys:\n"
        '{"prediction": "benign|phishing|malware|defacement", '
        '"is_safe": true or false, '
        '"confidence": number between 0 and 1, '
        '"site_type": "short 3-8 word description of what the site is", '
        '"summary": "1-2 plain English sentences explaining why it is safe or risky", '
        '"signals": ["short point 1", "short point 2"]}'
    )

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
            "maxOutputTokens": 350,
        },
    }
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(endpoint, params={"key": api_key}, json=payload)
            if resp.status_code != 200:
                return {
                    "provider": "gemini",
                    "status": "error",
                    "summary": f"Gemini API returned HTTP {resp.status_code}.",
                }
            data = resp.json()
    except Exception as exc:
        return {
            "provider": "gemini",
            "status": "error",
            "summary": f"Gemini AI check failed: {type(exc).__name__}.",
        }

    try:
        candidates = data.get("candidates") or []
        parts = ((candidates[0].get("content") or {}).get("parts")) or []
        text = "".join(str(p.get("text", "")) for p in parts)
        parsed = _parse_json_object(text)
    except Exception:
        parsed = None

    if not parsed:
        return {
            "provider": "gemini",
            "status": "error",
            "summary": "Gemini AI returned an unparseable response.",
        }

    pred = str(parsed.get("prediction", "benign")).strip().lower()
    if pred not in _ALLOWED_PREDICTIONS:
        pred = "benign" if parsed.get("is_safe") else "malware"
    is_safe = bool(parsed.get("is_safe", pred == "benign"))
    if pred != "benign":
        is_safe = False

    try:
        confidence = max(0.0, min(1.0, float(parsed.get("confidence", 0.5))))
    except (TypeError, ValueError):
        confidence = 0.5

    raw_signals = parsed.get("signals")
    signals = (
        [str(s).strip()[:160] for s in raw_signals if str(s).strip()][:5]
        if isinstance(raw_signals, list)
        else []
    )
    site_type = str(parsed.get("site_type", "")).strip()[:120]
    summary = str(parsed.get("summary", "")).strip()[:320] or f"Gemini AI classified this URL as {pred}."

    return {
        "provider": "gemini",
        "model": model,
        "status": "ok",
        "prediction": pred,
        "is_safe": is_safe,
        "confidence": confidence,
        "site_type": site_type,
        "summary": summary,
        "signals": signals,
    }


def run_online_ai_checks(url: str, page_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run all configured online AI / threat-intelligence providers and aggregate results."""
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    gsb_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()

    if not (gemini_key or gsb_key or vt_key):
        return {
            "enabled": False,
            "providers_used": [],
            "verdict": None,
            "is_safe": None,
            "confidence": 0.0,
            "site_type": "",
            "summary": (
                "Online AI check is not configured. Set GEMINI_API_KEY, "
                "GOOGLE_SAFE_BROWSING_API_KEY, or VIRUSTOTAL_API_KEY in environment variables."
            ),
            "checks": [],
        }

    checks: List[Dict[str, Any]] = []
    if gsb_key:
        res = check_google_safe_browsing(url, gsb_key)
        if res:
            checks.append(res)
    if vt_key:
        res = check_virustotal(url, vt_key)
        if res:
            checks.append(res)
    if gemini_key:
        res = check_gemini_ai(url, page_info, gemini_key)
        if res:
            checks.append(res)

    ok_checks = [c for c in checks if c.get("status") == "ok" and c.get("prediction")]
    providers_used = [c["provider"] for c in checks if c.get("status") == "ok"]

    if not ok_checks:
        err_summary = checks[0].get("summary", "External checks unavailable.") if checks else "External checks unavailable."
        return {
            "enabled": True,
            "providers_used": [],
            "verdict": None,
            "is_safe": None,
            "confidence": 0.0,
            "site_type": "",
            "summary": err_summary,
            "checks": checks,
        }

    # Priority: threat-intel hits (Safe Browsing / VirusTotal) > Gemini threat > benign consensus
    threat_checks = [c for c in ok_checks if c.get("is_safe") is False]
    if threat_checks:
        primary = max(
            threat_checks,
            key=lambda c: (
                1 if c["provider"] in ("google_safe_browsing", "virustotal") else 0,
                float(c.get("confidence", 0.0)),
            ),
        )
    else:
        gemini_ok = [c for c in ok_checks if c["provider"] == "gemini"]
        primary = gemini_ok[0] if gemini_ok else max(ok_checks, key=lambda c: float(c.get("confidence", 0.0)))

    site_type = next((c.get("site_type", "") for c in ok_checks if c.get("site_type")), "")
    return {
        "enabled": True,
        "providers_used": providers_used,
        "verdict": primary.get("prediction"),
        "is_safe": primary.get("is_safe"),
        "confidence": float(primary.get("confidence", 0.0)),
        "site_type": site_type,
        "summary": primary.get("summary", ""),
        "checks": checks,
    }
