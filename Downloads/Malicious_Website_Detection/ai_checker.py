"""Online open threat-intelligence, RDAP, TLS, and optional AI URL checkers.

Built-in FREE, NO-KEY, UNLIMITED online checks (always active when online):
  - OpenPhish public feed (active real-time phishing URLs, 15KB, cached 15 min)
  - RDAP (official IANA registration data: domain age, registrar, expiry)
  - Live TLS/SSL certificate inspection (stdlib ssl/socket: issuer, validity, expiry)

Optional API-key providers (configured via environment variables, never hardcoded):
  - GEMINI_API_KEY                 (Google Gemini AI analysis; optional GEMINI_MODEL)
  - GOOGLE_SAFE_BROWSING_API_KEY   (Google Safe Browsing Lookup API v4)
  - VIRUSTOTAL_API_KEY             (VirusTotal v3 URL report lookup)
"""

import base64
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from features import COMMON_2PART_TLDS, normalize_and_parse

try:
    import httpx
except ImportError:
    httpx = None

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
_ALLOWED_PREDICTIONS = {"benign", "phishing", "malware", "defacement"}

_OPENPHISH_FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
_OPENPHISH_TTL = 900.0  # 15 minutes
_RDAP_TTL = 1800.0      # 30 minutes

_cache_lock = threading.Lock()
_openphish_cache: Dict[str, Any] = {"ts": 0.0, "urls": set(), "hosts": set()}
_rdap_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}


def get_configured_providers() -> List[str]:
    """Return active online checker names (built-in no-key checks + configured API-key checks)."""
    providers: List[str] = ["openphish", "rdap", "tls_ssl"]
    if os.environ.get("GEMINI_API_KEY", "").strip():
        providers.append("gemini")
    if os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip():
        providers.append("google_safe_browsing")
    if os.environ.get("VIRUSTOTAL_API_KEY", "").strip():
        providers.append("virustotal")
    return providers


def _get_registered_domain(host: str) -> str:
    host_l = (host or "").strip().lower().rstrip(".")
    if host_l.startswith("www."):
        host_l = host_l[4:]
    try:
        ipaddress.ip_address(host_l)
        return ""
    except ValueError:
        pass
    labels = [x for x in host_l.split(".") if x]
    if len(labels) < 2:
        return ""
    if len(labels) >= 3 and f"{labels[-2]}.{labels[-1]}" in COMMON_2PART_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_public_host(hostname: str) -> bool:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip_obj = ipaddress.ip_address(info[4][0])
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return False
        except ValueError:
            return False
    return True


def _load_openphish_feed(timeout: float = 3.0) -> Tuple[Set[str], Set[str]]:
    """Fetch and cache OpenPhish's free 15KB community phishing feed in memory."""
    if httpx is None:
        return set(), set()
    now = time.time()
    with _cache_lock:
        if _openphish_cache["urls"] and (now - _openphish_cache["ts"]) < _OPENPHISH_TTL:
            return _openphish_cache["urls"], _openphish_cache["hosts"]

    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(_OPENPHISH_FEED_URL, headers={"User-Agent": "URLThreatScanner/2.0"})
            if resp.status_code != 200:
                return set(), set()
            lines = [l.strip().lower() for l in resp.text.splitlines() if l.strip().startswith("http")]
    except Exception:
        return set(), set()

    url_set: Set[str] = set()
    host_set: Set[str] = set()
    for line in lines:
        url_set.add(line.rstrip("/"))
        h = (urlparse(line).hostname or "").lower()
        if h.startswith("www."):
            h = h[4:]
        if h:
            host_set.add(h)

    with _cache_lock:
        _openphish_cache["ts"] = now
        _openphish_cache["urls"] = url_set
        _openphish_cache["hosts"] = host_set
    return url_set, host_set


def check_openphish(url: str) -> Dict[str, Any]:
    """Check URL/host against OpenPhish's free, no-key real-time phishing feed."""
    url_set, host_set = _load_openphish_feed()
    if not url_set:
        return {
            "provider": "openphish",
            "status": "error",
            "summary": "OpenPhish live feed currently unreachable.",
        }

    host, path, query, _, _ = normalize_and_parse(url)
    norm_url = url.strip().lower().rstrip("/")
    if norm_url in url_set or host in host_set:
        return {
            "provider": "openphish",
            "status": "ok",
            "prediction": "phishing",
            "is_safe": False,
            "confidence": 0.98,
            "summary": f"ACTIVE THREAT: Listed in OpenPhish live phishing feed ({len(url_set)} active URLs checked).",
        }
    return {
        "provider": "openphish",
        "status": "ok",
        "prediction": "benign",
        "is_safe": True,
        "confidence": 0.70,
        "summary": f"Not listed in OpenPhish live phishing feed ({len(url_set)} active URLs checked).",
    }


def _parse_iso_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def check_rdap(url: str, timeout: float = 3.5) -> Dict[str, Any]:
    """Query free, official IANA RDAP for domain age, registrar, and registration status."""
    if httpx is None:
        return {"provider": "rdap", "status": "error", "summary": "RDAP client unavailable."}

    host, _, _, _, _ = normalize_and_parse(url)
    reg_domain = _get_registered_domain(host)
    if not reg_domain:
        return {
            "provider": "rdap",
            "status": "skipped",
            "summary": "RDAP lookup skipped (IP address or invalid domain).",
        }

    now_ts = time.time()
    with _cache_lock:
        cached = _rdap_cache.get(reg_domain)
        if cached and (now_ts - cached[0]) < _RDAP_TTL:
            return cached[1]

    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(
                f"https://rdap.org/domain/{reg_domain}",
                headers={"User-Agent": "URLThreatScanner/2.0", "Accept": "application/rdap+json, application/json"},
            )
            if resp.status_code == 404:
                result = {
                    "provider": "rdap",
                    "status": "ok",
                    "prediction": None,
                    "is_safe": None,
                    "confidence": 0.0,
                    "domain": reg_domain,
                    "summary": f"No RDAP registration record found for '{reg_domain}'.",
                }
                with _cache_lock:
                    _rdap_cache[reg_domain] = (now_ts, result)
                return result
            if resp.status_code != 200:
                return {
                    "provider": "rdap",
                    "status": "error",
                    "summary": f"RDAP returned HTTP {resp.status_code} for '{reg_domain}'.",
                }
            data = resp.json()
    except Exception:
        return {
            "provider": "rdap",
            "status": "error",
            "summary": f"RDAP lookup timed out or unavailable for '{reg_domain}'.",
        }

    events = {str(e.get("eventAction", "")).lower(): e.get("eventDate") for e in (data.get("events") or [])}
    reg_dt = _parse_iso_datetime(events.get("registration"))
    exp_dt = _parse_iso_datetime(events.get("expiration"))

    registrar = ""
    for ent in (data.get("entities") or []):
        if "registrar" in (ent.get("roles") or []):
            vc = ent.get("vcardArray") or []
            if len(vc) > 1:
                for item in vc[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3]).strip()
                        break
            if registrar:
                break

    age_days: Optional[int] = None
    if reg_dt:
        age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)

    parts = [f"Domain '{reg_domain}'"]
    if reg_dt and age_days is not None:
        if age_days >= 365:
            parts.append(f"registered {reg_dt.strftime('%Y-%m-%d')} ({age_days // 365}y old)")
        else:
            parts.append(f"registered {reg_dt.strftime('%Y-%m-%d')} ({age_days} days old)")
    if registrar:
        parts.append(f"via {registrar}")
    if exp_dt:
        parts.append(f"(expires {exp_dt.strftime('%Y-%m-%d')})")
    summary = " ".join(parts) + "."

    # Newly registered domains (< 30 days) carry elevated phishing/scam risk
    prediction: Optional[str] = "benign"
    is_safe: Optional[bool] = True
    confidence = 0.65
    if age_days is not None and age_days < 30:
        prediction = "phishing"
        is_safe = False
        confidence = 0.72
        summary = f"WARNING - Newly registered domain: {summary}"
    elif age_days is not None and age_days >= 730:
        confidence = 0.80

    result = {
        "provider": "rdap",
        "status": "ok",
        "prediction": prediction,
        "is_safe": is_safe,
        "confidence": confidence,
        "domain": reg_domain,
        "age_days": age_days,
        "registrar": registrar,
        "registered_date": reg_dt.strftime("%Y-%m-%d") if reg_dt else None,
        "expiration_date": exp_dt.strftime("%Y-%m-%d") if exp_dt else None,
        "summary": summary,
    }
    with _cache_lock:
        _rdap_cache[reg_domain] = (now_ts, result)
    return result


def check_tls_certificate(url: str, timeout: float = 3.5) -> Dict[str, Any]:
    """Inspect a live HTTPS host's TLS/SSL certificate using Python stdlib (no API key)."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return {"provider": "tls_ssl", "status": "skipped", "summary": "TLS check skipped (no hostname)."}

    if not _is_public_host(hostname):
        return {
            "provider": "tls_ssl",
            "status": "skipped",
            "summary": "TLS check skipped (private or unreachable host).",
        }

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        return {
            "provider": "tls_ssl",
            "status": "ok",
            "prediction": "phishing",
            "is_safe": False,
            "confidence": 0.65,
            "summary": f"Invalid/untrusted TLS certificate ({exc.verify_message or 'verification failed'}).",
        }
    except Exception:
        return {
            "provider": "tls_ssl",
            "status": "skipped",
            "summary": "No HTTPS/TLS certificate available on port 443.",
        }

    issuer_map = dict(x[0] for x in cert.get("issuer", ())) if cert.get("issuer") else {}
    issuer = issuer_map.get("organizationName") or issuer_map.get("commonName") or "Unknown CA"
    not_after = cert.get("notAfter")
    days_left: Optional[int] = None
    exp_str = ""
    if not_after:
        try:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
            exp_str = exp_dt.strftime("%Y-%m-%d")
        except ValueError:
            exp_str = not_after

    summary = f"Valid TLS certificate issued by {issuer}"
    if exp_str and days_left is not None:
        summary += f" (expires {exp_str}, {days_left} days left)."
    else:
        summary += "."

    return {
        "provider": "tls_ssl",
        "status": "ok",
        "prediction": "benign",
        "is_safe": True,
        "confidence": 0.65,
        "issuer": issuer,
        "expires": exp_str,
        "days_left": days_left,
        "summary": summary,
    }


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
    timeout: float = 4.5,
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
    """Run built-in free no-key online checks plus any configured API-key providers."""
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    gsb_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()

    tasks = [
        ("openphish", lambda: check_openphish(url)),
        ("rdap", lambda: check_rdap(url)),
        ("tls_ssl", lambda: check_tls_certificate(url)),
    ]
    if gsb_key:
        tasks.append(("google_safe_browsing", lambda: check_google_safe_browsing(url, gsb_key)))
    if vt_key:
        tasks.append(("virustotal", lambda: check_virustotal(url, vt_key)))
    if gemini_key:
        tasks.append(("gemini", lambda: check_gemini_ai(url, page_info, gemini_key)))

    checks: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futures = [(name, pool.submit(fn)) for name, fn in tasks]
        for _, fut in futures:
            try:
                res = fut.result(timeout=5.0)
                if res:
                    checks.append(res)
            except Exception:
                continue

    ok_checks = [c for c in checks if c.get("status") == "ok" and c.get("prediction")]
    providers_used = [c["provider"] for c in checks if c.get("status") == "ok"]

    if not ok_checks:
        return {
            "enabled": True,
            "providers_used": [],
            "verdict": None,
            "is_safe": None,
            "confidence": 0.0,
            "site_type": "",
            "summary": "Live external checks are temporarily unreachable (offline or timed out).",
            "checks": checks,
        }

    # Priority: confirmed threat-feed hits (OpenPhish / Safe Browsing / VirusTotal) > Gemini > RDAP/TLS
    threat_checks = [c for c in ok_checks if c.get("is_safe") is False]
    high_priority = {"openphish", "google_safe_browsing", "virustotal"}
    if threat_checks:
        primary = max(
            threat_checks,
            key=lambda c: (
                2 if c["provider"] in high_priority else (1 if c["provider"] == "gemini" else 0),
                float(c.get("confidence", 0.0)),
            ),
        )
    else:
        gemini_ok = [c for c in ok_checks if c["provider"] == "gemini"]
        rdap_ok = [c for c in ok_checks if c["provider"] == "rdap"]
        primary = gemini_ok[0] if gemini_ok else (rdap_ok[0] if rdap_ok else ok_checks[0])

    # Build a crisp combined summary line from the active checks
    summary_parts = [c["summary"] for c in ok_checks if c.get("summary")]
    combined_summary = primary.get("summary", "") or (" | ".join(summary_parts[:2]))
    site_type = next((c.get("site_type", "") for c in ok_checks if c.get("site_type")), "")

    return {
        "enabled": True,
        "providers_used": providers_used,
        "verdict": primary.get("prediction"),
        "is_safe": primary.get("is_safe"),
        "confidence": float(primary.get("confidence", 0.0)),
        "site_type": site_type,
        "summary": combined_summary,
        "checks": checks,
    }
