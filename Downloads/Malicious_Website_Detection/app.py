import html
import ipaddress
import os
import re
import socket
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import joblib
import numpy as np
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from ai_checker import get_configured_providers, run_online_ai_checks
from features import (
    FEATURE_NAMES,
    SUSPICIOUS_TLDS,
    TRUSTED_TLDS,
    describe_domain,
    describe_website,
    detect_high_precision_threat,
    extract_features,
    is_trusted_domain,
    is_valid_tld,
    normalize_and_parse,
)

try:
    import httpx
except ImportError:
    httpx = None

FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")
MODEL_PATH = os.path.join(BASE_DIR, "model.pkl")
ENCODER_PATH = os.path.join(BASE_DIR, "label_encoder.pkl")

app = FastAPI(title="Malicious Website Detection API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if os.path.exists(MODEL_PATH) and os.path.exists(ENCODER_PATH):
    model_bundle = joblib.load(MODEL_PATH)
    label_encoder = joblib.load(ENCODER_PATH)
else:
    model_bundle = None
    label_encoder = None

_FEATURE_INDEX = {name: i for i, name in enumerate(FEATURE_NAMES)}
_VALID_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_ANY_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_BARE_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_DOMAIN_OR_IP_RE = re.compile(
    r"^(?:"
    r"(?:\d{1,3}\.){3}\d{1,3}"  # IPv4
    r"|localhost"
    r"|(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}"  # Domain
    r")$"
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_DESC_RE = re.compile(
    r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']'
    r'|<meta[^>]+content=["\'](.*?)["\'][^>]+name=["\']description["\']',
    re.IGNORECASE | re.DOTALL,
)
_OG_DESC_RE = re.compile(
    r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\'](.*?)["\']'
    r'|<meta[^>]+content=["\'](.*?)["\'][^>]+property=["\']og:description["\']',
    re.IGNORECASE | re.DOTALL,
)
_OG_SITE_RE = re.compile(
    r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\'](.*?)["\']'
    r'|<meta[^>]+content=["\'](.*?)["\'][^>]+property=["\']og:site_name["\']',
    re.IGNORECASE | re.DOTALL,
)
_WHITESPACE_RE = re.compile(r"\s+")

_CONTENT_PIRACY_PHRASES = (
    "free cracked", "cracked games", "crack download", "free repack",
    "repacks", "fitgirl repack", "dodi repack", "keygen", "warez",
    "nulled script", "mod apk", "full version crack", "serial key",
    "pre-installed games", "free steam games",
)
_CONTENT_PHISH_PHRASES = (
    "verify your account", "account suspended", "account has been locked",
    "confirm your password", "update your payment", "unusual login activity",
    "validate your identity", "urgent security alert",
)


class URLRequest(BaseModel):
    url: str


def _extract_invalid_tld(url: str) -> Optional[str]:
    """Return the invalid TLD string if a URL fails real-TLD validation, else None."""
    try:
        candidate = url if _ANY_SCHEME_RE.match(url) else f"http://{url}"
        hostname = (urlparse(candidate).hostname or "").lower().rstrip(".")
        if hostname and not is_valid_tld(hostname) and "." in hostname:
            return "." + hostname.rsplit(".", 1)[-1]
    except Exception:
        return None
    return None


def normalize_input_url(raw_url: str) -> Optional[str]:
    """Validate and normalize user-entered URLs (supports optional scheme for domain.tld URLs)."""
    url = raw_url.strip().strip("'\"")
    if not url or any(ch.isspace() for ch in url):
        return None
    if _ANY_SCHEME_RE.match(url):
        if not _VALID_SCHEME_RE.match(url):
            return None
        candidate = url
    elif _BARE_SCHEME_RE.match(url):
        return None
    else:
        if "." not in url:
            return None
        candidate = "http://" + url

    try:
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return None
        hostname = parsed.hostname
        if not hostname:
            return None
        if _DOMAIN_OR_IP_RE.match(hostname):
            if hostname.count(".") == 3 and all(p.isdigit() for p in hostname.split(".")):
                if not all(0 <= int(p) <= 255 for p in hostname.split(".")):
                    return None
            if not is_valid_tld(hostname):
                return None
            return url
        return None
    except Exception:
        return None


def is_valid_url(url: str) -> bool:
    """Validate that input is a properly formatted URL."""
    return normalize_input_url(url) is not None


def _has_internet_dns() -> bool:
    """Check whether DNS resolution works in the current runtime environment."""
    try:
        socket.getaddrinfo("cloudflare.com", None)
        return True
    except OSError:
        return False


def _is_public_resolved_host(hostname: str) -> Optional[bool]:
    """
    Resolve hostname and check that all resolved IPs are globally routable (SSRF guard).
    Returns True if public, False if private/loopback/reserved, None on DNS failure.
    """
    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError:
        return None
    if not infos:
        return None
    for info in infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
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


def _clean_html_text(raw: str, max_len: int) -> str:
    text = html.unescape(raw or "")
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return text[:max_len]


def _scan_page_text_signals(title: str, description: str) -> Optional[Dict[str, str]]:
    """Inspect fetched <title> and <meta description> for obvious piracy or phishing cues."""
    combined = f"{title} {description}".lower()
    if not combined.strip():
        return None
    piracy_hits = [p for p in _CONTENT_PIRACY_PHRASES if p in combined]
    if piracy_hits:
        return {
            "prediction": "malware",
            "reason": f"Live page metadata indicates cracked software / game piracy content ('{piracy_hits[0]}').",
        }
    phish_hits = [p for p in _CONTENT_PHISH_PHRASES if p in combined]
    if phish_hits:
        return {
            "prediction": "phishing",
            "reason": f"Live page metadata contains credential-theft language ('{phish_hits[0]}').",
        }
    return None


def inspect_live_site(url: str, fetch_metadata: bool = True) -> Dict[str, Any]:
    """
    Safely check DNS/HTTP reachability and optionally read up to 32KB of HTML metadata.
    Never downloads large binaries and blocks private/loopback IPs (SSRF protection).
    """
    info: Dict[str, Any] = {
        "live_status": "unknown",
        "status_code": None,
        "final_url": None,
        "redirected_domain": False,
        "title": "",
        "description": "",
        "content_hit": None,
    }
    try:
        parsed_in = urlparse(url)
        hostname = (parsed_in.hostname or "").lower()
    except Exception:
        return info

    if not hostname:
        info["live_status"] = "not_found"
        return info

    is_public = _is_public_resolved_host(hostname)
    if is_public is None:
        info["live_status"] = "not_found" if _has_internet_dns() else "unknown"
        return info
    if not is_public:
        # Never issue outbound HTTP requests to private/loopback/metadata IPs
        info["live_status"] = "unknown"
        return info

    if httpx is None:
        info["live_status"] = "reachable"
        return info

    try:
        with httpx.Client(
            timeout=4.0,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; URLThreatScanner/2.0)"},
        ) as client:
            with client.stream("GET", url) as resp:
                info["status_code"] = int(resp.status_code)
                final_url = str(resp.url)
                info["final_url"] = final_url
                final_host = (urlparse(final_url).hostname or "").lower()
                orig_norm = hostname[4:] if hostname.startswith("www.") else hostname
                final_norm = final_host[4:] if final_host.startswith("www.") else final_host
                if orig_norm and final_norm and orig_norm != final_norm:
                    info["redirected_domain"] = True

                if resp.status_code in (404, 410):
                    info["live_status"] = "not_found"
                    return info

                info["live_status"] = "reachable"
                if fetch_metadata and resp.status_code < 400:
                    ctype = resp.headers.get("content-type", "").lower()
                    if "text/html" in ctype:
                        chunks: List[bytes] = []
                        total = 0
                        for chunk in resp.iter_bytes():
                            chunks.append(chunk)
                            total += len(chunk)
                            if total >= 32768:
                                break
                        body = b"".join(chunks).decode(resp.encoding or "utf-8", errors="ignore")
                        t_match = _TITLE_RE.search(body)
                        if t_match:
                            info["title"] = _clean_html_text(t_match.group(1), 160)
                        d_match = _META_DESC_RE.search(body)
                        if d_match:
                            raw_desc = d_match.group(1) or d_match.group(2) or ""
                            info["description"] = _clean_html_text(raw_desc, 260)
                        if not info["description"]:
                            og_d = _OG_DESC_RE.search(body)
                            if og_d:
                                raw_og_d = og_d.group(1) or og_d.group(2) or ""
                                info["description"] = _clean_html_text(raw_og_d, 260)
                        og_s = _OG_SITE_RE.search(body)
                        if og_s:
                            raw_og_s = og_s.group(1) or og_s.group(2) or ""
                            info["site_name"] = _clean_html_text(raw_og_s, 100)
                        info["content_hit"] = _scan_page_text_signals(info["title"], info["description"])
    except httpx.ConnectError:
        info["live_status"] = "not_found" if _has_internet_dns() else "unknown"
    except httpx.TimeoutException:
        info["live_status"] = "unknown"
    except Exception:
        info["live_status"] = "unknown"

    return info


def check_url_live(url: str) -> str:
    """Lightweight reachability wrapper returning 'reachable', 'not_found', or 'unknown'."""
    return inspect_live_site(url, fetch_metadata=False)["live_status"]


def _predict_with_model(url: str) -> Dict[str, Any]:
    """Run the hybrid TF-IDF + HistGradientBoosting ensemble."""
    tok_text, num_vec = extract_features(url)

    if isinstance(model_bundle, dict) and model_bundle.get("version") == 2:
        vec = model_bundle["vectorizer"]
        text_clf = model_bundle["text_clf"]
        num_clf = model_bundle["num_clf"]
        w_txt, w_num = model_bundle.get("weights", (0.40, 0.60))

        x_txt = vec.transform([tok_text])
        x_num = np.array([num_vec], dtype=np.float32)

        p_txt = text_clf.predict_proba(x_txt)[0]
        p_num = num_clf.predict_proba(x_num)[0]
        probs = w_txt * p_txt + w_num * p_num
    else:
        import pandas as pd

        legacy_df = pd.DataFrame([{
            "url_length": len(url),
            "num_dots": url.count("."),
            "num_hyphens": url.count("-"),
            "num_slashes": url.count("/"),
            "num_at_symbols": url.count("@"),
            "num_question_marks": url.count("?"),
            "num_equals_signs": url.count("="),
            "has_http": 1 if "http://" in url else 0,
            "has_https": 1 if "https://" in url else 0,
            "digit_count": sum(c.isdigit() for c in url),
        }])
        probs = model_bundle.predict_proba(legacy_df)[0]

    classes = list(label_encoder.classes_)
    class_probs = {cls: float(prob) for cls, prob in zip(classes, probs)}
    top_idx = int(np.argmax(probs))
    prediction_label = classes[top_idx]

    return {
        "prediction": prediction_label,
        "probs": probs,
        "class_probs": class_probs,
        "num_vec": num_vec,
    }


def _has_hard_risk_signal(num_vec: List[float]) -> bool:
    """Check whether structural features indicate explicit risk signals."""
    risk_cols = (
        "has_at_in_authority",
        "is_ip",
        "is_suspicious_tld",
        "brand_in_subdomain",
        "brand_spoof_domain",
        "phish_words_in_host",
        "high_risk_phish_in_pq",
        "is_piracy_domain",
        "piracy_in_host",
        "has_malware_ext",
        "has_cms_exploit_path",
        "has_punycode",
    )
    return any(num_vec[_FEATURE_INDEX[col]] > 0 for col in risk_cols)


def _public_site_info(
    info: Dict[str, Any],
    url: str = "",
    prediction_label: str = "benign",
    ai_result: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    dom_info = describe_domain(url) if url else {"domain": "", "registered_domain": "", "domain_type": ""}
    about_site = describe_website(url, prediction_label, info, ai_result) if url else ""
    return {
        "live_status": info.get("live_status", "unknown"),
        "status_code": info.get("status_code"),
        "final_url": info.get("final_url"),
        "redirected_domain": bool(info.get("redirected_domain", False)),
        "title": info.get("title", ""),
        "description": info.get("description", ""),
        "site_name": info.get("site_name", ""),
        "domain": dom_info["domain"],
        "registered_domain": dom_info["registered_domain"],
        "domain_type": dom_info["domain_type"],
        "about_site": about_site,
    }


def build_analysis_details(
    url: str,
    num_vec: List[float],
    prediction_label: str,
    rule_hit: Optional[Dict[str, str]],
    live_info: Dict[str, Any],
    ai_result: Dict[str, Any],
    trusted: bool = False,
) -> List[str]:
    """Generate concise, human-readable inspection details for every scanned URL."""
    details: List[str] = []
    host, path, query, _, _ = normalize_and_parse(url)
    is_https = url.lower().startswith("https://")
    has_scheme = bool(_VALID_SCHEME_RE.match(url))

    if trusted:
        details.append(f"Domain '{host}' is on the verified trusted-domains list.")
    if has_scheme:
        details.append(
            "Uses HTTPS encryption." if is_https else "Uses unencrypted HTTP (no TLS/HTTPS)."
        )

    tld_last = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld_last in TRUSTED_TLDS:
        details.append(f"Uses a restricted official domain extension (.{tld_last}).")
    elif tld_last in SUSPICIOUS_TLDS:
        details.append(f"Uses a high-abuse / cheap domain extension (.{tld_last}).")
    elif tld_last:
        details.append(f"Domain extension (.{tld_last}) is a valid ICANN TLD.")

    if rule_hit:
        details.append(f"Rule trigger: {rule_hit['reason']}")

    def f(name: str) -> float:
        return num_vec[_FEATURE_INDEX[name]]

    sub_count = int(f("subdomain_count"))
    if sub_count >= 2:
        details.append(f"Multiple subdomains detected ({sub_count} levels).")
    if f("is_ip") > 0:
        details.append("Host is a raw IP address instead of a domain name.")
    if f("has_at_in_authority") > 0:
        details.append("Contains '@' in the authority section (possible redirect trick).")
    if f("has_punycode") > 0:
        details.append("Uses punycode (xn--) internationalized domain encoding.")
    if f("brand_in_subdomain") > 0 or f("brand_spoof_domain") > 0:
        details.append("Well-known brand name appears in an unusual domain or subdomain position.")
    if f("is_piracy_domain") > 0 or f("piracy_in_host") > 0 or f("piracy_in_pq") > 0:
        details.append("Cracked software / game repack / piracy keywords or domain detected.")
    if f("phish_words_in_host") > 0 or f("high_risk_phish_in_pq") > 0:
        details.append("Phishing/account-verification keywords detected in URL.")
    if f("has_malware_ext") > 0:
        details.append("URL points to an executable or installable file extension.")
    if f("has_cms_exploit_path") > 0:
        details.append("URL matches common CMS exploit/defacement path patterns.")
    if f("has_long_hex") > 0:
        details.append("Contains a long hexadecimal token in the path or query.")
    if f("host_entropy") >= 3.7:
        details.append(f"High hostname randomness/entropy ({f('host_entropy'):.2f}).")

    if live_info.get("title"):
        details.append(f"Page title: {live_info['title']}")
    if live_info.get("status_code") is not None:
        details.append(f"Live HTTP status: {live_info['status_code']}.")
    if live_info.get("redirected_domain") and live_info.get("final_url"):
        details.append(f"Redirects to a different domain: {live_info['final_url']}")
    if live_info.get("content_hit"):
        details.append(live_info["content_hit"]["reason"])

    if not rule_hit and not trusted and not live_info.get("content_hit"):
        details.append(
            f"URL length: {int(f('full_len'))} chars | Path: {path or '/'} | "
            f"Query params: {int(f('query_param_count'))}."
        )
        if prediction_label == "benign":
            details.append("No high-risk phishing, malware, piracy, or defacement indicators found.")

    return details


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "model_loaded": bool(model_bundle and label_encoder),
        "ai_providers": get_configured_providers(),
    }


@app.post("/api/predict")
def predict_url(request: URLRequest):
    if not model_bundle or not label_encoder:
        raise HTTPException(status_code=500, detail="Model not loaded.")

    raw_input = request.url.strip().strip("'\"")
    url = normalize_input_url(raw_input)

    # Step 1: Validate URL format and real domain extension (TLD)
    if not url:
        bad_tld = _extract_invalid_tld(raw_input)
        if bad_tld:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid domain extension '{bad_tld}'. Please check the URL for typos or extra letters.",
            )
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid URL (e.g., https://google.com or example.com/path)",
        )

    live_url = url if _VALID_SCHEME_RE.match(url) else f"http://{url}"
    _, num_vec = extract_features(url)

    # Step 2: Trusted domain check (checks non-empty paths for HTTP 404 & gathers live page title)
    if is_trusted_domain(url):
        host, path, _, _, _ = normalize_and_parse(url)
        live_info = (
            inspect_live_site(live_url, fetch_metadata=True)
            if (path and httpx is not None)
            else inspect_live_site(live_url, fetch_metadata=False) if httpx is not None
            else {"live_status": "unknown", "status_code": None, "final_url": None, "redirected_domain": False, "title": "", "description": "", "content_hit": None}
        )
        # Allow unit-test overrides of check_url_live to reflect in live_status
        override_status = check_url_live(live_url) if check_url_live is not _DEFAULT_CHECK_URL_LIVE else None
        if override_status is not None:
            live_info["live_status"] = override_status

        if path and httpx is not None and live_info["live_status"] == "not_found":
            raise HTTPException(
                status_code=404,
                detail=f"The domain '{host}' is trusted, but this page does not exist (HTTP 404). Please check the URL for extra letters or numbers.",
            )
        ai_result = run_online_ai_checks(live_url, live_info)
        details = build_analysis_details(url, num_vec, "benign", None, live_info, ai_result, trusted=True)
        return {
            "url": url,
            "prediction": "benign",
            "threat_score": 0.0,
            "is_safe": True,
            "class_probabilities": {
                "benign": 1.0,
                "phishing": 0.0,
                "defacement": 0.0,
                "malware": 0.0,
            },
            "note": "Verified trusted domain.",
            "analysis_details": details,
            "site_info": _public_site_info(live_info, url, "benign", ai_result),
            "ai_check": ai_result,
        }

    # Step 3: High-precision deterministic threat rules (runs before live check so taken-down sites still flag)
    rule_hit = detect_high_precision_threat(url)
    if rule_hit is not None:
        pred_cls = rule_hit["prediction"]
        probs = {cls: 0.01 for cls in ("benign", "phishing", "defacement", "malware")}
        probs["benign"] = 0.04
        probs[pred_cls] = 0.94
        empty_live = {
            "live_status": "unknown", "status_code": None, "final_url": None,
            "redirected_domain": False, "title": "", "description": "", "content_hit": None,
        }
        ai_result = run_online_ai_checks(live_url, empty_live)
        details = build_analysis_details(url, num_vec, pred_cls, rule_hit, empty_live, ai_result)
        return {
            "url": url,
            "prediction": pred_cls,
            "threat_score": 94.0,
            "is_safe": False,
            "class_probabilities": probs,
            "note": rule_hit["reason"],
            "analysis_details": details,
            "site_info": _public_site_info(empty_live, url, pred_cls, ai_result),
            "ai_check": ai_result,
        }

    # Step 4: Hybrid ML Ensemble prediction
    try:
        ml_out = _predict_with_model(url)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

    prediction_label = ml_out["prediction"]
    class_probs = ml_out["class_probs"]
    num_vec = ml_out["num_vec"]
    benign_prob = class_probs.get("benign", 0.0)
    max_threat_prob = max(
        (p for cls, p in class_probs.items() if cls != "benign"), default=0.0
    )

    # High-confidence ML threats return immediately without failing on offline malicious hosts
    if prediction_label != "benign" and max_threat_prob >= 0.70:
        empty_live = {
            "live_status": "unknown", "status_code": None, "final_url": None,
            "redirected_domain": False, "title": "", "description": "", "content_hit": None,
        }
        ai_result = run_online_ai_checks(live_url, empty_live)
        details = build_analysis_details(url, num_vec, prediction_label, None, empty_live, ai_result)
        return {
            "url": url,
            "prediction": prediction_label,
            "threat_score": float(max(ml_out["probs"]) * 100),
            "class_probabilities": class_probs,
            "is_safe": False,
            "note": f"ML model detected high-confidence {prediction_label} patterns.",
            "analysis_details": details,
            "site_info": _public_site_info(empty_live, url, prediction_label, ai_result),
            "ai_check": ai_result,
        }

    # Step 5: Safe live reachability, HTML metadata check, online AI check & calibration
    live_info = inspect_live_site(live_url, fetch_metadata=True)
    if check_url_live is not _DEFAULT_CHECK_URL_LIVE:
        live_info["live_status"] = check_url_live(live_url)
    live_status = live_info["live_status"]

    if live_status == "reachable":
        note = "Live site verified."
    elif live_status == "not_found":
        note = "Domain unreachable or offline; classified from URL structure."
    else:
        note = "ML classification complete."

    if prediction_label != "benign":
        has_risk = _has_hard_risk_signal(num_vec)
        has_script_ext = num_vec[_FEATURE_INDEX["has_script_ext"]] > 0
        is_https = url.lower().startswith("https://")

        if (
            prediction_label == "defacement"
            and is_https
            and not has_risk
            and not has_script_ext
            and benign_prob >= 0.38
            and class_probs.get("defacement", 0.0) < 0.65
        ):
            prediction_label = "benign"
            note = "No script or CMS defacement indicators detected."
        elif (
            live_status == "reachable"
            and not has_risk
            and benign_prob >= 0.35
            and max_threat_prob < 0.55
        ):
            prediction_label = "benign"
            note = "Live site verified; no high-risk malicious indicators detected."

    # Catch unknown piracy/phishing sites via live page <title>/<meta description>
    content_hit = live_info.get("content_hit")
    if content_hit and prediction_label == "benign":
        prediction_label = content_hit["prediction"]
        class_probs = {cls: 0.02 for cls in ("benign", "phishing", "defacement", "malware")}
        class_probs["benign"] = 0.08
        class_probs[prediction_label] = 0.88
        ml_out["probs"] = np.array([class_probs.get(c, 0.0) for c in label_encoder.classes_])
        note = content_hit["reason"]

    # Reject non-existent benign-looking domains/pages when online
    if prediction_label == "benign" and live_status == "not_found":
        raise HTTPException(
            status_code=404,
            detail=f"The website '{url}' does not exist or is unreachable. Please check the URL for typos or extra characters.",
        )

    # Independent online open threat-intel / RDAP / TLS / optional AI check
    ai_result = run_online_ai_checks(live_url, live_info)
    if ai_result.get("enabled") and ai_result.get("verdict") and ai_result.get("is_safe") is False:
        threat_intel_hit = any(
            c.get("status") == "ok"
            and c.get("is_safe") is False
            and c.get("provider") in ("openphish", "google_safe_browsing", "virustotal")
            for c in ai_result.get("checks", [])
        )
        if threat_intel_hit or float(ai_result.get("confidence", 0.0)) >= 0.75:
            ai_pred = str(ai_result["verdict"])
            ai_conf = max(0.75, min(0.99, float(ai_result.get("confidence", 0.85))))
            rem = (1.0 - ai_conf) / 3.0
            class_probs = {cls: rem for cls in ("benign", "phishing", "defacement", "malware")}
            class_probs[ai_pred] = ai_conf
            ml_out["probs"] = np.array([class_probs.get(c, 0.0) for c in label_encoder.classes_])
            prediction_label = ai_pred
            note = ai_result.get("summary") or f"Online threat check flagged this URL as {ai_pred}."

    threat_score = float(max(ml_out["probs"]) * 100)
    is_safe = prediction_label == "benign"
    details = build_analysis_details(url, num_vec, prediction_label, content_hit, live_info, ai_result)

    return {
        "url": url,
        "prediction": prediction_label,
        "threat_score": threat_score,
        "class_probabilities": class_probs,
        "is_safe": is_safe,
        "note": note,
        "analysis_details": details,
        "site_info": _public_site_info(live_info, url, prediction_label, ai_result),
        "ai_check": ai_result,
    }


_DEFAULT_CHECK_URL_LIVE = check_url_live


@app.get("/")
def serve_index():
    index_path = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return {"status": "ok", "message": "Malicious Website Detection API is running."}


@app.get("/style.css")
def serve_css():
    css_path = os.path.join(FRONTEND_DIR, "style.css")
    if os.path.exists(css_path):
        return FileResponse(css_path, media_type="text/css")
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/script.js")
def serve_js():
    js_path = os.path.join(FRONTEND_DIR, "script.js")
    if os.path.exists(js_path):
        return FileResponse(js_path, media_type="application/javascript")
    raise HTTPException(status_code=404, detail="Not found")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=True)
