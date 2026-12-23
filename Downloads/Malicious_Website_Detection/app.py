import os
import re
import socket
import sys
from typing import Dict, Optional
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

from features import (
    FEATURE_NAMES,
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
        # Reject non-HTTP schemes like javascript:alert(1) or mailto:a@b.com
        return None
    else:
        # Bare domain/URL (e.g. br-icloud.com.br or mp3raid.com/music/file.html)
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


def check_url_live(url: str) -> str:
    """
    Check if the target URL is reachable on the internet.
    Returns: 'reachable', 'not_found', or 'unknown'.
    """
    try:
        hostname = urlparse(url).hostname
    except Exception:
        return "unknown"

    if not hostname:
        return "not_found"

    # DNS check first
    try:
        socket.getaddrinfo(hostname, None)
    except OSError:
        # Distinguish genuine non-existent domain from offline sandbox/network
        return "not_found" if _has_internet_dns() else "unknown"

    if httpx is None:
        return "reachable"

    try:
        with httpx.Client(
            timeout=5,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; URLScanner/2.0)"},
        ) as client:
            resp = client.head(url)
            if resp.status_code in (404, 410):
                # Some servers reject HEAD with 404/405; verify with GET headers only
                with client.stream("GET", url) as get_resp:
                    if get_resp.status_code in (404, 410):
                        return "not_found"
                    return "reachable"
            return "reachable"
    except httpx.ConnectError:
        return "not_found" if _has_internet_dns() else "unknown"
    except httpx.TimeoutException:
        return "unknown"
    except Exception:
        return "unknown"


def _predict_with_model(url: str) -> Dict:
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
        # Fallback if an older sklearn estimator is loaded
        import pandas as pd

        host, path, query, _, _ = normalize_and_parse(url)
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


def _has_hard_risk_signal(num_vec) -> bool:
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

    # Step 2: Trusted domain whitelist (still checks non-empty paths for HTTP 404 when online)
    if is_trusted_domain(url):
        host, path, _, _, _ = normalize_and_parse(url)
        if path and httpx is not None and check_url_live(live_url) == "not_found":
            raise HTTPException(
                status_code=404,
                detail=f"The domain '{host}' is trusted, but this page does not exist (HTTP 404). Please check the URL for extra letters or numbers.",
            )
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
        }

    # Step 3: High-precision deterministic threat rules (runs before live check so taken-down phishing URLs still flag)
    rule_hit = detect_high_precision_threat(url)
    if rule_hit is not None:
        pred_cls = rule_hit["prediction"]
        probs = {cls: 0.01 for cls in ("benign", "phishing", "defacement", "malware")}
        probs["benign"] = 0.04
        probs[pred_cls] = 0.94
        return {
            "url": url,
            "prediction": pred_cls,
            "threat_score": 94.0,
            "is_safe": False,
            "class_probabilities": probs,
            "note": rule_hit["reason"],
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

    # High-confidence ML threats are returned immediately without failing on offline malicious hosts
    if prediction_label != "benign" and max_threat_prob >= 0.70:
        return {
            "url": url,
            "prediction": prediction_label,
            "threat_score": float(max(ml_out["probs"]) * 100),
            "class_probabilities": class_probs,
            "is_safe": False,
            "note": f"ML model detected high-confidence {prediction_label} patterns.",
        }

    # Step 5: Live reachability check & safe calibration
    live_status = check_url_live(live_url)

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

    # Reject non-existent benign-looking domains/pages when online (prevents typos/random suffixes showing SAFE)
    # Threat predictions still return so taken-down phishing/malware URLs always warn the user.
    if prediction_label == "benign" and live_status == "not_found":
        raise HTTPException(
            status_code=404,
            detail=f"The website '{url}' does not exist or is unreachable. Please check the URL for typos or extra characters.",
        )

    threat_score = float(max(ml_out["probs"]) * 100)
    is_safe = prediction_label == "benign"

    return {
        "url": url,
        "prediction": prediction_label,
        "threat_score": threat_score,
        "class_probabilities": class_probs,
        "is_safe": is_safe,
        "note": note,
    }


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
