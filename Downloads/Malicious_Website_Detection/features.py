"""Shared URL normalization, feature extraction, and deterministic threat/trust rules."""

import math
import re
from collections import Counter
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

# Pre-compiled regexes for fast extraction across 640k+ URLs
_RE_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_RE_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_RE_HEX16 = re.compile(r"[0-9a-f]{16,}")
_RE_TOKEN = re.compile(r"[a-z0-9]{2,}")
_RE_SPLIT_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_RE_SCRIPT_ANY = re.compile(r"\.(?:php|asp|aspx|jsp|cgi)(?:[/?&#]|$)")
_RE_ALNUM_TRANS = re.compile(r"[a-z]\d|\d[a-z]")

COMMON_2PART_TLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "ac.in", "gov.in", "nic.in",
    "co.za", "com.au", "net.au", "org.au", "com.br", "co.jp", "ne.jp", "or.jp",
    "com.cn", "com.mx", "com.tr", "co.nz", "co.kr", "com.sg", "com.hk", "com.tw",
    "edu.au", "gov.au", "org.in", "net.in", "firm.in", "gen.in", "ind.in",
})

SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "pw", "top", "click", "loan", "buzz",
    "work", "icu", "cfd", "sbs", "rest", "surf", "cam", "monster", "quest",
})

TRUSTED_TLDS = frozenset({
    "gov", "edu", "mil", "ac.uk", "gov.uk", "ac.in", "gov.in", "nic.in", "edu.au", "gov.au",
})

BRAND_KEYWORDS = frozenset({
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "onedrive",
    "google", "gmail", "amazon", "facebook", "instagram", "whatsapp", "netflix",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays",
    "hdfc", "icici", "sbi", "paytm", "phonepe", "ebay", "dropbox", "adobe",
    "dhl", "fedex", "usps", "ups", "linkedin", "coinbase", "binance", "metamask",
    "steam", "roblox", "telegram", "yahoo", "aol",
})

# High-risk phishing terms rarely seen as standalone tokens in benign URLs
HIGH_RISK_PHISH_WORDS = frozenset({
    "webscr", "cmd", "verify", "verification", "confirm", "suspend", "suspended",
    "unlock", "credential", "passwd", "reactivate", "unusual", "validate",
    "validation", "banking", "wallet", "alert", "recover", "recovery",
})

# Common authentication/navigation terms that also appear on normal websites
AUTH_NAV_WORDS = frozenset({
    "login", "signin", "sign-in", "log-in", "account", "password", "auth",
    "authenticate", "update", "secure", "security", "billing", "invoice", "support",
})

ALL_PHISH_WORDS = HIGH_RISK_PHISH_WORDS | AUTH_NAV_WORDS

MALWARE_EXTS = (
    ".exe", ".apk", ".scr", ".bat", ".cmd", ".dll", ".msi",
    ".vbs", ".ps1", ".jar", ".bin", ".sh", ".elf",
)
ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".tar", ".gz", ".iso")
SCRIPT_EXTS = (".php", ".asp", ".aspx", ".jsp", ".cgi")
CMS_EXPLOIT_PATHS = (
    "wp-content", "wp-includes", "wp-admin", "administrator/",
    "cgi-bin", "components/com_",
)

# Verified official domains (subdomains allowed only for first-party domains,
# NOT user-hosted platforms like *.vercel.app / *.netlify.app / *.herokuapp.com).
TRUSTED_DOMAINS = frozenset({
    # Search, productivity, cloud, AI
    "google.com", "google.co.in", "google.co.uk", "googleapis.com",
    "youtube.com", "youtu.be", "ytimg.com",
    "gmail.com", "googlemail.com", "accounts.google.com",
    "drive.google.com", "gemini.google.com", "cloud.google.com",
    "microsoft.com", "outlook.com", "live.com", "hotmail.com", "office.com",
    "azure.microsoft.com", "learn.microsoft.com",
    "apple.com", "icloud.com", "appleid.apple.com",
    "bing.com", "yahoo.com", "yahoo.co.in", "duckduckgo.com",
    "openai.com", "chatgpt.com", "anthropic.com", "claude.ai",
    "huggingface.co", "kaggle.com",
    # Developer & tech
    "github.com", "gitlab.com", "bitbucket.org", "stackoverflow.com",
    "stackexchange.com", "npmjs.com", "pypi.org", "python.org",
    "readthedocs.io", "mozilla.org", "w3schools.com", "geeksforgeeks.org",
    "leetcode.com", "hackerrank.com", "react.dev", "nodejs.org",
    "docker.com", "kubernetes.io", "cloudflare.com", "fastapi.tiangolo.com",
    "pytorch.org", "tensorflow.org", "scipy.org", "pandas.pydata.org",
    "canva.com", "figma.com", "notion.so", "slack.com", "zoom.us", "zoom.com",
    "dropbox.com", "atlassian.com", "stripe.com", "shopify.com",
    # Social & media
    "facebook.com", "fb.com", "messenger.com", "fbcdn.net",
    "instagram.com", "twitter.com", "x.com", "t.co",
    "linkedin.com", "pinterest.com", "reddit.com", "redd.it",
    "tiktok.com", "snapchat.com", "whatsapp.com", "telegram.org",
    "discord.com", "twitch.tv", "medium.com", "substack.com", "quora.com",
    "netflix.com", "spotify.com", "hotstar.com", "primevideo.com", "imdb.com",
    # News & knowledge
    "wikipedia.org", "wikimedia.org", "bbc.com", "bbc.co.uk", "cnn.com",
    "nytimes.com", "theguardian.com", "reuters.com", "bloomberg.com", "forbes.com",
    "ndtv.com", "timesofindia.com", "thehindu.com", "indiatoday.in",
    "news.ycombinator.com",
    # Commerce, finance, travel, education
    "amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com",
    "flipkart.com", "myntra.com", "ebay.com", "walmart.com",
    "meesho.com", "ajio.com", "nykaa.com", "zomato.com", "swiggy.com",
    "booking.com", "airbnb.com", "uber.com", "irctc.co.in",
    "paypal.com", "razorpay.com", "paytm.com", "phonepe.com",
    "zerodha.com", "groww.in", "hdfcbank.com", "icicibank.com", "sbi.co.in",
    "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
    "nptel.ac.in", "swayam.gov.in", "moodle.org",
    "gov.in", "nic.in", "uidai.gov.in", "incometax.gov.in", "sec.gov",
    "adobe.com", "proton.me", "bitwarden.com", "1password.com",
})

# Exact-host only for multi-tenant platforms (subdomains can host third-party phishing!)
EXACT_TRUSTED_HOSTS = frozenset({
    "vercel.app", "vercel.com", "netlify.app", "netlify.com",
    "herokuapp.com", "heroku.com", "railway.app", "github.io",
    "pages.dev", "workers.dev", "blogspot.com", "wordpress.com",
})

# Long distinctive brands safe for prefix/suffix substring detection even without delimiters
_LONG_BRAND_KEYWORDS = frozenset({
    b for b in BRAND_KEYWORDS if len(b) >= 6
})


def _has_brand_match(tokens: set, raw_text: str) -> int:
    """Count brand matches on token boundaries, plus concatenated long-brand matches."""
    count = 0
    for b in BRAND_KEYWORDS:
        if b in tokens or (b in _LONG_BRAND_KEYWORDS and b in raw_text):
            count += 1
    return count


def _is_brand_spoof_domain(reg_domain: str, reg_tokens: set, host_phish_count: int) -> int:
    """Detect modified/hyphenated/digit-padded brand names in the registered domain."""
    has_modifier = ("-" in reg_domain) or any(c.isdigit() for c in reg_domain) or (host_phish_count > 0)
    if not has_modifier:
        return 0
    for b in BRAND_KEYWORDS:
        if reg_domain != b and (b in reg_tokens or (b in _LONG_BRAND_KEYWORDS and b in reg_domain)):
            return 1
    return 0


FEATURE_NAMES: List[str] = [
    "full_len", "host_len", "reg_domain_len", "subdomain_len", "path_len", "query_len",
    "host_dot_count", "subdomain_count",
    "host_hyphen_count", "reg_domain_hyphen_count", "path_hyphen_count",
    "path_underscore_count", "path_dot_count", "path_slash_count", "path_segment_count",
    "query_param_count", "num_equals", "num_percent",
    "has_at_in_authority", "has_port", "is_ip",
    "is_suspicious_tld", "is_trusted_tld", "tld_len",
    "host_digit_count", "host_digit_ratio",
    "host_vowel_ratio", "max_consonant_streak_host", "max_consonant_streak_pq",
    "host_entropy", "reg_domain_entropy", "path_entropy", "query_entropy",
    "longest_host_label", "longest_path_segment",
    "pq_digit_count", "full_digit_ratio", "pq_uppercase_count",
    "host_alnum_transitions", "pq_alnum_transitions",
    "brand_in_subdomain", "brand_in_path", "brand_spoof_domain",
    "phish_words_in_host", "high_risk_phish_in_pq", "auth_words_in_pq",
    "has_long_hex", "has_double_slash_in_path", "has_embedded_http", "has_punycode",
    "has_malware_ext", "has_archive_ext", "has_script_ext", "has_cms_exploit_path",
    "is_homepage",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _max_consonant_streak(s: str) -> int:
    best = cur = 0
    for ch in s:
        if ch.isalpha() and ch not in "aeiouy":
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def normalize_and_parse(url: str) -> Tuple[str, str, str, int, int]:
    """Strip scheme, fragment, leading www., trailing slash, and parse host/path/query safely."""
    raw = str(url).strip().strip("'\"")
    no_scheme = _RE_SCHEME.sub("", raw)
    no_frag = no_scheme.split("#", 1)[0]
    try:
        parsed = urlsplit("http://" + no_frag)
        netloc = parsed.netloc.lower()
        path = parsed.path or ""
        query = parsed.query or ""
    except Exception:
        parts = no_frag.split("/", 1)
        netloc = parts[0].lower()
        rest = "/" + parts[1] if len(parts) > 1 else ""
        q_parts = rest.split("?", 1)
        path = q_parts[0]
        query = q_parts[1] if len(q_parts) > 1 else ""

    has_at_auth = 1 if "@" in netloc else 0
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]

    has_port = 0
    if ":" in netloc and not netloc.startswith("["):
        host_part, port_part = netloc.rsplit(":", 1)
        if port_part.isdigit():
            has_port = 1
        netloc = host_part

    if netloc.startswith("www."):
        netloc = netloc[4:]

    path = path.rstrip("/")
    return netloc, path, query, has_at_auth, has_port


def _split_host_parts(host_lower: str, is_ip: int) -> Tuple[str, str, str, int, List[str]]:
    labels = [lbl for lbl in host_lower.split(".") if lbl]
    if is_ip or len(labels) <= 1:
        return "", host_lower, "", 0, labels
    last2 = f"{labels[-2]}.{labels[-1]}"
    if last2 in COMMON_2PART_TLDS and len(labels) >= 3:
        return last2, labels[-3], ".".join(labels[:-3]), len(labels) - 3, labels
    return labels[-1], labels[-2], ".".join(labels[:-2]), len(labels) - 2, labels


def extract_features(url: str) -> Tuple[str, List[float]]:
    """Return (token_text_for_tfidf, numeric_feature_vector) for a normalized URL."""
    host, path, query, has_at_auth, has_port = normalize_and_parse(url)
    norm_full = host + path + (("?" + query) if query else "")
    host_lower = host
    path_lower = path.lower()
    query_lower = query.lower()
    pq_lower = path_lower + ("?" + query_lower if query_lower else "")

    is_ip = 1 if _RE_IPV4.match(host_lower) else 0
    tld, reg_domain, subdomain, sub_count, labels = _split_host_parts(host_lower, is_ip)

    host_digits = sum(c.isdigit() for c in host_lower)
    host_letters = sum(c.isalpha() for c in host_lower)
    host_vowels = sum(c in "aeiouy" for c in host_lower)
    host_len = len(host_lower)
    path_len = len(path)
    query_len = len(query)
    full_len = len(norm_full)

    path_segments = [s for s in path.split("/") if s]
    longest_host_lbl = max((len(l) for l in labels), default=0)
    longest_path_seg = max((len(s) for s in path_segments), default=0)

    sub_tokens = set(_RE_SPLIT_NON_ALNUM.split(subdomain)) if subdomain else set()
    reg_tokens = set(_RE_SPLIT_NON_ALNUM.split(reg_domain)) if reg_domain else set()
    host_tokens = set(_RE_SPLIT_NON_ALNUM.split(host_lower))
    pq_tokens = set(_RE_SPLIT_NON_ALNUM.split(pq_lower))

    phish_in_host = sum(1 for w in ALL_PHISH_WORDS if w in host_tokens)
    high_phish_in_pq = sum(1 for w in HIGH_RISK_PHISH_WORDS if w in pq_tokens)
    auth_in_pq = sum(1 for w in AUTH_NAV_WORDS if w in pq_tokens)

    brand_in_sub = _has_brand_match(sub_tokens, subdomain)
    brand_in_path = _has_brand_match(pq_tokens, pq_lower)
    brand_spoof_domain = _is_brand_spoof_domain(reg_domain, reg_tokens, phish_in_host)

    has_long_hex = 1 if _RE_HEX16.search(pq_lower) else 0
    has_double_slash = 1 if "//" in path else 0
    has_embedded_http = 1 if ("http://" in pq_lower or "https://" in pq_lower or "http%3a" in pq_lower) else 0
    has_punycode = 1 if "xn--" in host_lower else 0
    has_malware_ext = 1 if any(path_lower.endswith(ext) or (ext + "?") in pq_lower for ext in MALWARE_EXTS) else 0
    has_archive_ext = 1 if any(path_lower.endswith(ext) for ext in ARCHIVE_EXTS) else 0
    has_script_ext = 1 if _RE_SCRIPT_ANY.search(pq_lower) else 0
    has_cms_path = 1 if any(k in path_lower for k in CMS_EXPLOIT_PATHS) else 0

    tld_last = tld.split(".")[-1] if tld else ""
    nums: List[float] = [
        float(full_len),
        float(host_len),
        float(len(reg_domain)),
        float(len(subdomain)),
        float(path_len),
        float(query_len),
        float(host_lower.count(".")),
        float(sub_count),
        float(host_lower.count("-")),
        float(reg_domain.count("-")),
        float(path.count("-")),
        float(path.count("_")),
        float(path.count(".")),
        float(path.count("/")),
        float(len(path_segments)),
        float(query.count("&") + (1 if query else 0)),
        float(norm_full.count("=")),
        float(norm_full.count("%")),
        float(has_at_auth),
        float(has_port),
        float(is_ip),
        float(1 if tld_last in SUSPICIOUS_TLDS else 0),
        float(1 if tld in TRUSTED_TLDS else 0),
        float(len(tld)),
        float(host_digits),
        float(host_digits / max(host_len, 1)),
        float(host_vowels / max(host_letters, 1)),
        float(_max_consonant_streak(host_lower)),
        float(_max_consonant_streak(pq_lower)),
        float(_entropy(host_lower)),
        float(_entropy(reg_domain)),
        float(_entropy(path_lower)),
        float(_entropy(query_lower)),
        float(longest_host_lbl),
        float(longest_path_seg),
        float(sum(c.isdigit() for c in pq_lower)),
        float(sum(c.isdigit() for c in norm_full) / max(full_len, 1)),
        float(sum(c.isupper() for c in path + query)),
        float(len(_RE_ALNUM_TRANS.findall(host_lower))),
        float(len(_RE_ALNUM_TRANS.findall(pq_lower))),
        float(brand_in_sub),
        float(brand_in_path),
        float(brand_spoof_domain),
        float(phish_in_host),
        float(high_phish_in_pq),
        float(auth_in_pq),
        float(has_long_hex),
        float(has_double_slash),
        float(has_embedded_http),
        float(has_punycode),
        float(has_malware_ext),
        float(has_archive_ext),
        float(has_script_ext),
        float(has_cms_path),
        float(1 if (path_len == 0 and query_len == 0) else 0),
    ]

    sub_toks = " ".join("sub_" + t for t in _RE_TOKEN.findall(subdomain))
    dom_toks = ""
    if "-" in reg_domain or any(c.isdigit() for c in reg_domain) or phish_in_host > 0 or brand_spoof_domain > 0:
        dom_toks = " ".join("dom_" + t for t in _RE_TOKEN.findall(reg_domain))
    pq_toks = " ".join(_RE_TOKEN.findall(pq_lower))
    tok_text = f"{sub_toks} {dom_toks} {pq_toks}".strip()
    return tok_text, nums


def is_trusted_domain(url: str) -> bool:
    """Check whether the URL belongs to a verified official domain."""
    host, path, query, has_at_auth, _ = normalize_and_parse(url)
    if has_at_auth or not host:
        return False
    if host in EXACT_TRUSTED_HOSTS:
        return True
    pq_lower = (path + "?" + query).lower()
    for domain in TRUSTED_DOMAINS:
        if host == domain or host.endswith("." + domain):
            # Do not blindly trust user-submitted Google Docs forms or Drive direct file downloads
            if host == "docs.google.com" and "viewform" in pq_lower:
                return False
            if host == "drive.google.com" and "export=download" in pq_lower:
                return False
            return True
    return False


def detect_high_precision_threat(url: str) -> Optional[Dict[str, str]]:
    """
    Detect unmistakable malicious URL patterns without over-flagging normal websites.
    Returns {'prediction': ..., 'reason': ...} or None.
    """
    host, path, query, has_at_auth, _ = normalize_and_parse(url)
    path_lower = path.lower()
    pq_lower = path_lower + ("?" + query.lower() if query else "")
    is_ip = 1 if _RE_IPV4.match(host) else 0
    tld, reg_domain, subdomain, sub_count, _ = _split_host_parts(host, is_ip)
    tld_last = tld.split(".")[-1] if tld else ""

    # 1. Credential / authority '@' obfuscation (e.g. https://google.com@evil.ru/auth)
    if has_at_auth:
        return {
            "prediction": "phishing",
            "reason": "Credential/authority '@' redirection detected in hostname.",
        }

    # 2. Brand impersonation in subdomain or hyphenated/modified registered domain
    sub_tokens = set(_RE_SPLIT_NON_ALNUM.split(subdomain)) if subdomain else set()
    reg_tokens = set(_RE_SPLIT_NON_ALNUM.split(reg_domain)) if reg_domain else set()
    host_tokens = set(_RE_SPLIT_NON_ALNUM.split(host))
    host_phish = sum(1 for w in ALL_PHISH_WORDS if w in host_tokens)

    brand_in_sub = _has_brand_match(sub_tokens, subdomain)
    brand_spoof_dom = _is_brand_spoof_domain(reg_domain, reg_tokens, host_phish)
    if brand_in_sub or brand_spoof_dom:
        return {
            "prediction": "phishing",
            "reason": "Potential brand impersonation detected in domain or subdomain.",
        }

    # 3. Direct IP host serving executable/script payloads
    if is_ip and any(path_lower.endswith(ext) or (ext + "?") in pq_lower for ext in MALWARE_EXTS):
        return {
            "prediction": "malware",
            "reason": "Direct IP address serving executable payload.",
        }

    # 4. Suspicious free/high-abuse TLD combined with phishing keywords in host
    if tld_last in SUSPICIOUS_TLDS and (host_phish > 0 or sub_count >= 2):
        return {
            "prediction": "phishing",
            "reason": "High-risk TLD combined with suspicious hostname structure.",
        }

    # 5. Punycode homograph combined with brand or phishing keywords
    if "xn--" in host and (host_phish > 0 or _has_brand_match(host_tokens, host) > 0):
        return {
            "prediction": "phishing",
            "reason": "Internationalized domain (punycode) combined with phishing keywords.",
        }

    return None
