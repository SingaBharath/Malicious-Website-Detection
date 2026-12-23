"""Shared URL normalization, feature extraction, and deterministic threat/trust rules."""

import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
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
    "bid", "download", "win", "vip", "stream", "gdn", "racing", "review",
    "party", "science", "trade", "date", "faith", "accountant", "webcam", "men",
})

# High-abuse TLDs used in rule checks only when paired with phishing/piracy host signals
EXTRA_RULE_TLDS = frozenset({"xyz", "site", "online"})

# Comprehensive real gTLD/sTLD list (all valid 3+ letter TLDs in malicious_phish.csv + modern gTLDs)
# 2-letter ASCII ccTLDs (e.g. .in, .uk, .io, .ai, .to, .co) and punycode xn--* are also accepted.
VALID_GTLDS = frozenset({
    "academy", "accountant", "accountants", "actor", "ads", "adult", "aero", "agency",
    "airforce", "analytics", "apartments", "app", "arch", "army", "art", "arte", "asia",
    "associates", "attorney", "auction", "audio", "auto", "autos", "baby", "band", "bank",
    "bar", "bargains", "baseball", "basketball", "beauty", "beer", "berlin", "best", "bet",
    "bible", "bid", "bike", "bingo", "bio", "biz", "black", "blog", "blue", "boats", "bond",
    "boo", "book", "boston", "bot", "boutique", "box", "broker", "build", "builders",
    "business", "buy", "buzz", "cab", "cafe", "call", "cam", "camera", "camp", "capetown",
    "capital", "car", "cards", "care", "career", "careers", "cars", "casa", "case", "cash",
    "casino", "cat", "catering", "center", "ceo", "cfd", "channel", "charity", "chat",
    "cheap", "church", "city", "claims", "cleaning", "click", "clinic", "clothing", "cloud",
    "club", "coach", "codes", "coffee", "college", "com", "community", "company", "compare",
    "computer", "condos", "construction", "consulting", "contact", "contractors", "cooking",
    "cool", "coop", "country", "coupon", "coupons", "courses", "credit", "creditcard",
    "cricket", "cruise", "cruises", "dance", "data", "date", "dating", "day", "deal", "deals",
    "degree", "delivery", "democrat", "dental", "dentist", "design", "dev", "diamonds",
    "diet", "digital", "direct", "directory", "discount", "diy", "docs", "doctor", "dog",
    "domains", "download", "earth", "eat", "eco", "edu", "education", "email", "energy",
    "engineer", "engineering", "enterprises", "equipment", "esq", "estate", "events",
    "exchange", "expert", "exposed", "express", "fail", "faith", "family", "fan", "fans",
    "farm", "fashion", "fast", "feedback", "film", "finance", "financial", "fish", "fishing",
    "fit", "fitness", "flights", "florist", "flowers", "fly", "foo", "food", "football",
    "forex", "forsale", "forum", "foundation", "free", "frl", "fun", "fund", "furniture",
    "futbol", "fyi", "gallery", "game", "games", "garden", "gay", "gdn", "gift", "gifts",
    "gives", "giving", "glass", "gle", "global", "gold", "golf", "goog", "gov", "graphics",
    "gratis", "green", "gripe", "grocery", "group", "guide", "guitars", "guru", "hair",
    "haus", "health", "healthcare", "help", "here", "hockey", "holdings", "holiday", "home",
    "homes", "horse", "hospital", "host", "hosting", "hot", "hotel", "hotels", "house",
    "how", "icu", "inc", "industries", "info", "ing", "ink", "institute", "insurance",
    "insure", "int", "international", "investments", "istanbul", "itau", "jewelry", "jobs",
    "joy", "kim", "kitchen", "kiwi", "land", "lat", "law", "lawyer", "lease", "legal",
    "lgbt", "life", "lighting", "like", "limited", "limo", "link", "live", "living", "llc",
    "llp", "loan", "loans", "locker", "lol", "london", "lotto", "love", "ltd", "ltda",
    "luxe", "luxury", "madrid", "mail", "maison", "makeup", "management", "map", "market",
    "marketing", "markets", "mba", "media", "meet", "meme", "memorial", "men", "menu",
    "miami", "mil", "mobi", "mobile", "moda", "moe", "mom", "money", "monster", "mortgage",
    "moscow", "motorcycles", "mov", "movie", "movies", "museum", "music", "nagoya", "name",
    "navy", "net", "network", "new", "news", "nexus", "ngo", "ninja", "now", "nyc", "office",
    "one", "ong", "onl", "online", "ooo", "open", "org", "organic", "ovh", "page", "paris",
    "partners", "parts", "party", "pay", "pet", "phd", "pharmacy", "phone", "photo",
    "photography", "photos", "pics", "pictures", "pin", "pink", "pizza", "place", "play",
    "plumbing", "plus", "poker", "porn", "post", "press", "prime", "pro", "productions",
    "prof", "promo", "properties", "property", "protection", "pub", "qpon", "quest",
    "racing", "radio", "read", "realestate", "realtor", "realty", "recipes", "red", "rehab",
    "reit", "rent", "rentals", "repair", "report", "republican", "rest", "restaurant",
    "review", "reviews", "rich", "rip", "rocks", "rodeo", "room", "rsvp", "run", "safe",
    "sale", "salon", "save", "sbs", "school", "science", "search", "secure", "security",
    "select", "services", "sex", "sexy", "shiksha", "shoes", "shop", "shopping", "show",
    "singles", "site", "ski", "skin", "smile", "soccer", "social", "software", "solar",
    "solutions", "song", "space", "sport", "sports", "spot", "star", "stockholm", "storage",
    "store", "stream", "studio", "study", "style", "sucks", "supplies", "supply", "support",
    "surf", "surgery", "systems", "talk", "tattoo", "tax", "taxi", "team", "tech",
    "technology", "tel", "tennis", "theater", "tickets", "tienda", "tips", "tires", "today",
    "tokyo", "tools", "top", "tours", "town", "toys", "trade", "trading", "training",
    "travel", "trust", "tube", "university", "uno", "vacations", "vegas", "ventures", "vet",
    "viajes", "video", "villas", "vin", "vip", "vision", "vodka", "vote", "voting", "voto",
    "voyage", "wang", "watch", "watches", "weather", "webcam", "website", "wedding", "wiki",
    "win", "wine", "work", "works", "world", "wow", "wtf", "xin", "xxx", "xyz", "yoga",
    "you", "zero", "zip", "zone",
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
    "zomato", "swiggy", "flipkart", "myntra", "meesho", "zerodha", "groww",
    "razorpay", "github", "gitlab", "wikipedia", "youtube", "reddit", "twitter",
    "discord", "spotify", "twitch", "canva", "figma", "notion", "slack", "zoom",
    "openai", "chatgpt", "anthropic", "stripe", "shopify", "cloudflare",
    "oracle", "nvidia", "epicgames", "irctc", "snapchat", "tiktok", "pinterest",
    "coursera", "udemy", "wordpress",
})

# High-risk cracked game, software piracy, repack, warez, and mod-APK domains
# (frequent distribution vectors for malware, adware, trojans, or fake clones).
HIGH_RISK_PIRACY_DOMAINS = frozenset({
    "fitgirl-repacks.site", "fitgirlrepacks.co", "fitgirl-repack.com",
    "fitgirl-repacks.xyz", "fitgirl-repacks.cc", "fitgirl-repacks.org",
    "fitgirl-repack.net", "fitgirl-repacks.pro", "fitgirlrepack.co",
    "dodi-repacks.site", "dodi-repacks.download", "dodi-repacks.cc",
    "oceanofgames.com", "oceanofgames.org", "oceanofgame.com",
    "steamunlocked.net", "steamunlocked.org", "steamunlocked.com",
    "skidrowreloaded.com", "skidrowcodex.net", "skidrowgamesreloaded.com",
    "getintopc.com", "getinto-pc.com", "getintopc.org",
    "apunkagames.com", "apunkagames.biz", "apunkagames.net",
    "igg-games.com", "igggames.com", "pcgamestorrents.com",
    "thepiratebay.org", "thepiratebay.cx", "thepiratebay.zone",
    "1337x.to", "1337x.st", "1337x.ws", "rarbg.to", "yts.mx",
    "cracked-games.org", "crohasit.net", "gamestorrents.fm", "filecr.com",
    "yasdl.com", "karanpc.com", "piratepc.me", "gload.to", "ovagames.com",
    "elamigos.site", "steamrip.com", "crackwatch.com", "gamesleech.com",
    "ankergames.net", "gamedrive.org", "freegogpcgames.com", "agfy.co",
    "pivigames.blog", "rexagames.com", "cpygames.com", "nosteam.ro",
    "warez-bb.org", "cracksurl.com", "crackzsoft.com", "getmyos.com",
    "sadeempc.com", "taiwebs.com", "crackingpatching.com", "mutaz.net",
    "diakov.net", "repack-mechanics.com", "rutor.info", "torcache.net",
    "extratorrent.cc", "kickass.to", "katproxy.com",
    "apkmody.io", "apkmody.com", "liteapks.com", "moddroid.com", "happymod.com",
    "crackfulldownload.com", "downloadserialcrack.com",
    "warezlobby.org", "warezforum.info", "argentinawarez.com",
    "warezqueens.com", "warezshmarez.com",
})

# Distinctive piracy/crack brands & terms that are high-risk anywhere in a non-trusted host
PIRACY_STRICT_TOKENS = frozenset({
    "fitgirl", "oceanofgames", "steamunlocked", "steamrip", "skidrow",
    "igggames", "getintopc", "apunkagames", "piratebay", "keygen", "keygens",
    "warez", "repack", "repacks", "nulled", "modapk", "apkmody", "happymod",
    "crackingpatching", "crackzsoft", "cracksurl", "filecr", "dodi",
    "torrent", "torrents", "elamigos", "nosteam",
})

# Ambiguous crack/piracy words that require a companion word (avoids cracked.com, crackerbarrel.com)
PIRACY_CONTEXT_TOKENS = frozenset({
    "crack", "cracks", "cracked", "pirate", "pirated", "patcher",
    "activator", "serialkey", "licensekey",
})

PIRACY_COMPANION_WORDS = frozenset({
    "game", "games", "free", "download", "downloads", "pc", "software",
    "app", "apps", "apk", "full", "serial", "patch", "gta", "office",
    "windows", "adobe", "photoshop", "steam", "pro", "setup", "installer",
    "keygen", "warez", "repack", "repacks", "torrent", "torrents",
})

ALL_PIRACY_TOKENS = PIRACY_STRICT_TOKENS | PIRACY_CONTEXT_TOKENS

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
_TOKEN_ONLY_BRANDS = frozenset({"notion", "oracle", "stripe", "reddit", "twitch"})
_LONG_BRAND_KEYWORDS = frozenset({
    b for b in BRAND_KEYWORDS if len(b) >= 6 and b not in _TOKEN_ONLY_BRANDS
})


def is_valid_tld(hostname: str) -> bool:
    """Validate that a hostname ends with a real ICANN/IANA TLD (or localhost/IPv4)."""
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    if host == "localhost" or _RE_IPV4.match(host):
        return True
    if "." not in host:
        return False
    tld = host.rsplit(".", 1)[-1]
    if tld.startswith("xn--") and len(tld) >= 6:
        return True
    if len(tld) == 2 and tld.isalpha():
        return True
    return tld in VALID_GTLDS


def _is_piracy_domain(host_lower: str) -> bool:
    return any(host_lower == d or host_lower.endswith("." + d) for d in HIGH_RISK_PIRACY_DOMAINS)


def _count_piracy_tokens(tokens: set, raw_text: str) -> int:
    strict_hits = sum(1 for w in PIRACY_STRICT_TOKENS if w in tokens or (len(w) >= 7 and w in raw_text))
    ctx_hits = 0
    if any(w in tokens for w in PIRACY_CONTEXT_TOKENS):
        has_companion = any(c in tokens for c in PIRACY_COMPANION_WORDS)
        multi_ctx = sum(1 for w in PIRACY_CONTEXT_TOKENS if w in tokens) >= 2
        if has_companion or multi_ctx:
            ctx_hits = sum(1 for w in PIRACY_CONTEXT_TOKENS if w in tokens)
    return strict_hits + ctx_hits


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
    "is_piracy_domain", "piracy_in_host", "piracy_in_pq",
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

    is_piracy_dom = 1 if _is_piracy_domain(host_lower) else 0
    piracy_in_host = _count_piracy_tokens(host_tokens, host_lower)
    piracy_in_pq = _count_piracy_tokens(pq_tokens, pq_lower)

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
        float(is_piracy_dom),
        float(piracy_in_host),
        float(piracy_in_pq),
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

    # 3. Known or strongly-patterned cracked-software / game-piracy / repack / warez sites
    pq_tokens = set(_RE_SPLIT_NON_ALNUM.split(pq_lower))
    piracy_host_hits = _count_piracy_tokens(host_tokens, host)
    piracy_pq_hits = _count_piracy_tokens(pq_tokens, pq_lower)
    if _is_piracy_domain(host) or piracy_host_hits > 0:
        return {
            "prediction": "malware",
            "reason": "High-risk cracked software, game repack, or piracy domain (frequent malware/trojan vector).",
        }
    if piracy_pq_hits >= 2 and (tld_last in SUSPICIOUS_TLDS or tld_last in EXTRA_RULE_TLDS or any(w in pq_tokens for w in ("download", "exe", "torrent", "iso", "zip", "rar"))):
        return {
            "prediction": "malware",
            "reason": "Suspicious cracked software or piracy download pattern detected.",
        }

    # 4. Direct IP host serving executable/script payloads
    if is_ip and any(path_lower.endswith(ext) or (ext + "?") in pq_lower for ext in MALWARE_EXTS):
        return {
            "prediction": "malware",
            "reason": "Direct IP address serving executable payload.",
        }

    # 5. Suspicious free/high-abuse TLD combined with phishing keywords in host
    if (tld_last in SUSPICIOUS_TLDS or tld_last in EXTRA_RULE_TLDS) and (host_phish > 0 or sub_count >= 2):
        return {
            "prediction": "phishing",
            "reason": "High-risk TLD combined with suspicious hostname structure.",
        }

    # 6. Punycode homograph combined with brand or phishing keywords
    if "xn--" in host and (host_phish > 0 or _has_brand_match(host_tokens, host) > 0):
        return {
            "prediction": "phishing",
            "reason": "Internationalized domain (punycode) combined with phishing keywords.",
        }

    return None


_TLD_DESCRIPTIONS: Dict[str, str] = {
    "com": "Commercial website (.com)",
    "org": "Organization / non-profit (.org)",
    "net": "Network / internet service (.net)",
    "gov": "Official US government (.gov)",
    "edu": "Educational / university (.edu)",
    "mil": "Military (.mil)",
    "int": "International organization (.int)",
    "info": "Informational website (.info)",
    "biz": "Business website (.biz)",
    "dev": "Developer / software project (.dev)",
    "app": "Web or mobile app (.app)",
    "ai": "AI / tech domain (.ai — Anguilla ccTLD)",
    "io": "Tech / startup domain (.io — British Indian Ocean Territory ccTLD)",
    "tech": "Technology website (.tech)",
    "shop": "Online shopping / store (.shop)",
    "store": "Online store (.store)",
    "blog": "Blog / publishing site (.blog)",
    "news": "News / media site (.news)",
    "cloud": "Cloud / hosting service (.cloud)",
    "co": "Commercial / company (.co — Colombia ccTLD)",
    "me": "Personal / brand site (.me — Montenegro ccTLD)",
    "tv": "Video / streaming (.tv — Tuvalu ccTLD)",
    "gg": "Gaming / community (.gg — Guernsey ccTLD)",
    "to": "Country domain (.to — Tonga ccTLD)",
    "cc": "Country domain (.cc — Cocos Islands ccTLD)",
    "in": "India country domain (.in)",
    "co.in": "India commercial domain (.co.in)",
    "gov.in": "Official India government (.gov.in)",
    "nic.in": "India National Informatics Centre (.nic.in)",
    "ac.in": "India academic / university (.ac.in)",
    "uk": "United Kingdom domain (.uk)",
    "co.uk": "United Kingdom commercial (.co.uk)",
    "org.uk": "United Kingdom organization (.org.uk)",
    "ac.uk": "United Kingdom university (.ac.uk)",
    "gov.uk": "Official UK government (.gov.uk)",
    "us": "United States domain (.us)",
    "de": "Germany domain (.de)",
    "fr": "France domain (.fr)",
    "jp": "Japan domain (.jp)",
    "cn": "China domain (.cn)",
    "ru": "Russia domain (.ru)",
    "br": "Brazil domain (.br)",
    "com.br": "Brazil commercial (.com.br)",
    "au": "Australia domain (.au)",
    "com.au": "Australia commercial (.com.au)",
    "ca": "Canada domain (.ca)",
    "sg": "Singapore domain (.sg)",
    "za": "South Africa domain (.za)",
    "co.za": "South Africa commercial (.co.za)",
    "nl": "Netherlands domain (.nl)",
    "es": "Spain domain (.es)",
    "it": "Italy domain (.it)",
    "pl": "Poland domain (.pl)",
    "se": "Sweden domain (.se)",
    "kr": "South Korea domain (.kr)",
    "ch": "Switzerland domain (.ch)",
    "eu": "European Union domain (.eu)",
    "id": "Indonesia domain (.id)",
    "my": "Malaysia domain (.my)",
    "pk": "Pakistan domain (.pk)",
    "bd": "Bangladesh domain (.bd)",
    "site": "General / low-cost domain (.site — commonly abused for spam/clones)",
    "xyz": "General / low-cost domain (.xyz — commonly abused for spam/clones)",
    "online": "General website (.online — sometimes abused for spam/clones)",
    "top": "Low-cost domain (.top — frequently abused for phishing/spam)",
    "tk": "Free high-risk domain (.tk — frequently used for phishing)",
    "ml": "Free high-risk domain (.ml — frequently used for phishing)",
    "ga": "Free high-risk domain (.ga — frequently used for phishing)",
    "cf": "Free high-risk domain (.cf — frequently used for phishing)",
    "gq": "Free high-risk domain (.gq — frequently used for phishing)",
    "pw": "Low-cost high-risk domain (.pw — often used for phishing/malware)",
    "click": "High-risk domain (.click — often used in phishing/adware)",
    "loan": "High-risk domain (.loan — often used in scams/phishing)",
    "buzz": "High-risk domain (.buzz — often used in spam/phishing)",
    "icu": "Low-cost high-risk domain (.icu — often used in phishing)",
    "download": "Download-focused domain (.download — frequently used for malware)",
}

_KNOWN_PIRACY_DESCRIPTIONS: Dict[str, str] = {
    "fitgirl": "Cracked PC game repack site offering compressed unofficial copies of paid games; clones and downloads carry malware/trojan risk.",
    "dodi": "Cracked PC game repack site offering unofficial versions of paid games; carries malware/fake-installer risk.",
    "oceanofgames": "Pirated PC game download site widely flagged for bundling adware and malware in installers.",
    "steamunlocked": "Unofficial cracked PC game download site; redirected downloads frequently distribute malware.",
    "steamrip": "Unofficial pre-installed cracked PC game download site; carries malware/copyright risk.",
    "skidrow": "Game piracy/crack site claiming scene releases; clones commonly distribute trojans and info-stealers.",
    "igg-games": "Pirated PC game download site frequently flagged for adware/malware bundles.",
    "igggames": "Pirated PC game download site frequently flagged for adware/malware bundles.",
    "getintopc": "Cracked/unofficial Windows software download site; cracked installers can contain trojans.",
    "apunkagames": "Unofficial cracked PC game download site; carries malware/adware risk.",
    "thepiratebay": "Public torrent index hosting pirated movies, games, and cracked software; unverified files often contain malware.",
    "1337x": "Public torrent index hosting pirated media, games, and software; unverified downloads carry malware risk.",
    "rarbg": "Torrent index associated with pirated media/software; clones carry phishing/malware risk.",
    "apkmody": "Unofficial modded Android APK download site; modified apps can contain hidden malware/spyware.",
    "liteapks": "Unofficial modded Android APK download site; carries malware/spyware risk.",
    "moddroid": "Unofficial modded Android APK download site; carries malware/spyware risk.",
    "happymod": "Unofficial modded Android APK store; modified APKs carry malware/adware risk.",
}


def describe_domain(url: str) -> Dict[str, str]:
    """Return human-readable domain name, registered domain, and domain type description."""
    host, _, _, _, _ = normalize_and_parse(url)
    is_ip = 1 if _RE_IPV4.match(host) else 0
    if is_ip:
        return {
            "domain": host,
            "registered_domain": host,
            "domain_type": "Direct IPv4 address (no registered domain name)",
        }

    tld, reg_label, subdomain, _, _ = _split_host_parts(host, is_ip)
    reg_domain = f"{reg_label}.{tld}" if tld and reg_label else host
    domain_display = f"{host} (subdomain of {reg_domain})" if subdomain else reg_domain

    tld_lower = tld.lower()
    if tld_lower in _TLD_DESCRIPTIONS:
        desc = _TLD_DESCRIPTIONS[tld_lower]
    elif tld_lower.startswith("xn--"):
        desc = f"Internationalized punycode domain (.{tld_lower})"
    elif "." in tld_lower:
        last = tld_lower.rsplit(".", 1)[-1]
        base = _TLD_DESCRIPTIONS.get(last, f"Country/regional extension (.{last})")
        desc = f"{base} — second-level .{tld_lower}"
    elif len(tld_lower) == 2 and tld_lower.isalpha():
        desc = f"Country-code domain (.{tld_lower})"
    elif tld_lower in SUSPICIOUS_TLDS:
        desc = f"High-risk / low-cost domain (.{tld_lower} — often used for phishing/spam)"
    elif tld_lower:
        desc = f"Generic top-level domain (.{tld_lower})"
    else:
        desc = "Unknown domain type"

    return {
        "domain": domain_display,
        "registered_domain": reg_domain,
        "domain_type": desc,
    }


def describe_website(
    url: str,
    prediction_label: str,
    live_info: Optional[Dict[str, Any]] = None,
    ai_result: Optional[Dict[str, Any]] = None,
) -> str:
    """Return a plain-English summary of what the website/app contains."""
    # 1. If Gemini AI provided a description, prefer it (richest context)
    if ai_result and isinstance(ai_result.get("checks"), list):
        for chk in ai_result["checks"]:
            if chk.get("provider") == "gemini" and chk.get("status") == "ok":
                stype = (chk.get("site_type") or "").strip()
                ssum = (chk.get("summary") or "").strip()
                if stype and ssum:
                    return f"{stype} — {ssum}"
                if ssum or stype:
                    return stype or ssum

    host, path, _, _, _ = normalize_and_parse(url)

    # 2. Live page metadata (title + description / og:description)
    title = ((live_info or {}).get("title") or "").strip()
    desc = ((live_info or {}).get("description") or "").strip()
    site_name = ((live_info or {}).get("site_name") or "").strip()

    # 3. Specific description for known piracy / crack / repack sites (even when HTML isn't fetched)
    if prediction_label == "malware":
        for key, text in _KNOWN_PIRACY_DESCRIPTIONS.items():
            if key in host:
                return text

    if title and desc:
        if title.lower() in desc.lower():
            return desc
        return f"{title} — {desc}"
    if desc:
        return f"{site_name}: {desc}" if site_name and site_name.lower() not in desc.lower() else desc
    if title:
        return title

    # 4. Honest fallback when live metadata wasn't available
    if prediction_label == "malware":
        if any(path.lower().endswith(ext) for ext in MALWARE_EXTS):
            return "Direct link to an executable/installable file; may contain malware or unwanted software."
        return "Flagged as a high-risk software, cracked download, or malware distribution URL."
    if prediction_label == "phishing":
        return "Suspected phishing or spoofed login/account page designed to steal user credentials."
    if prediction_label == "defacement":
        return "Matches patterns of a hacked or altered (defaced) web page."
    return "Website content description unavailable (site blocked automated metadata fetch or is offline)."
