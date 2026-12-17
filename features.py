"""Lexical URL feature extraction. The URL is never fetched or visited."""
import math
import re
from urllib.parse import urlparse

KEYWORDS = ["login", "signin", "verify", "update", "secure", "account", "banking", "confirm",
            "password", "paypal", "wallet", "suspend", "bonus", "free", "webscr", "ebay",
            "support", "billing", "unlock", "recover"]
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly"}
RISKY_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip", "country", "icu"}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
FEATURE_NAMES = ["url_length", "host_length", "dots", "hyphens", "digits", "at_symbol", "has_ip",
                 "https", "subdomains", "path_length", "query_params", "keyword_count", "entropy",
                 "risky_tld", "shortener", "double_slash_path", "punycode", "special_chars"]


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def extract(url: str):
    """Return (feature dict, matched keywords)."""
    u = normalize(url)
    p = urlparse(u)
    host = (p.hostname or "").lower()
    parts = host.split(".")
    keywords = [k for k in KEYWORDS if k in u.lower()]
    f = {
        "url_length": len(u), "host_length": len(host), "dots": host.count("."),
        "hyphens": host.count("-"), "digits": sum(c.isdigit() for c in u),
        "at_symbol": int("@" in u), "has_ip": int(bool(IP_RE.match(host))),
        "https": int(p.scheme == "https"), "subdomains": max(len(parts) - 2, 0),
        "path_length": len(p.path), "query_params": len(p.query.split("&")) if p.query else 0,
        "keyword_count": len(keywords), "entropy": round(_entropy(host), 3),
        "risky_tld": int(parts[-1] in RISKY_TLDS), "shortener": int(host in SHORTENERS),
        "double_slash_path": int("//" in p.path), "punycode": int("xn--" in host),
        "special_chars": sum(u.count(c) for c in "%$!*;=~"),
    }
    return f, keywords
