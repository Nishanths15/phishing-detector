"""Extra rule-based signals. Brand checks are offline; domain age is optional and off by default."""
import difflib
import json
import os
import re
from datetime import datetime, timezone
from urllib.request import urlopen

BRANDS = ["paypal", "google", "apple", "microsoft", "amazon", "facebook", "instagram", "netflix",
          "linkedin", "github", "dropbox", "whatsapp", "outlook", "icloud", "chase", "wellsfargo",
          "bankofamerica", "dhl", "fedex", "binance"]
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "$": "s"})
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac"}


def registered_domain(host):
    p = host.split(".")
    if len(p) >= 3 and p[-2] in SECOND_LEVEL and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def domain_age_days(domain):
    if os.getenv("ENABLE_DOMAIN_AGE") != "1" or not re.fullmatch(r"[a-z0-9.\-]{3,253}", domain):
        return None
    try:
        with urlopen(f"https://rdap.org/domain/{domain}", timeout=4) as r:
            data = json.load(r)
        for e in data.get("events", []):
            if e.get("eventAction") == "registration":
                d = datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - d).days
    except Exception:
        return None
    return None


def analyze(host):
    host = host.lower()
    reg = registered_domain(host)
    label = reg.split(".")[0]
    sigs = []
    for b in BRANDS:
        if label == b:
            continue
        if b in host or b in host.translate(LEET):
            sigs.append({"name": "Brand impersonation", "detail": f"'{b}' appears in a domain that is not {b}.com", "points": 25})
            break
    for b in BRANDS:
        if label != b and len(label) >= 5 and (label.translate(LEET) == b or difflib.SequenceMatcher(None, label, b).ratio() >= 0.86):
            sigs.append({"name": "Look-alike domain", "detail": f"'{label}' closely resembles '{b}'", "points": 30})
            break
    age = domain_age_days(reg)
    if age is not None and age < 180:
        sigs.append({"name": "Recently registered domain", "detail": f"Registered {age} days ago", "points": 20 if age < 30 else 10})
    return {"signals": sigs, "points": sum(s["points"] for s in sigs), "domain_age_days": age}
