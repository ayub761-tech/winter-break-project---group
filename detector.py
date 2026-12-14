import ipaddress
import re
from typing import Dict, List

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly"
}

UNUSUAL_TLDS = {
    "zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "ga", "cf", "work", "support"
}

URGENT_PATTERNS = [
    r"\burgent\b",
    r"\baccount\s+suspended\b",
    r"\bverify\s+your\s+account\b",
    r"\bupdate\s+your\s+bank\b",
    r"\baction\s+required\b",
    r"\bkyc\b",
    r"\bpassword\s+expir",
    r"\bwork\s+from\s+home\s+job\b",
]


def _is_ip_host(domain: str) -> bool:
    host = domain.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_email(parsed: Dict) -> Dict:
    score = 0
    reasons: List[str] = []
    suspicious_urls: List[str] = []

    urls: List[str] = parsed.get("urls", [])
    domains: List[str] = parsed.get("domains", [])
    subject = (parsed.get("subject") or "").lower()
    body = (parsed.get("body") or "").lower()
    sender = (parsed.get("sender") or "").lower()
    combined_text = f"{subject}\n{body}"

    for url in urls:
        url_flagged = False
        lower_url = url.lower()

        for short_dom in SHORTENER_DOMAINS:
            if short_dom in lower_url:
                url_flagged = True
                reasons.append(f"URL shortener detected ({short_dom})")
                score += 15
                break

        if "xn--" in lower_url:
            url_flagged = True
            reasons.append("Punycode/IDN domain detected")
            score += 25

        tld = lower_url.split("/")[2].split(":")[0].split(".")[-1] if "://" in lower_url else ""
        if tld in UNUSUAL_TLDS:
            url_flagged = True
            reasons.append(f"Unusual TLD (.{tld}) detected")
            score += 15

        if url_flagged and url not in suspicious_urls:
            suspicious_urls.append(url)

    for dom in domains:
        if _is_ip_host(dom):
            reasons.append(f"Raw IP host in link ({dom})")
            score += 25

    for pattern in URGENT_PATTERNS:
        if re.search(pattern, combined_text):
            reasons.append(f"Urgent/credential cue matched: {pattern}")
            score += 15

    if parsed.get("has_attachment"):
        reasons.append("Email includes attachment")
        score += 10

    if len(urls) >= 8:
        reasons.append(f"High link density ({len(urls)} URLs)")
        score += 10

    if "bank" in sender and not any(d.endswith(".bank.in") or "hdfcbank" in d for d in domains):
        reasons.append("Bank sender name without matching bank domain")
        score += 15

    final_score = max(0, min(100, score))

    if final_score >= 80:
        risk_level = "Critical"
        classification = "Phishing"
    elif final_score >= 60:
        risk_level = "High"
        classification = "Phishing"
    elif final_score >= 35:
        risk_level = "Medium"
        classification = "Suspicious"
    else:
        risk_level = "Low/Safe"
        classification = "Safe"

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "classification": classification,
        "suspicious_url_count": len(suspicious_urls),
        "reasons": list(dict.fromkeys(reasons)),
    }
