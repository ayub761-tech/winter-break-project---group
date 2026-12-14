import base64
import re
from typing import Dict, List, Tuple
from urllib.parse import urlparse
import tldextract

URL_REGEX = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)


def _decode_b64(data: str) -> str:
    if not data:
        return ""
    padded = data + "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _walk_parts(payload: dict, body_chunks: List[str], has_attachment: List[bool]) -> None:
    filename = payload.get("filename", "")
    body = payload.get("body", {})
    if filename or body.get("attachmentId"):
        has_attachment[0] = True

    mime_type = payload.get("mimeType", "")
    data = body.get("data")
    if data and ("text/plain" in mime_type or "text/html" in mime_type):
        body_chunks.append(_decode_b64(data))

    for part in payload.get("parts", []) or []:
        _walk_parts(part, body_chunks, has_attachment)


def extract_urls_and_domains(text: str) -> Tuple[List[str], List[str]]:
    raw_urls = URL_REGEX.findall(text or "")
    urls: List[str] = []
    domains: List[str] = []

    for u in raw_urls:
        cleaned = u.rstrip(".,;:!?")
        if cleaned not in urls:
            urls.append(cleaned)
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if host:
            ext = tldextract.extract(host)
            reg_domain = ext.top_domain_under_public_suffix or host
            if reg_domain and reg_domain not in domains:
                domains.append(reg_domain)

    return urls, domains


def parse_gmail_message(msg: dict) -> Dict:
    payload = msg.get("payload", {})
    headers = payload.get("headers", [])
    header_map = {h.get("name", "").lower(): h.get("value", "") for h in headers}

    sender = header_map.get("from", "Unknown Sender")
    subject = header_map.get("subject", "(no subject)")
    email_date = header_map.get("date", "")

    body_chunks: List[str] = []
    has_attachment_flag = [False]
    _walk_parts(payload, body_chunks, has_attachment_flag)

    combined_text = "\n".join(body_chunks)
    urls, domains = extract_urls_and_domains(combined_text)

    return {
        "sender": sender,
        "subject": subject,
        "email_date": email_date,
        "body": combined_text,
        "has_attachment": has_attachment_flag[0],
        "urls": urls,
        "domains": domains,
    }
