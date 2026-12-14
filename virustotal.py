import base64
from typing import Dict, Tuple
import requests


def lookup_url_vt(url: str, api_key: str) -> Tuple[bool, Dict[str, int] | str]:
    if not api_key:
        return False, "VirusTotal API key not configured."

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": api_key}

    try:
        resp = requests.get(endpoint, headers=headers, timeout=15)
        if resp.status_code != 200:
            return False, f"VirusTotal API returned HTTP {resp.status_code}"

        data = resp.json()
        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        return True, {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
        }
    except Exception as exc:
        return False, str(exc)
