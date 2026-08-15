"""
modules/robots_sitemap.py
------------------------
Responsibility: fetch robots.txt and sitemap.xml content, if they exist.
Both are treated as "may legitimately not exist" (404 is not an error state
for this module — it's a valid finding).
"""

import requests

REQUEST_TIMEOUT = 8
USER_AGENT = "Mozilla/5.0 (WebReconFramework/1.0; +authorized-recon-use)"


def _fetch_text_file(base_url: str, path: str, cap: int = 4000) -> dict:
    try:
        resp = requests.get(f"{base_url}{path}", headers={"User-Agent": USER_AGENT}, timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            return {"ok": True, "found": True, "content": resp.text[:cap]}
        return {"ok": True, "found": False, "status_code": resp.status_code}
    except requests.exceptions.Timeout:
        return {"ok": False, "error": f"Request to {path} timed out"}
    except Exception as e:
        return {"ok": False, "error": f"Request to {path} failed: {e}"}


def get_robots_txt(base_url: str) -> dict:
    return _fetch_text_file(base_url, "/robots.txt")


def get_sitemap_xml(base_url: str) -> dict:
    return _fetch_text_file(base_url, "/sitemap.xml")
