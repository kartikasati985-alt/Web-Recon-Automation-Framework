"""
modules/http_headers.py
------------------------
Responsibility: fetch raw HTTP response headers for a target URL.
This module ONLY collects headers — judging which ones are "missing" or
risky is the job of modules/security_observations.py, kept separate on
purpose so data collection and analysis don't get tangled together.
"""

import requests

REQUEST_TIMEOUT = 8
USER_AGENT = "Mozilla/5.0 (WebReconFramework/1.0; +authorized-recon-use)"


def get_http_headers(url: str) -> dict:
    try:
        resp = requests.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
        return {
            "ok": True,
            "status_code": resp.status_code,
            "final_url": resp.url,
            "headers": dict(resp.headers),
        }
    except requests.exceptions.Timeout:
        return {"ok": False, "error": "HTTP request timed out"}
    except requests.exceptions.ConnectionError as e:
        return {"ok": False, "error": f"Connection failed: {e}"}
    except Exception as e:
        return {"ok": False, "error": f"HTTP request failed: {e}"}
