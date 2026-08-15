"""
modules/ip_geo.py
------------------------
Responsibility: resolve the target's IP address and look up basic public
geolocation / hosting info for it. Two clearly separated steps so a DNS
failure and an ip-api failure are distinguishable in the report.
"""

import socket
import requests

REQUEST_TIMEOUT = 8


def get_ip(domain: str) -> dict:
    """Resolves a domain to its IPv4 address via the OS resolver."""
    try:
        ip = socket.gethostbyname(domain)
        return {"ok": True, "ip": ip}
    except socket.gaierror as e:
        return {"ok": False, "error": f"Could not resolve domain to an IP: {e}"}


def get_geolocation(ip: str) -> dict:
    """Looks up basic geolocation / hosting info for an IP using the free
    ip-api.com public endpoint. Rate limited to ~45 req/min on the free tier."""
    if not ip:
        return {"ok": False, "error": "No IP provided"}
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,query",
            timeout=REQUEST_TIMEOUT,
        )
        data = resp.json()
        if data.get("status") == "fail":
            return {"ok": False, "error": data.get("message", "geolocation lookup failed")}
        data["ok"] = True
        return data
    except requests.exceptions.Timeout:
        return {"ok": False, "error": "Geolocation request timed out"}
    except Exception as e:
        return {"ok": False, "error": f"Geolocation lookup failed: {e}"}
