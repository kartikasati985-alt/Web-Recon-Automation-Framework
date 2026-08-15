"""
modules/whois_lookup.py
------------------------
Responsibility: fetch WHOIS registration data for a domain.
Nothing else in this module touches DNS, HTTP, or SSL — single responsibility.
"""

try:
    import whois as pywhois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False


def get_whois(domain: str) -> dict:
    """Returns WHOIS registration details, or a structured error dict on failure.
    Never raises — callers can always safely read the returned dict."""
    if not HAS_WHOIS:
        return {"ok": False, "error": "python-whois not installed (pip install python-whois)"}

    try:
        w = pywhois.whois(domain)
        if not w or not w.domain_name:
            return {"ok": False, "error": "No WHOIS record returned (domain may not exist or registry blocked query)"}
        return {
            "ok": True,
            "domain_name": w.domain_name,
            "registrar": w.registrar,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "updated_date": str(w.updated_date),
            "name_servers": w.name_servers,
            "status": w.status,
            "org": getattr(w, "org", None),
            "country": getattr(w, "country", None),
        }
    except Exception as e:
        return {"ok": False, "error": f"WHOIS lookup failed: {e}"}
