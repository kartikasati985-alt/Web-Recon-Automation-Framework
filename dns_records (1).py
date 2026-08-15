"""
modules/dns_records.py
------------------------
Responsibility: resolve DNS record sets (A, AAAA, MX, NS, TXT, CNAME) for a domain.
Each record type is queried independently so one failure (e.g. no MX record)
never blocks the others.
"""

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]


def get_dns_records(domain: str) -> dict:
    """Returns a dict of {record_type: [values]}. Missing/failed record types
    return an empty list rather than raising, so the report generator never
    has to special-case a crash here."""
    if not HAS_DNSPYTHON:
        return {"ok": False, "error": "dnspython not installed (pip install dnspython)"}

    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    records = {"ok": True}
    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = [str(r.to_text()) for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            records[rtype] = []
        except dns.resolver.NoNameservers:
            records[rtype] = []
        except Exception as e:
            records[rtype] = []
            records.setdefault("_warnings", []).append(f"{rtype} lookup failed: {e}")

    return records
