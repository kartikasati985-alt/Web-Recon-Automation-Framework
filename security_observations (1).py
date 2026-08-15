"""
modules/security_observations.py
------------------------
Responsibility: turn raw HTTP headers + SSL/DNS findings into human-readable
security observations. This is the ONLY module that makes judgement calls —
every other module just collects raw facts. Keeping analysis in one place
means the report generator doesn't have to guess what's "good" or "bad".
"""

IMPORTANT_SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS-only connections (protects against downgrade/MITM attacks)",
    "Content-Security-Policy": "Restricts what scripts/resources can load (mitigates XSS)",
    "X-Frame-Options": "Prevents clickjacking via iframes",
    "X-Content-Type-Options": "Prevents MIME-type sniffing attacks",
    "Referrer-Policy": "Controls how much referrer info leaks to other sites",
    "Permissions-Policy": "Restricts access to browser features (camera, geolocation, etc.)",
}


def analyze_security(http_result: dict, ssl_result: dict) -> dict:
    """Returns a dict with 'observations' (list of finding strings) and
    'missing_headers' / 'present_headers' breakdowns."""
    observations = []
    missing = []
    present = []

    if not http_result.get("ok"):
        observations.append(f"Could not evaluate HTTP security headers: {http_result.get('error', 'unknown error')}")
    else:
        headers = http_result.get("headers", {})
        # Header names are case-insensitive over the wire; normalize for lookup.
        headers_lower = {k.lower(): v for k, v in headers.items()}

        for header, purpose in IMPORTANT_SECURITY_HEADERS.items():
            if header.lower() in headers_lower:
                present.append(header)
            else:
                missing.append(header)
                observations.append(f"Missing '{header}' header — {purpose}")

        server_banner = headers.get("Server")
        if server_banner:
            observations.append(f"Server banner exposed: '{server_banner}' — reveals server software/version to attackers")

        powered_by = headers.get("X-Powered-By")
        if powered_by:
            observations.append(f"'X-Powered-By' header exposed: '{powered_by}' — reveals backend technology")

        cookies = headers.get("Set-Cookie", "")
        if cookies and "Secure" not in cookies:
            observations.append("Cookies set without the 'Secure' flag — may be sent over unencrypted connections")
        if cookies and "HttpOnly" not in cookies:
            observations.append("Cookies set without the 'HttpOnly' flag — accessible to client-side scripts (XSS risk)")

    if not ssl_result.get("ok"):
        observations.append(f"Could not evaluate SSL/TLS: {ssl_result.get('error', 'unknown error')}")
    else:
        tls_version = ssl_result.get("tls_version", "")
        if tls_version and ("1.0" in tls_version or "1.1" in tls_version):
            observations.append(f"Outdated TLS version in use: {tls_version} — should upgrade to TLS 1.2+")

    if not observations:
        observations.append("No obvious header/TLS misconfigurations detected in this basic scan.")

    return {
        "observations": observations,
        "missing_headers": missing,
        "present_headers": present,
    }
