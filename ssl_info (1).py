"""
modules/ssl_info.py
------------------------
Responsibility: perform a direct TLS handshake and extract certificate
details (issuer, validity window, SANs). Uses the stdlib ssl module only —
no extra dependency for something this small.
"""

import ssl
import socket

TIMEOUT = 8


def get_ssl_info(domain: str, port: int = 443) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()

        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        san = [entry[1] for entry in cert.get("subjectAltName", [])]

        return {
            "ok": True,
            "issuer": issuer,
            "subject": subject,
            "valid_from": cert.get("notBefore"),
            "valid_until": cert.get("notAfter"),
            "subject_alt_names": san,
            "serial_number": cert.get("serialNumber"),
            "cipher_suite": cipher[0] if cipher else None,
            "tls_version": cipher[1] if cipher else None,
        }
    except socket.timeout:
        return {"ok": False, "error": "Connection timed out during TLS handshake"}
    except ssl.SSLError as e:
        return {"ok": False, "error": f"TLS handshake failed: {e}"}
    except socket.gaierror as e:
        return {"ok": False, "error": f"Could not resolve host for TLS connection: {e}"}
    except ConnectionRefusedError:
        return {"ok": False, "error": f"Connection refused on port {port} (site may not serve HTTPS)"}
    except Exception as e:
        return {"ok": False, "error": f"SSL check failed: {e}"}
