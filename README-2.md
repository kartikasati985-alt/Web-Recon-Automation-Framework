# Web Recon Automation Framework

A modular reconnaissance tool that accepts a target domain and automatically collects publicly available recon data — WHOIS, DNS, IP/geolocation, HTTP headers, SSL/TLS certificate, robots.txt, sitemap.xml — then compiles everything into a client-ready Markdown report.

> ⚠️ **Only run this against domains you own or are explicitly authorized to test.** This tool only performs passive, publicly-available lookups (no port scanning, no exploitation, no intrusive requests) — but authorization is still required before pointing it at any target.

## How to run it

```bash
pip install -r requirements.txt
python main.py example.com
```

Custom output path:
```bash
python main.py example.com --output reports/my_report.md
```

Also save the raw findings as JSON (useful if you want to feed the data into something else later):
```bash
python main.py example.com --json reports/example_raw.json
```

No domain given? It'll prompt you interactively:
```bash
python main.py
```

## What each module does

| Module | Responsibility |
|---|---|
| `modules/whois_lookup.py` | Fetches WHOIS registration data (registrar, creation/expiry, name servers) |
| `modules/dns_records.py` | Resolves A, AAAA, MX, NS, TXT, CNAME records |
| `modules/ip_geo.py` | Resolves the domain to an IP, then looks up geolocation/hosting info for that IP |
| `modules/http_headers.py` | Fetches raw HTTP response headers |
| `modules/ssl_info.py` | Performs a direct TLS handshake and extracts certificate details |
| `modules/robots_sitemap.py` | Fetches `robots.txt` and `sitemap.xml` if they exist |
| `modules/security_observations.py` | The **only** module that makes judgement calls — flags missing security headers (CSP, HSTS, X-Frame-Options, etc.), exposed server banners, weak cookie flags, outdated TLS |
| `modules/report_generator.py` | Formats the collected findings dict into the final Markdown report |
| `main.py` | Orchestrates all modules, handles CLI args, and writes the output file |

## Dependencies / APIs

- [`requests`](https://pypi.org/project/requests/) — HTTP requests (headers, robots.txt, sitemap.xml, geolocation API)
- [`dnspython`](https://pypi.org/project/dnspython/) — DNS resolution
- [`python-whois`](https://pypi.org/project/python-whois/) — WHOIS queries
- [ip-api.com](http://ip-api.com/) — free public API for IP geolocation/hosting info (45 requests/min limit on free tier, no key required)
- Python stdlib `ssl`/`socket` — direct TLS handshake for certificate info (no extra dependency needed for this)

## Architecture note — why it's structured this way

Each module has exactly one job and returns a plain dict with an `"ok": True/False` flag instead of raising exceptions. This was a deliberate choice for two reasons:

1. **Fault isolation.** A dead domain, a timeout, or a WHOIS server that refuses to answer shouldn't stop the DNS lookup or the SSL check from running. Since every module catches its own errors and reports them in its return value, `main.py` can just call each one in sequence and keep going no matter what fails — the "log and continue, never crash" requirement is enforced at the module boundary, not bolted on with a giant try/except around everything.

2. **Separation of collection from judgement.** Every module except `security_observations.py` only reports facts (this header exists, this record resolves to X). `security_observations.py` is the one place that decides whether something is a *problem* (missing HSTS, exposed server banner, etc.). Keeping analysis out of the collection modules means you can change what counts as "risky" without touching how the data is gathered, and vice versa — and `report_generator.py` doesn't need to know anything about security at all, it just formats whatever dict it's handed.

## Limitations

- WHOIS format varies by registrar/TLD — some fields may come back empty even for a valid domain (this is a known quirk of `python-whois`, not a bug in this tool).
- `ip-api.com` free tier is rate-limited (45 req/min); running this against many domains quickly will start failing geolocation lookups.
- Security observations are based on a small set of well-known headers — this is a triage aid, not a substitute for a full header/config audit.
- No JavaScript rendering — pages that build their `<head>` or set headers dynamically via client-side JS won't be reflected accurately.
- SSL check assumes port 443; won't detect certs served on non-standard ports.
