"""
modules/report_generator.py
------------------------
Responsibility: take the collected findings dict and render it into a
polished, client-ready Markdown report file. This module knows nothing
about HOW the data was collected — it just formats whatever dict it's given.
That separation means the report format can change without touching any
collection module, and vice versa.
"""

from datetime import datetime, timezone


def _fmt_list(items, empty_msg="None found"):
    if not items:
        return f"_{empty_msg}_\n"
    return "\n".join(f"- {item}" for item in items) + "\n"


def _fmt_dict_table(d, empty_msg="No data"):
    if not d:
        return f"_{empty_msg}_\n"
    lines = ["| Field | Value |", "|---|---|"]
    for k, v in d.items():
        lines.append(f"| {k} | {v} |")
    return "\n".join(lines) + "\n"


def generate_markdown_report(target: str, results: dict) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = []

    lines.append(f"# Reconnaissance Report — {target}")
    lines.append(f"*Generated: {now}*\n")
    lines.append("> This report was produced by an automated recon framework using only "
                  "publicly available information (WHOIS, DNS, HTTP headers, TLS certificate, "
                  "robots.txt/sitemap.xml). No intrusive scanning, exploitation, or unauthorized "
                  "access was performed.\n")
    lines.append("---\n")

    # --- WHOIS ---
    lines.append("## 1. WHOIS Information")
    whois = results.get("whois", {})
    if whois.get("ok"):
        lines.append(_fmt_dict_table({
            "Domain": whois.get("domain_name"),
            "Registrar": whois.get("registrar"),
            "Creation Date": whois.get("creation_date"),
            "Expiration Date": whois.get("expiration_date"),
            "Updated Date": whois.get("updated_date"),
            "Name Servers": ", ".join(whois.get("name_servers") or []) if isinstance(whois.get("name_servers"), list) else whois.get("name_servers"),
            "Status": whois.get("status"),
            "Organization": whois.get("org"),
            "Country": whois.get("country"),
        }))
    else:
        lines.append(f"⚠️ {whois.get('error', 'WHOIS lookup unavailable')}\n")

    # --- IP & Geolocation ---
    lines.append("## 2. IP Address & Geolocation")
    ip_data = results.get("ip", {})
    geo_data = results.get("geo", {})
    if ip_data.get("ok"):
        lines.append(f"**Resolved IP:** `{ip_data.get('ip')}`\n")
        if geo_data.get("ok"):
            lines.append(_fmt_dict_table({
                "Country": geo_data.get("country"),
                "Region": geo_data.get("regionName"),
                "City": geo_data.get("city"),
                "ISP": geo_data.get("isp"),
                "Organization": geo_data.get("org"),
                "ASN": geo_data.get("as"),
            }))
        else:
            lines.append(f"⚠️ {geo_data.get('error', 'Geolocation unavailable')}\n")
    else:
        lines.append(f"⚠️ {ip_data.get('error', 'IP resolution failed')}\n")

    # --- DNS ---
    lines.append("## 3. DNS Records")
    dns_data = results.get("dns", {})
    if dns_data.get("ok"):
        for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
            values = dns_data.get(rtype, [])
            lines.append(f"**{rtype}:**")
            lines.append(_fmt_list(values, empty_msg="No records"))
        if dns_data.get("_warnings"):
            lines.append("**Warnings during DNS lookup:**")
            lines.append(_fmt_list(dns_data["_warnings"]))
    else:
        lines.append(f"⚠️ {dns_data.get('error', 'DNS lookup unavailable')}\n")

    # --- HTTP Headers ---
    lines.append("## 4. HTTP Response Headers")
    http_data = results.get("http", {})
    if http_data.get("ok"):
        lines.append(f"**Status Code:** {http_data.get('status_code')}  \n**Final URL:** {http_data.get('final_url')}\n")
        lines.append(_fmt_dict_table(http_data.get("headers", {})))
    else:
        lines.append(f"⚠️ {http_data.get('error', 'HTTP request failed')}\n")

    # --- SSL/TLS ---
    lines.append("## 5. SSL/TLS Certificate")
    ssl_data = results.get("ssl", {})
    if ssl_data.get("ok"):
        lines.append(_fmt_dict_table({
            "Issued To (CN)": ssl_data.get("subject", {}).get("commonName"),
            "Issuer": ssl_data.get("issuer", {}).get("organizationName") or ssl_data.get("issuer", {}).get("commonName"),
            "Valid From": ssl_data.get("valid_from"),
            "Valid Until": ssl_data.get("valid_until"),
            "TLS Version": ssl_data.get("tls_version"),
            "Cipher Suite": ssl_data.get("cipher_suite"),
            "Subject Alt Names": ", ".join(ssl_data.get("subject_alt_names", [])[:10]),
        }))
    else:
        lines.append(f"⚠️ {ssl_data.get('error', 'SSL check unavailable')}\n")

    # --- robots.txt / sitemap.xml ---
    lines.append("## 6. robots.txt")
    robots = results.get("robots", {})
    if robots.get("ok") and robots.get("found"):
        lines.append("```\n" + robots.get("content", "")[:1500] + "\n```\n")
    elif robots.get("ok"):
        lines.append(f"_Not found (HTTP {robots.get('status_code')})_\n")
    else:
        lines.append(f"⚠️ {robots.get('error', 'robots.txt fetch failed')}\n")

    lines.append("## 7. sitemap.xml")
    sitemap = results.get("sitemap", {})
    if sitemap.get("ok") and sitemap.get("found"):
        lines.append("```xml\n" + sitemap.get("content", "")[:1500] + "\n```\n")
    elif sitemap.get("ok"):
        lines.append(f"_Not found (HTTP {sitemap.get('status_code')})_\n")
    else:
        lines.append(f"⚠️ {sitemap.get('error', 'sitemap.xml fetch failed')}\n")

    # --- Security Observations ---
    lines.append("## 8. Security Observations")
    sec = results.get("security", {})
    observations = sec.get("observations", [])
    lines.append(_fmt_list(observations))
    if sec.get("present_headers"):
        lines.append(f"**Security headers present:** {', '.join(sec['present_headers'])}\n")

    lines.append("---")
    lines.append(f"*End of report for {target}. Findings are based solely on public, passive reconnaissance sources.*")

    return "\n".join(lines)
