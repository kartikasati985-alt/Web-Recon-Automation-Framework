# Write-up: Building the Web Recon Automation Framework

*This is a template — fill it in with your own words based on what you actually built and ran. The brief is explicit that this reflection must be yours, not AI-generated, since you should be able to explain every part if asked.*

## What was hardest to build?

_Some real technical challenges this kind of tool runs into — pick whichever you actually hit and explain in your own words:_
- Making sure one failed module (e.g. a domain with no WHOIS record, or a site with no SSL on port 443) doesn't crash the whole run
- Deciding what counts as a "security observation" vs. just a fact (e.g. is a missing header always bad, or does it depend on context?)
- Handling the fact that not every domain has every record type (MX, sitemap.xml, robots.txt are all optional)
- Formatting inconsistent WHOIS data cleanly across different registrars

## What did you learn about recon while building it?

_A few starting points — write about the ones that actually clicked for you:_
- How much information is exposed passively, without ever touching the target directly (WHOIS, cert transparency, DNS)
- Why separating "data collection" from "security judgement" matters — it's the same principle real recon tools use
- How fragile some of these lookups are in practice (rate limits, inconsistent formats, servers that just don't respond) and why production tools need graceful degradation
- The difference between what a scanner *can* see and what actually matters for risk

## Domain tested

_Note which domain you ran this against for your sample report, and confirm you're authorized to test it (your own site, a domain you control, etc.)_
