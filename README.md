# ReconTool

A Python-based automated reconnaissance tool that performs the early-stage information gathering steps used in real security assessments — built while learning ethical hacking fundamentals.

## What it does

Given a domain, the tool runs through five recon modules in sequence:

1. **WHOIS Lookup** — domain registrar, creation/expiration dates, nameservers
2. **DNS Enumeration** — A, MX, NS, and TXT records
3. **Subdomain Discovery** — brute-forces common subdomain names and checks which resolve
4. **Web Technology Detection** — server software, headers, and basic CMS fingerprinting
5. **Port Scanning** — Nmap-powered scan of ports 1-1024 with service/version detection

This mirrors the **reconnaissance phase** of the cyber kill chain — gathering public information about a target before any further security testing.

## Setup

```bash
pip install python-whois dnspython requests python-nmap
```

You'll also need [Nmap](https://nmap.org/download.html) installed separately and available on your system PATH (the `python-nmap` library is just a wrapper around the actual Nmap binary).

## Usage

```bash
python recon.py
```

You'll be prompted to enter a target domain.

## Example output

```
==================================================
WHOIS INFO for example.com
==================================================
Registrar: ...
Creation Date: ...
...
```

## ⚠️ Responsible use

Only run this tool against domains you own, or have explicit written permission to test. Port scanning and recon against domains you don't control can violate terms of service and, depending on jurisdiction, the law (e.g. the Computer Fraud and Abuse Act in the US, IT Act in India). `scanme.nmap.org` is provided by the Nmap project specifically for legal practice scanning.

## Built while learning

This project was built as a hands-on way to learn reconnaissance concepts — recon, DNS, subdomain enumeration, OSINT, web fingerprinting, and Nmap scanning — by automating each technique rather than just running existing tools manually.

## Roadmap / possible next steps

- Multi-threading for faster subdomain enumeration
- Expanded subdomain wordlist
- JSON/Markdown report export
- Basic vulnerability lookups against detected service versions (CVE matching)
