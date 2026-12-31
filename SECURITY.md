# Security Policy

## Reporting

Report vulnerabilities privately via GitHub Security Advisories on this repository. Do not open a public issue with exploit details.

## Design guarantees

- All network fetches use the SSRF-hardened fetcher in `src/http_guard.py`: HTTPS/443 only, embedded credentials rejected, private/loopback/link-local/CGNAT/benchmark/metadata IPs blocked, DNS resolved once and pinned with TLS SNI + certificate verification, every redirect hop re-validated, response sizes capped.
- `robots.txt` (RFC 9309) is respected. Bot walls, CAPTCHAs and 403/429/503 gates are never bypassed; targets are skipped and recorded.
- No token is required, accepted, or stored. No credentials in URLs.
- Outputs redact secret-shaped strings and emails; CSV export neutralizes spreadsheet formula injection (OWASP CWE-1236).
- Pay-Per-Event charging is idempotent per domain and never fires for blocked/skipped/error targets.
