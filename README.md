# AI/MCP Readiness & security.txt Auditor (llms.txt, robots)

Deterministic audit of any public HTTPS domain (origin) for AI/MCP readiness and security discovery:

1. **MCP server card** - `/.well-known/mcp/server-card.json` must be valid JSON with `name` and a non-empty `tools` array.
2. **llms.txt / llms-full.txt** - `/llms.txt` and `/llms-full.txt` must return HTTP 200 with a non-HTML text/markdown body.
3. **security.txt** - `/.well-known/security.txt` per RFC 9116: `Contact:` field plus `Expires:` date freshness check.
4. **robots.txt AI crawlers** - rules for `GPTBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended` reported as `ALLOWED` / `BLOCKED` / `UNSPECIFIED`.
5. **Security headers** - `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` on the homepage response.

Output per domain: deterministic `aiReadinessScore` (0-100), `securityScore` (0-100), exact `recommendations[]`. Heuristic over fetched discovery files + headers - no conformance proof. Manual review required.

## Input

```json
{
  "urls": ["https://example.com"],
  "maxConcurrency": 5,
  "timeoutSeconds": 10,
  "respectRobotsTxt": true,
  "maxTargets": 200,
  "maxTotalChargeUsd": 0
}
```

- `urls`: public HTTPS domains/URLs. Bare domains are upgraded to `https://`. SSRF-hardened fetching: private/loopback/link-local/CGNAT/metadata IPs, credentials, non-443 ports and internal hosts are hard-blocked; DNS is pinned with TLS SNI verification; every redirect hop is re-validated; polite identifying User-Agent; strict 10s timeout (configurable, hard cap 30s); robots.txt (RFC 9309) respected; bot walls/CAPTCHAs never bypassed.
- `inlinePages`: `[{url, files:{serverCard,llmsTxt,llmsFullTxt,securityTxt,robotsTxt,headers}}]` audited in-memory with no network and no billing (tests/smoke mode).

## Output

- **Dataset (overview):** one row per domain - status, both scores, recommendation count, billing status.
- `DOMAIN_AUDIT.csv` - one row per domain (UTF-8 BOM, OWASP CWE-1236 safe, `text/csv`).
- `RECOMMENDATIONS.csv` - one row per actionable recommendation with domain scores.
- `AUDIT_SUMMARY.json` - aggregate counts and PPE billing summary.
- `AUDIT_REPORT.html` / `AUDIT_REPORT.txt` - printable reports.

## Pricing - Pay-Per-Event

| Event | Price (USD) | When charged |
| --- | --- | --- |
| `apify-actor-start` | platform minimum | Never charged by this Actor code |
| `domain-audited` | 0.05 USD | Only after a domain was successfully fetched and audited (50 USD / 1,000 domains) |

Never billed: `SSRF_BLOCKED`, `INVALID_URL`, `SKIPPED_ROBOTS`, `BOT_WALL`, `FETCH_ERROR`, `BUDGET_SKIPPED`, and all inline/local audits. Local runs without Apify PPE environment use a safe no-charge fallback in the charge tracker.

## Security

- SSRF-hardened fetching (see `src/http_guard.py`): HTTPS/443 only, no embedded credentials, private/loopback/link-local/CGNAT/benchmark/metadata IPs blocked, DNS resolved once and pinned with TLS SNI + certificate verification, every redirect hop re-validated, response sizes capped, gzip-bomb safe.
- robots.txt respected; bot walls and CAPTCHAs are never bypassed.
- Outputs redact secret-shaped strings and emails; CSV cells neutralize formula injection.

## Local run

```bash
pip install -r requirements.txt
python3 -m src --local-input input.json --out-dir ./out
python3 -m pytest tests/ -q
```

## Repository

github.com/Liebreich-Software/apify-mcp-ai-readiness-auditor
