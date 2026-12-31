"""CWE-1236 safe CSV builders and text/HTML reports for AI/MCP Readiness Auditor (stdlib only)."""

from __future__ import annotations

import csv
import html
import io
import json
import re
from typing import Any

_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{8,}|Bearer\s+[A-Za-z0-9._-]{8,})",
    flags=re.I,
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def scrub_secrets(value: Any) -> str:
    s = "" if value is None else str(value)
    s = _SECRET_RE.sub("[REDACTED]", s)
    s = _EMAIL_RE.sub("[REDACTED_EMAIL]", s)
    return s


def safe_csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        raw = ", ".join(str(x) for x in value)
    elif isinstance(value, dict):
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        raw = str(value)
    s = scrub_secrets(raw).replace("\r", " ").replace("\n", " ")
    if s and (s[0] in ("=", "+", "-", "@", "\t") or s.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + s
    return s


def _write_csv(headers: list[str], rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow([safe_csv_cell(row.get(h, "")) for h in headers])
    return "\ufeff" + buf.getvalue()


def _crawler(rec: dict[str, Any], bot: str) -> str:
    checks = rec.get("checks") or {}
    robots = checks.get("robotsTxt") or {}
    return str((robots.get("aiCrawlers") or {}).get(bot, ""))


def build_domains_csv(records: list[dict[str, Any]]) -> str:
    headers = [
        "target", "finalUrl", "status", "auditedAt", "aiReadinessScore", "securityScore",
        "recommendationCount", "gptbot", "claudebot", "perplexitybot", "googleExtended",
        "billedEvent", "errorMessage",
    ]
    rows = []
    for r in records:
        rows.append(
            {
                "target": r.get("target", ""),
                "finalUrl": r.get("finalUrl"),
                "status": r.get("status", ""),
                "auditedAt": r.get("auditedAt", ""),
                "aiReadinessScore": r.get("aiReadinessScore"),
                "securityScore": r.get("securityScore"),
                "recommendationCount": len(r.get("recommendations") or []),
                "gptbot": _crawler(r, "GPTBot"),
                "claudebot": _crawler(r, "ClaudeBot"),
                "perplexitybot": _crawler(r, "PerplexityBot"),
                "googleExtended": _crawler(r, "Google-Extended"),
                "billedEvent": r.get("billedEvent"),
                "errorMessage": r.get("errorMessage"),
            }
        )
    return _write_csv(headers, rows)


def build_recommendations_csv(records: list[dict[str, Any]]) -> str:
    headers = ["target", "finalUrl", "aiReadinessScore", "securityScore", "recommendation"]
    rows: list[dict[str, Any]] = []
    for r in records:
        for rec in r.get("recommendations") or []:
            rows.append(
                {
                    "target": r.get("target", ""),
                    "finalUrl": r.get("finalUrl"),
                    "aiReadinessScore": r.get("aiReadinessScore"),
                    "securityScore": r.get("securityScore"),
                    "recommendation": rec,
                }
            )
    return _write_csv(headers, rows)


def render_text_report(summary: dict[str, Any], records: list[dict[str, Any]]) -> str:
    c = summary.get("counts", {})
    lines = [
        "AI/MCP Readiness Auditor - MCP server card, llms.txt, security.txt, robots AI crawlers, security headers",
        f"Audit date: {summary.get('auditDate')}",
        f"Targets={c.get('totalTargets', 0)} audited={c.get('audited', 0)} "
        f"avgAiScore={c.get('avgAiReadinessScore')} avgSecurityScore={c.get('avgSecurityScore')} "
        f"recommendations={c.get('totalRecommendations', 0)} billed={c.get('billedCount', 0)}",
        "",
    ]
    for r in records:
        lines.append(
            f"[{r.get('status')}] {r.get('target')} ai={r.get('aiReadinessScore')} "
            f"security={r.get('securityScore')} recommendations={len(r.get('recommendations') or [])} billed={r.get('billedEvent')}"
        )
        for rec in r.get("recommendations") or []:
            lines.append(f"  - {rec}")
    return "\n".join(lines) + "\n"


_CSS = (
    "body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;"
    "margin:0;padding:24px;background:#f8f9fb;color:#0f172a;line-height:1.45}"
    ".wrap{max-width:1180px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:28px}"
    "h1{margin:0 0 6px;font-size:24px;letter-spacing:-0.01em}"
    ".sub{color:#475569;font-size:14px;margin:0 0 20px}"
    ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0 24px}"
    ".kpi{border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px;background:#f8fafc}"
    ".kpi .lbl{font-size:11px;text-transform:uppercase;color:#64748b;letter-spacing:0.04em}"
    ".kpi .val{font-size:22px;font-weight:700;margin-top:4px;color:#0f172a}"
    "table{width:100%;border-collapse:collapse;font-size:13px;margin:12px 0 22px}"
    "th,td{border-bottom:1px solid #e2e8f0;padding:8px 10px;text-align:left;vertical-align:top}"
    "th{background:#f1f5f9;font-weight:600;color:#334155;font-size:12px}"
    ".score-ai{color:#1d4ed8}.score-sec{color:#0f172a}"
    ".note{background:#eff6ff;border-left:4px solid #1d4ed8;padding:10px 14px;font-size:12.5px;color:#1e3a8a;margin:14px 0}"
    ".foot{font-size:12px;color:#64748b;margin-top:20px;border-top:1px solid #e2e8f0;padding-top:12px}"
)


def render_html_report(summary: dict[str, Any], records: list[dict[str, Any]]) -> str:
    c = summary.get("counts", {})
    rows: list[str] = []
    for r in records:
        recs = r.get("recommendations") or []
        if recs:
            rec_text = "<br>".join(html.escape(str(x))[:220] for x in recs)
        else:
            rec_text = "No recommendations."
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(r.get('target', '')))[:80]}<br>{html.escape(str(r.get('status', '')))}</td>"
            f"<td class='score-ai'>{html.escape(str(r.get('aiReadinessScore', '')))}</td>"
            f"<td class='score-sec'>{html.escape(str(r.get('securityScore', '')))}</td>"
            f"<td>{rec_text}</td>"
            "</tr>"
        )
    body = "".join(rows) if rows else "<tr><td colspan='4'>No domains audited.</td></tr>"
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n"
        f"<title>AI/MCP Readiness Report - {html.escape(str(summary.get('auditDate', '')))}</title>\n"
        f"<style>{_CSS}</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        "<h1>AI/MCP Readiness Auditor</h1>\n"
        f"<p class=\"sub\">Audit date: {html.escape(str(summary.get('auditDate', '')))} - MCP server card, llms.txt / llms-full.txt, "
        "security.txt (RFC 9116), robots.txt AI crawler rules, HTTP security headers.</p>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi\"><div class=\"lbl\">Targets</div><div class=\"val\">{c.get('totalTargets', 0)}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Audited</div><div class=\"val\">{c.get('audited', 0)}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Avg AI score</div><div class=\"val\">{c.get('avgAiReadinessScore')}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Avg security score</div><div class=\"val\">{c.get('avgSecurityScore')}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Recommendations</div><div class=\"val\">{c.get('totalRecommendations', 0)}</div></div>"
        "</div>\n"
        "<table><thead><tr><th>Domain</th><th>AI readiness</th><th>Security</th><th>Recommendations</th></tr></thead>"
        f"<tbody>{body}</tbody></table>\n"
        "<p class=\"note\">Scores are deterministic heuristics over fetched discovery files and response headers. "
        "A high score does not prove MCP conformance or security.txt correctness beyond the fields checked. Manual review required.</p>\n"
        "<p class=\"foot\">Generated by apify-mcp-ai-readiness-auditor. No secrets collected; page text truncated.</p>\n"
        "</div>\n</body>\n</html>\n"
    )
