"""Deterministic AI/MCP readiness + security audit on fetched files (stdlib only).

Checks per origin (https://host):
  1. /.well-known/mcp/server-card.json - valid JSON with name + tools fields.
  2. /llms.txt and /llms-full.txt - HTTP 200, non-HTML markdown/text body.
  3. /.well-known/security.txt - RFC 9116 Contact: + Expires: freshness.
  4. /robots.txt AI crawler rules for GPTBot, ClaudeBot, PerplexityBot,
     Google-Extended: ALLOWED / BLOCKED / UNSPECIFIED.
  5. HTTP security headers on the homepage response:
     Content-Security-Policy, Strict-Transport-Security,
     X-Content-Type-Options, Referrer-Policy, Permissions-Policy.

aiReadinessScore (0-100): MCP card 30, llms.txt 25, llms-full.txt 15,
security.txt 20, robots AI posture 10.
securityScore (0-100): security.txt Contact 30, Expires freshness 20,
HSTS 15, CSP 15, X-Content-Type-Options 10, Referrer-Policy 5,
Permissions-Policy 5.
recommendations[]: exact strings derived from the checks above (every
missing/failed/invalid item produces exactly one recommendation).

is_html_body() is the shared soft-404 guard: a text/markdown endpoint that
returns an HTML error page is scored as missing/body-invalid, never as found.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import urllib.parse
from typing import Any

AI_CRAWLERS = ("GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended")
SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


def is_html_body(text: str, content_type: str = "") -> bool:
    """True if a body/content-type pair looks like an HTML document."""
    ctype = (content_type or "").lower()
    if "text/html" in ctype or "application/xhtml+xml" in ctype:
        return True
    head = (text or "")[:4096].lstrip().lower()
    return head.startswith(("<!doctype html", "<html", "<html>", "<head", "<body")) or "<html" in head[:512]


def _header(headers: dict[str, str] | None, name: str) -> str:
    if not headers:
        return ""
    for k, v in headers.items():
        if k.lower() == name.lower():
            return str(v or "")
    return ""


def _file_meta(fetched: dict[str, Any] | None) -> dict[str, Any]:
    f = fetched or {}
    return {
        "status": f.get("status"),
        "contentType": f.get("contentType"),
        "errorCode": f.get("errorCode"),
        "bodyBytes": f.get("bodyBytes"),
    }


def _is_found(f: dict[str, Any] | None) -> bool:
    return bool(f) and f.get("status") == 200 and bool((f.get("text") or "").strip())


def parse_robot_rules(robots_text: str | None) -> dict[str, str]:
    """Per-AI-crawler ALLOWED/BLOCKED/UNSPECIFIED from robots.txt groups.

    A group matches on its User-agent lines (case-insensitive, * = wildcard).
    BLOCKED iff the matching group disallows that bot on /. UNSPECIFIED
    when no group mentions the bot (fallback * group alone does not count).
    """
    result: dict[str, str] = {bot: "UNSPECIFIED" for bot in AI_CRAWLERS}
    if not robots_text or not robots_text.strip():
        return result
    # Split into groups: one or more User-agent lines, then rule lines.
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    agents: list[str] = []
    rules: list[tuple[str, str]] = []

    def _flush() -> None:
        if agents:
            groups.append((list(agents), list(rules)))

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = val.strip()
        if key == "user-agent":
            if rules:
                _flush()
                agents.clear()
                rules.clear()
            agents.append(val.lower())
        elif key in ("allow", "disallow") and agents:
            rules.append((key, val))
    _flush()

    for bot in AI_CRAWLERS:
        bot_low = bot.lower()
        verdict: str | None = None
        for agents_g, rules_g in groups:
            is_specific = bot_low in agents_g
            is_wildcard = "*" in agents_g
            if not (is_specific or is_wildcard):
                continue
            disallows = [v for k, v in rules_g if k == "disallow"]
            allows = [v for k, v in rules_g if k == "allow"]
            blocked_here = any(
                (d == "" and False) or (d != "" and ("/".startswith(d) or d == "/"))
                for d in disallows
            )
            # Empty Disallow: means allow-all for that group.
            if any(d == "/" for d in disallows):
                blocked_here = True
            allowed_here = any(a in ("/", "") or "/".startswith(a) for a in allows)
            if is_specific:
                # Longest matching rule wins; tie -> BLOCKED is the honest read.
                if any(d == "/" for d in disallows) and not any(a == "/" for a in allows):
                    verdict = "BLOCKED"
                elif blocked_here and not allowed_here:
                    verdict = "BLOCKED"
                elif allowed_here or not disallows:
                    verdict = "ALLOWED"
                else:
                    verdict = "BLOCKED"
                break
            if verdict is None:
                if any(d == "/" for d in disallows) and not any(a == "/" for a in allows):
                    verdict = "BLOCKED"
                elif blocked_here and not allowed_here:
                    verdict = "BLOCKED"
        if verdict is not None:
            result[bot] = verdict
    return result


_EXPIRES_RE = re.compile(r"^Expires:\s*(.+)$", re.I | re.M)
_CONTACT_RE = re.compile(r"^Contact:\s*(.+)$", re.I | re.M)


def _parse_expires_date(value: str) -> dt.datetime | None:
    v = value.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d"):
        try:
            parsed = dt.datetime.strptime(v, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc)
        except ValueError:
            continue
    try:
        parsed_iso = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
        if parsed_iso.tzinfo is None:
            parsed_iso = parsed_iso.replace(tzinfo=dt.timezone.utc)
        return parsed_iso.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def audit_fetched(
    fetched: dict[str, Any] | None,
    *,
    now: dt.datetime,
) -> dict[str, Any]:
    """Score one origin from its fetched files.

    `fetched` keys: serverCard, llmsTxt, llmsFullTxt, securityTxt,
    robotsTxt - each None or {status, text, headers, contentType, errorCode,
    bodyBytes}. Homepage headers under key "headers".
    """
    fetched = fetched or {}
    now_utc = now.astimezone(dt.timezone.utc)
    recs: list[str] = []
    checks: dict[str, Any] = {}

    # --- 1. MCP server card ---
    card = fetched.get("serverCard")
    card_found = _is_found(card)
    card_valid = False
    card_name: str | None = None
    card_tools_count: int | None = None
    card_error: str | None = None
    if card_found:
        if is_html_body(card.get("text") or "", card.get("contentType") or ""):
            card_error = "HTML_BODY"
            recs.append("Publish a valid JSON MCP server card at /.well-known/mcp/server-card.json (currently returns HTML).")
        else:
            try:
                data = json.loads(card.get("text") or "")
            except (ValueError, TypeError):
                card_error = "INVALID_JSON"
                recs.append("Fix /.well-known/mcp/server-card.json: body is not valid JSON.")
            else:
                if not isinstance(data, dict):
                    card_error = "NOT_AN_OBJECT"
                    recs.append("Fix /.well-known/mcp/server-card.json: top-level JSON value must be an object with name and tools.")
                else:
                    card_name = str(data.get("name") or "") or None
                    tools = data.get("tools")
                    card_tools_count = len(tools) if isinstance(tools, list) else None
                    if not card_name:
                        recs.append("Add a name field to /.well-known/mcp/server-card.json.")
                    if not isinstance(tools, list):
                        recs.append("Add a tools array to /.well-known/mcp/server-card.json.")
                    elif len(tools) == 0:
                        recs.append("List at least one tool in the tools array of /.well-known/mcp/server-card.json.")
                    card_valid = bool(card_name) and isinstance(tools, list) and len(tools) > 0
                    if card_valid:
                        card_error = None
                    elif card_error is None:
                        card_error = "MISSING_FIELDS"
    else:
        card_error = (card or {}).get("errorCode") or f"HTTP_{ (card or {}).get('status') }" if card else "NOT_FETCHED"
        recs.append("Publish an MCP server card at /.well-known/mcp/server-card.json with name and tools fields.")
    checks["serverCard"] = {
        **_file_meta(card),
        "valid": card_valid,
        "error": card_error,
        "name": card_name,
        "toolsCount": card_tools_count,
    }
    ai_score = 30 if card_valid else 0

    # --- 2. llms.txt / llms-full.txt ---
    for key, label, path, points in (
        ("llmsTxt", "llmsTxt", "/llms.txt", 25),
        ("llmsFullTxt", "llmsFullTxt", "/llms-full.txt", 15),
    ):
        f = fetched.get(key)
        ok = False
        err: str | None = None
        if _is_found(f):
            if is_html_body(f.get("text") or "", f.get("contentType") or ""):
                err = "HTML_BODY"
                recs.append(f"Replace the HTML body at {path} with plain-text/markdown llms instructions (non-HTML, HTTP 200).")
            else:
                ok = True
        else:
            err = (f or {}).get("errorCode") or (f"HTTP_{(f or {}).get('status')}" if f else "NOT_FETCHED")
            if f and f.get("status") == 200 and not (f.get("text") or "").strip():
                err = "EMPTY_BODY"
            recs.append(f"Publish {path} (HTTP 200, plain-text/markdown, non-HTML body).")
        checks[label] = {**_file_meta(f), "valid": ok, "error": err}
        if ok:
            ai_score += points

    # --- 3. security.txt (RFC 9116) ---
    sec = fetched.get("securityTxt")
    sec_found = _is_found(sec)
    sec_html = bool(sec_found and is_html_body(sec.get("text") or "", sec.get("contentType") or ""))
    sec_text = (sec.get("text") or "") if (sec_found and not sec_html) else ""
    contact_m = _CONTACT_RE.search(sec_text)
    expires_m = _EXPIRES_RE.search(sec_text)
    contact = contact_m.group(1).strip() if contact_m else None
    expires_raw = expires_m.group(1).strip() if expires_m else None
    expires_dt = _parse_expires_date(expires_raw) if expires_raw else None
    sec_expired = bool(expires_dt is not None and expires_dt <= now_utc)
    sec_fresh = bool(expires_dt is not None and expires_dt > now_utc)
    sec_error: str | None = None
    if not sec_found:
        sec_error = (sec or {}).get("errorCode") or (f"HTTP_{(sec or {}).get('status')}" if sec else "NOT_FETCHED")
        recs.append("Publish /.well-known/security.txt (RFC 9116) with Contact: and Expires: fields.")
    elif sec_html:
        sec_error = "HTML_BODY"
        recs.append("Replace the HTML body at /.well-known/security.txt with RFC 9116 plain text (Contact: and Expires: fields).")
    else:
        if not contact:
            recs.append("Add a Contact: field to /.well-known/security.txt (RFC 9116).")
        if not expires_raw:
            recs.append("Add an Expires: field to /.well-known/security.txt (RFC 9116).")
        elif expires_dt is None:
            recs.append("Fix the Expires: date in /.well-known/security.txt (expected ISO 8601 date).")
        elif sec_expired:
            recs.append("Renew the expired Expires: date in /.well-known/security.txt (past its expiry date).")
        if not contact and not expires_raw:
            sec_error = "MISSING_FIELDS"
        elif not expires_raw or expires_dt is None:
            sec_error = "INVALID_EXPIRES"
        elif not contact:
            sec_error = "MISSING_CONTACT"
        elif sec_expired:
            sec_error = "EXPIRED"
    checks["securityTxt"] = {
        **_file_meta(sec),
        "valid": bool(sec_found and not sec_html),
        "error": sec_error,
        "contact": contact,
        "expires": expires_raw,
        "expiresParsed": expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if expires_dt else None,
        "expired": sec_expired,
        "fresh": sec_fresh,
    }
    if sec_found and not sec_html:
        if contact:
            ai_score += 10
        if sec_fresh:
            ai_score += 10

    # --- 4. robots.txt AI crawlers ---
    robots = fetched.get("robotsTxt")
    robots_text = (robots.get("text") or "") if _is_found(robots) and not is_html_body(robots.get("text") or "", robots.get("contentType") or "") else ""
    robots_status_code = (robots or {}).get("status")
    robot_rules = parse_robot_rules(robots_text) if robots_text else {b: "UNSPECIFIED" for b in AI_CRAWLERS}
    checks["robotsTxt"] = {
        **_file_meta(robots),
        "aiCrawlers": robot_rules,
        "robotsFound": bool(robots_text),
    }
    blocked_any = any(v == "BLOCKED" for v in robot_rules.values())
    if not robots_text:
        recs.append("Publish /robots.txt and decide AI crawler access (GPTBot, ClaudeBot, PerplexityBot, Google-Extended).")
    elif blocked_any:
        blocked = ", ".join(b for b in AI_CRAWLERS if robot_rules[b] == "BLOCKED")
        recs.append(f"Review /robots.txt: BLOCKED AI crawlers: {blocked} (ALLOWED/BLOCKED/UNSPECIFIED per crawler).")
    if robots_text and not blocked_any:
        ai_score += 10

    # --- 5. Security headers (homepage response) ---
    headers = fetched.get("headers") or {}
    header_checks: dict[str, bool] = {}
    for name in SECURITY_HEADERS:
        header_checks[name] = bool(_header(headers, name).strip())
    checks["securityHeaders"] = header_checks
    header_recs = {
        "content-security-policy": "Send a Content-Security-Policy header on the homepage response.",
        "strict-transport-security": "Send a Strict-Transport-Security header on the homepage response.",
        "x-content-type-options": "Send an X-Content-Type-Options: nosniff header on the homepage response.",
        "referrer-policy": "Send a Referrer-Policy header on the homepage response.",
        "permissions-policy": "Send a Permissions-Policy header on the homepage response.",
    }
    for name in SECURITY_HEADERS:
        if not header_checks[name]:
            recs.append(header_recs[name])

    security_score = 0
    if sec_found and not sec_html and contact:
        security_score += 30
    if sec_fresh:
        security_score += 20
    if header_checks["strict-transport-security"]:
        security_score += 15
    if header_checks["content-security-policy"]:
        security_score += 15
    if header_checks["x-content-type-options"]:
        security_score += 10
    if header_checks["referrer-policy"]:
        security_score += 5
    if header_checks["permissions-policy"]:
        security_score += 5

    ai_score = max(0, min(100, ai_score))
    security_score = max(0, min(100, security_score))
    return {
        "checks": checks,
        "aiReadinessScore": ai_score,
        "securityScore": security_score,
        "recommendations": recs,
    }
