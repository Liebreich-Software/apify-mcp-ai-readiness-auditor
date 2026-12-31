"""Apify Store Actor Entrypoint - AI/MCP Readiness & security.txt Auditor.

Audits origins (https://host) for AI/MCP readiness and security discovery:
  - /.well-known/mcp/server-card.json (valid JSON, name + tools fields)
  - /llms.txt and /llms-full.txt (HTTP 200, non-HTML body)
  - /.well-known/security.txt (RFC 9116 Contact + Expires freshness)
  - /robots.txt AI crawler rules (GPTBot, ClaudeBot, PerplexityBot, Google-Extended)
  - HTTP security headers (CSP, HSTS, X-Content-Type-Options,
    Referrer-Policy, Permissions-Policy)

Deterministic aiReadinessScore (0-100), securityScore (0-100) and exact
recommendations[] per domain.

Supports:
  - Apify Cloud runtime via `apify.Actor` (Pay-Per-Event billing, `Actor.charge`)
  - Local offline/CLI mode via `python3 -m src --local-input input.json --out-dir ./out`

Pay-Per-Event pricing (Apify retired fixed Rental pricing on 2026-09-30):
  - `apify-actor-start`: platform minimum, never charged by this code
  - `domain-audited`:    $0.05 per successfully fetched & audited domain
  - Blocked (`SSRF_BLOCKED`/`INVALID_URL`/`DNS_ERROR`), robots-skipped,
    bot-walled, and fetch-error targets are NEVER billed.

Input:
  - urls: ["https://example.com", ...] (bare domains accepted, upgraded to https://)
  - maxConcurrency: polite parallelism cap (default 5, hard cap 20)
  - timeoutSeconds: per-fetch timeout (default 10, hard cap 30)
  - respectRobotsTxt: robots.txt gate before fetching (default true)
  - inlinePages: [{url, files:{serverCard,llmsTxt,llmsFullTxt,securityTxt,robotsTxt,headers}}]
    audited in-memory, no network, no billing (tests / smoke mode)
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import pathlib
import urllib.parse
from typing import Any, Awaitable, Callable

from .auditor import audit_fetched
from .http_guard import (
    FetchResult,
    FetchSecurityError,
    RobotsCache,
    SSRFError,
    normalize_and_validate_url,
    safe_fetch_https,
)
from .reports import (
    build_domains_csv,
    build_recommendations_csv,
    render_html_report,
    render_text_report,
)

EVENT_DOMAIN_AUDITED = "domain-audited"
EVENT_UNIT_PRICE_USD: dict[str, float] = {EVENT_DOMAIN_AUDITED: 0.05}

MAX_TARGETS_HARD_CAP = 200
AUDITED_STATUSES = ("AUDITED",)

_TEXT_CONTENT_TYPES = ("text/plain", "application/octet-stream", "text/html", "application/json", "text/markdown")


class ChargeTracker:
    """Idempotent PPE charge tracker with optional local USD budget cap."""

    def __init__(
        self,
        charge_fn: Callable[[str, int, str], Awaitable[tuple[int, bool]]] | None = None,
        max_total_charge_usd: float = 0.0,
    ) -> None:
        self._charge_fn = charge_fn
        self._max_usd = max(0.0, float(max_total_charge_usd or 0.0))
        self._charged_keys: set[tuple[str, str]] = set()
        self._counts: dict[str, int] = {EVENT_DOMAIN_AUDITED: 0}
        self._estimated_usd = 0.0
        self._limit_hit = False

    def can_afford(self, event_name: str) -> bool:
        if self._limit_hit:
            return False
        unit = EVENT_UNIT_PRICE_USD.get(event_name, 0.0)
        if self._max_usd <= 0:
            return True
        return (self._estimated_usd + unit) <= self._max_usd + 1e-9

    async def charge_once(self, event_name: str, idempotency_key: str) -> bool:
        key = (event_name, idempotency_key)
        if key in self._charged_keys:
            return True
        if self._limit_hit or not self.can_afford(event_name):
            self._limit_hit = True
            return False
        if self._charge_fn is not None:
            charged_count, hit_limit = await self._charge_fn(event_name, 1, idempotency_key)
            if hit_limit:
                self._limit_hit = True
            if charged_count <= 0:
                return False
        self._charged_keys.add(key)
        self._counts[event_name] = self._counts.get(event_name, 0) + 1
        self._estimated_usd = round(self._estimated_usd + EVENT_UNIT_PRICE_USD.get(event_name, 0.0), 4)
        return True

    def summary(self) -> dict[str, Any]:
        return {
            "eventCounts": dict(self._counts),
            "unitPricesUsd": EVENT_UNIT_PRICE_USD,
            "estimatedGrossUsd": self._estimated_usd,
            "maxTotalChargeUsd": self._max_usd,
            "eventChargeLimitReached": self._limit_hit,
        }


def _now_iso(now: dt.datetime) -> str:
    return now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_targets(actor_input: dict[str, Any]) -> list[str]:
    """Raw URL string targets from `urls`, order-preserving, deduped by canonical host+path."""
    raw_items: list[str] = []
    for item in actor_input.get("urls") or ["https://example.com"]:
        if isinstance(item, str) and item.strip():
            raw_items.append(item.strip())
        elif isinstance(item, dict):
            u = item.get("url")
            if isinstance(u, str) and u.strip():
                raw_items.append(u.strip())
    cap_raw = actor_input.get("maxTargets")
    try:
        cap = int(cap_raw) if cap_raw is not None else MAX_TARGETS_HARD_CAP
    except (TypeError, ValueError):
        cap = MAX_TARGETS_HARD_CAP
    cap = max(1, min(cap, MAX_TARGETS_HARD_CAP))
    seen: set[str] = set()
    out: list[str] = []
    for raw in raw_items:
        try:
            norm, host, _ = normalize_and_validate_url(raw, resolve_dns=False)
            key = norm
        except FetchSecurityError:
            key = f"invalid:{raw}"
        if key in seen:
            continue
        seen.add(key)
        out.append(raw)
        if len(out) >= cap:
            break
    return out


def _origin_of(normalized_url: str) -> str:
    parsed = urllib.parse.urlsplit(normalized_url)
    host = parsed.hostname or ""
    return f"https://{host}"


def _empty_record(target: str, now: dt.datetime) -> dict[str, Any]:
    return {
        "target": target,
        "finalUrl": None,
        "status": "PENDING",
        "auditedAt": _now_iso(now),
        "aiReadinessScore": None,
        "securityScore": None,
        "checks": {},
        "recommendations": [],
        "httpStatus": None,
        "robotsStatus": None,
        "billedEvent": None,
        "errorCode": None,
        "errorMessage": None,
    }


def _apply_audit(record: dict[str, Any], audit: dict[str, Any]) -> None:
    record["aiReadinessScore"] = audit["aiReadinessScore"]
    record["securityScore"] = audit["securityScore"]
    record["checks"] = audit["checks"]
    record["recommendations"] = audit["recommendations"]


def _fetched_from_result(res: FetchResult) -> dict[str, Any]:
    return {
        "status": res.status_code,
        "text": res.text,
        "headers": res.headers,
        "contentType": (res.headers.get("content-type") or "").split(";", 1)[0].strip().lower() or None,
        "errorCode": res.error_code,
        "bodyBytes": res.decompressed_bytes,
    }


def _fetch_origin_files(origin: str, *, timeout_s: float, fetch: Callable[..., FetchResult]) -> tuple[dict[str, Any], int | None, str | None, bool]:
    """Fetch homepage + 5 discovery files. Returns (fetched, http_status, final_url, ok_home)."""
    paths = {
        "serverCard": "/.well-known/mcp/server-card.json",
        "llmsTxt": "/llms.txt",
        "llmsFullTxt": "/llms-full.txt",
        "securityTxt": "/.well-known/security.txt",
        "robotsTxt": "/robots.txt",
    }
    fetched: dict[str, Any] = {}
    home = fetch(origin + "/", timeout_s=timeout_s)
    for key, path in paths.items():
        url = origin + path
        if key == "serverCard":
            res = fetch(url, timeout_s=timeout_s,
                        allowed_content_types=("application/json", "text/plain", "application/octet-stream", "text/html"),
                        allow_empty_ok=True)
        elif key == "robotsTxt":
            res = fetch(url, timeout_s=timeout_s, max_raw_bytes=262_144, max_decompressed_bytes=262_144,
                        allowed_content_types=_TEXT_CONTENT_TYPES, allow_empty_ok=True)
        else:
            res = fetch(url, timeout_s=timeout_s,
                        allowed_content_types=_TEXT_CONTENT_TYPES, allow_empty_ok=True)
        fetched[key] = _fetched_from_result(res)
    fetched["headers"] = home.headers or {}
    return fetched, home.status_code, home.final_url, bool(home.ok)


async def run_audit(
    actor_input: dict[str, Any],
    *,
    now: dt.datetime | None = None,
    charge_fn: Callable[[str, int, str], Awaitable[tuple[int, bool]]] | None = None,
    fetch_fn: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    ref_now = now or dt.datetime.now(dt.timezone.utc)
    fetch = fetch_fn or safe_fetch_https
    try:
        max_concurrency = int(actor_input.get("maxConcurrency", 5) or 5)
    except (TypeError, ValueError):
        max_concurrency = 5
    max_concurrency = max(1, min(max_concurrency, 20))
    try:
        timeout_s = float(actor_input.get("timeoutSeconds", 10) or 10)
    except (TypeError, ValueError):
        timeout_s = 10.0
    timeout_s = max(1.0, min(timeout_s, 30.0))
    respect_robots = bool(actor_input.get("respectRobotsTxt", True))
    max_charge_usd = 0.0
    try:
        max_charge_usd = max(0.0, float(actor_input.get("maxTotalChargeUsd", 0.0) or 0.0))
    except (TypeError, ValueError):
        max_charge_usd = 0.0
    tracker = ChargeTracker(charge_fn=charge_fn, max_total_charge_usd=max_charge_usd)
    robots = RobotsCache(fetcher=fetch) if respect_robots else None
    sem = asyncio.Semaphore(max_concurrency)

    records: list[dict[str, Any]] = []

    # Inline pages: no network, no billing (tests / smoke mode).
    for item in actor_input.get("inlinePages") or []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "https://inline.local/")
        files = item.get("files") if isinstance(item.get("files"), dict) else {}
        fetched: dict[str, Any] = {}
        for key in ("serverCard", "llmsTxt", "llmsFullTxt", "securityTxt", "robotsTxt"):
            entry = files.get(key)
            if isinstance(entry, dict):
                fetched[key] = {
                    "status": entry.get("status", 200),
                    "text": str(entry.get("text", "")),
                    "headers": entry.get("headers") if isinstance(entry.get("headers"), dict) else {},
                    "contentType": entry.get("contentType", ""),
                    "errorCode": entry.get("errorCode"),
                    "bodyBytes": entry.get("bodyBytes", len(str(entry.get("text", "")))),
                }
            elif entry is None:
                fetched[key] = {"status": 404, "text": "", "headers": {}, "contentType": "", "errorCode": "HTTP_404", "bodyBytes": 0}
        fetched["headers"] = files.get("headers") if isinstance(files.get("headers"), dict) else (item.get("headers") if isinstance(item.get("headers"), dict) else {})
        record = _empty_record(url, ref_now)
        audit = audit_fetched(fetched, now=ref_now)
        _apply_audit(record, audit)
        record["finalUrl"] = url
        record["status"] = "AUDITED"
        record["httpStatus"] = 200
        records.append(record)

    targets = collect_targets(actor_input) if ("urls" in actor_input or actor_input.get("urls") is not None) else []
    if not targets and not records:
        targets = ["https://example.com"]

    async def _audit_one(raw: str) -> dict[str, Any]:
        record = _empty_record(raw, ref_now)
        try:
            normalized, entry_host, _ = normalize_and_validate_url(raw, resolve_dns=False)
        except SSRFError as exc:
            record["status"] = "SSRF_BLOCKED"
            record["errorCode"] = "SSRF_BLOCKED"
            record["errorMessage"] = str(exc)
            return record
        except FetchSecurityError as exc:
            record["status"] = "INVALID_URL"
            record["errorCode"] = "INVALID_URL"
            record["errorMessage"] = str(exc)
            return record
        record["target"] = normalized
        origin = _origin_of(normalized)
        async with sem:
            if robots is not None:
                decision = await asyncio.to_thread(robots.check, normalized)
                record["robotsStatus"] = decision.status
                if not decision.allowed:
                    record["status"] = "SKIPPED_ROBOTS"
                    record["errorCode"] = decision.status
                    record["errorMessage"] = decision.note
                    return record
            if not tracker.can_afford(EVENT_DOMAIN_AUDITED):
                record["status"] = "BUDGET_SKIPPED"
                record["errorCode"] = "BUDGET_SKIPPED"
                record["errorMessage"] = "maxTotalChargeUsd budget reached before fetch"
                return record
            fetched, http_status, final_url, home_ok = await asyncio.to_thread(
                _fetch_origin_files, origin, timeout_s=timeout_s, fetch=fetch
            )
            record["httpStatus"] = http_status
            record["finalUrl"] = final_url or normalized
            if http_status in (403, 429, 503) and not home_ok:
                record["status"] = "BOT_WALL"
                record["errorCode"] = "BOT_WALL"
                record["errorMessage"] = f"HTTP {http_status} (rate limit or anti-bot gate - not bypassed)"
                return record
            if http_status is not None and http_status >= 400 and not home_ok:
                # Homepage 404/410 still allows discovery-file scoring only if files exist;
                # treat hard errors as fetch errors and never bill them.
                record["status"] = f"HTTP_{http_status}"
                record["errorCode"] = f"HTTP_{http_status}"
                record["errorMessage"] = f"Homepage HTTP {http_status}"
                return record
            audit = audit_fetched(fetched, now=ref_now)
            _apply_audit(record, audit)
            record["status"] = "AUDITED"
            charged = await tracker.charge_once(EVENT_DOMAIN_AUDITED, normalized)
            record["billedEvent"] = EVENT_DOMAIN_AUDITED if charged else None
            return record

    if targets:
        fetched_records = await asyncio.gather(*[_audit_one(t) for t in targets])
        records.extend(fetched_records)

    records_sorted = sorted(
        records,
        key=lambda r: (
            r["aiReadinessScore"] is None,
            r["aiReadinessScore"] if r["aiReadinessScore"] is not None else 0,
            str(r["target"]),
        ),
    )
    audited = [r for r in records_sorted if r["status"] in AUDITED_STATUSES]
    ai_scores = [r["aiReadinessScore"] for r in audited if isinstance(r["aiReadinessScore"], (int, float))]
    sec_scores = [r["securityScore"] for r in audited if isinstance(r["securityScore"], (int, float))]
    counts: dict[str, Any] = {
        "totalTargets": len(records_sorted),
        "audited": len(audited),
        "avgAiReadinessScore": round(sum(ai_scores) / len(ai_scores), 1) if ai_scores else None,
        "avgSecurityScore": round(sum(sec_scores) / len(sec_scores), 1) if sec_scores else None,
        "totalRecommendations": sum(len(r["recommendations"]) for r in records_sorted),
        "billedCount": sum(1 for r in records_sorted if r["billedEvent"] == EVENT_DOMAIN_AUDITED),
        "byStatus": {},
    }
    for r in records_sorted:
        counts["byStatus"][r["status"]] = counts["byStatus"].get(r["status"], 0) + 1

    summary: dict[str, Any] = {
        "auditDate": ref_now.date().isoformat(),
        "auditedAt": _now_iso(ref_now),
        "counts": counts,
        "billing": tracker.summary(),
        "method": (
            "Deterministic checks over fetched discovery files "
            "(/ .well-known/mcp/server-card.json, /llms.txt, /llms-full.txt, /.well-known/security.txt, "
            "/robots.txt) and homepage security headers. No conformance proof; manual review required."
        ),
    }
    return {
        "datasetItems": records_sorted,
        "summary": summary,
        "domainsCsv": build_domains_csv(records_sorted),
        "recommendationsCsv": build_recommendations_csv(records_sorted),
        "textReport": render_text_report(summary, records_sorted),
        "htmlReport": render_html_report(summary, records_sorted),
    }


async def apify_main() -> None:
    """Run inside Apify Cloud platform runtime."""
    from apify import Actor

    async with Actor:
        actor_input = await Actor.get_input() or {}

        async def _charge(event_name: str, count: int, _idem_key: str) -> tuple[int, bool]:
            try:
                res = await Actor.charge(event_name=event_name, count=count)
            except Exception as exc:
                Actor.log.warning("Actor.charge(%s) failed: %s", event_name, exc)
                return (0, False)
            if res is None:
                return (count, False)
            charged_count = int(getattr(res, "charged_count", count))
            limit_hit = bool(getattr(res, "event_charge_limit_reached", False))
            return (charged_count, limit_hit)

        output = await run_audit(actor_input, charge_fn=_charge)
        if output["datasetItems"]:
            await Actor.push_data(output["datasetItems"])
        await Actor.set_value("DOMAIN_AUDIT.csv", output["domainsCsv"], content_type="text/csv")
        await Actor.set_value("RECOMMENDATIONS.csv", output["recommendationsCsv"], content_type="text/csv")
        await Actor.set_value("AUDIT_SUMMARY.json", output["summary"], content_type="application/json")
        await Actor.set_value("AUDIT_REPORT.html", output["htmlReport"], content_type="text/html")
        await Actor.set_value("AUDIT_REPORT.txt", output["textReport"], content_type="text/plain")
        cnt = output["summary"]["counts"]
        Actor.log.info(
            "Audit complete: targets=%d audited=%d avgAiScore=%s avgSecurityScore=%s recommendations=%d billed=$%.2f",
            cnt["totalTargets"],
            cnt["audited"],
            cnt["avgAiReadinessScore"],
            cnt["avgSecurityScore"],
            cnt["totalRecommendations"],
            output["summary"]["billing"]["estimatedGrossUsd"],
        )


def cli_entry(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI/MCP Readiness Auditor - Apify Actor")
    parser.add_argument("--local-input", help="Run locally using an input JSON file (skips Apify SDK)")
    parser.add_argument("--out-dir", help="Output directory for local mode artifacts")
    parser.add_argument("--today", help="Optional ISO date override (YYYY-MM-DD) for deterministic tests")
    args = parser.parse_args(argv)
    if not args.local_input:
        asyncio.run(apify_main())
        return 0
    inp_path = pathlib.Path(args.local_input)
    actor_input = json.loads(inp_path.read_text(encoding="utf-8"))
    if args.today:
        ref = dt.datetime.combine(dt.date.fromisoformat(args.today), dt.time(12, 0, tzinfo=dt.timezone.utc))
    else:
        ref = dt.datetime.now(dt.timezone.utc)
    out_dir = pathlib.Path(args.out_dir or ".")
    out_dir.mkdir(parents=True, exist_ok=True)
    output = asyncio.run(run_audit(actor_input, now=ref))
    (out_dir / "dataset.json").write_text(json.dumps(output["datasetItems"], indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "AUDIT_SUMMARY.json").write_text(json.dumps(output["summary"], indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "DOMAIN_AUDIT.csv").write_text(output["domainsCsv"], encoding="utf-8")
    (out_dir / "RECOMMENDATIONS.csv").write_text(output["recommendationsCsv"], encoding="utf-8")
    (out_dir / "AUDIT_REPORT.txt").write_text(output["textReport"], encoding="utf-8")
    (out_dir / "AUDIT_REPORT.html").write_text(output["htmlReport"], encoding="utf-8")
    cnt = output["summary"]["counts"]
    print(
        f"DONE targets={cnt['totalTargets']} audited={cnt['audited']} "
        f"avgAiScore={cnt['avgAiReadinessScore']} avgSecurityScore={cnt['avgSecurityScore']} "
        f"recommendations={cnt['totalRecommendations']} status={cnt['byStatus']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_entry())
