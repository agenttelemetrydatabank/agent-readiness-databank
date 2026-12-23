#!/usr/bin/env python3
"""Async HTTP probe that scores domains for AI-agent readiness and writes static JSON telemetry."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiofiles
import httpx

USER_AGENT = "AgentReadinessBot/1.0 (+https://github.com)"
DEFAULT_INPUT = Path("data/domains.txt")
DEFAULT_OUTPUT_DIR = Path("docs")
DEFAULT_CONCURRENCY = 100

RATE_LIMIT_HEADER_KEYS = ("x-ratelimit-limit", "ratelimit-limit", "retry-after")
# Domains excluded from the public top_agent_ready_domains showcase list only.
# They stay in the dataset and in all metrics; these are generated/test domains
# whose perfect scores would misrepresent the ranking (added 2026-12-18).
TOP_LIST_EXCLUSIONS = {
    "r2zb9by05ne1mdf3-a.com",
}
CAPTCHA_BODY_MARKERS = (
    "cf-browser-verification",
    "just a moment...",
    "g-recaptcha",
    "h-captcha",
    "cf-turnstile",
    "px-captcha",
    "captcha-delivery",
)
TARGET_ROBOTS_BOTS = {
    "gptbot": "gptbot",
    "claudebot": "claudebot",
    "google-extended": "google_extended",
    "ccbot": "ccbot",
}

# Transport-level failures (no HTTP response received) are retried once and,
# if they still fail, recorded as check_status "unknown" — never as a negative
# result. A check that received any HTTP response is "ok" (definitive).
TRANSPORT_ERRORS = (
    httpx.TimeoutException,
    httpx.ConnectError,
    httpx.RemoteProtocolError,
    httpx.NetworkError,
)


async def fetch_with_retry(
    client: httpx.AsyncClient, url: str
) -> httpx.Response | None:
    """GET a URL, retrying once after a short backoff on transport errors.

    Returns the response (any status code), or None if no response could be
    obtained at all — the caller must treat None as "unknown", not "absent".
    """
    try:
        return await client.get(url)
    except TRANSPORT_ERRORS:
        await asyncio.sleep(0.7)
        try:
            return await client.get(url)
        except Exception:
            return None
    except Exception:
        return None


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_waf_and_captcha(
    status_code: int | None,
    headers: httpx.Headers,
    body_snippet: str,
) -> tuple[str, bool]:
    """Classify WAF vendor and whether a CAPTCHA/interstitial challenge is likely."""
    lower_headers = {k.lower(): v.lower() for k, v in headers.items()}
    body_lower = body_snippet.lower()

    waf_detected = "none"
    if "cf-mitigated" in lower_headers:
        waf_detected = "cloudflare"
    elif "x-datadome" in lower_headers:
        waf_detected = "datadome"
    elif "x-akamai-transformed" in lower_headers:
        waf_detected = "akamai"
    elif "x-sucuri-id" in lower_headers:
        waf_detected = "sucuri"
    elif any(key.startswith("x-px-") for key in lower_headers):
        waf_detected = "perimeterx"
    elif "cloudflare" in lower_headers.get("server", "") and (
        status_code in (403, 503)
        or "cf-browser-verification" in body_lower
        or "just a moment..." in body_lower
    ):
        waf_detected = "cloudflare"

    captcha_likely = (
        "cf-mitigated" in lower_headers
        or any(marker in body_lower for marker in CAPTCHA_BODY_MARKERS)
    )

    return waf_detected, captcha_likely


def parse_robots_txt(content: str) -> dict[str, str]:
    """Parse robots.txt per RFC 9309 grouping rules for key AI crawlers."""
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    current_agents: list[str] = []
    current_rules: list[tuple[str, str]] = []
    in_rules = False

    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue

        field, value = line.split(":", 1)
        field_lower = field.strip().lower()
        value_clean = value.strip()

        if field_lower == "user-agent":
            if in_rules and current_agents:
                groups.append((current_agents, current_rules))
                current_agents = []
                current_rules = []
                in_rules = False
            if value_clean:
                current_agents.append(value_clean.lower())
        elif field_lower in ("allow", "disallow"):
            if current_agents:
                in_rules = True
                current_rules.append((field_lower, value_clean))

    if current_agents:
        groups.append((current_agents, current_rules))

    def evaluate_rules_for_root(rules: list[tuple[str, str]]) -> str:
        """Determine whether root '/' is allowed or disallowed by a rule set."""
        matched_allow_len = -1
        matched_disallow_len = -1
        has_empty_disallow = False

        for directive, path in rules:
            if directive == "disallow" and path == "":
                has_empty_disallow = True
                continue
            if path in ("/", "/*"):
                rule_len = 1
                if directive == "allow":
                    matched_allow_len = max(matched_allow_len, rule_len)
                else:
                    matched_disallow_len = max(matched_disallow_len, rule_len)

        if matched_allow_len == -1 and matched_disallow_len == -1:
            if has_empty_disallow or len(rules) > 0:
                return "allowed"
            return "unspecified"

        # Per RFC 9309, on equal match length Allow takes precedence over Disallow
        if matched_allow_len >= matched_disallow_len:
            return "allowed"
        return "disallowed"

    results: dict[str, str] = {}
    for ua_name, output_key in TARGET_ROBOTS_BOTS.items():
        specific_rules: list[tuple[str, str]] = []
        wildcard_rules: list[tuple[str, str]] = []

        for agents, rules in groups:
            if ua_name in agents:
                specific_rules.extend(rules)
            elif "*" in agents:
                wildcard_rules.extend(rules)

        if specific_rules:
            results[output_key] = evaluate_rules_for_root(specific_rules)
        elif wildcard_rules:
            results[output_key] = evaluate_rules_for_root(wildcard_rules)
        else:
            results[output_key] = "unspecified"

    return results


async def check_homepage(client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    """Fetch https://{domain}/ (falling back to http:// only on connect/SSL error), reading at most 16KB."""
    start = time.perf_counter()
    status_code: int | None = None
    headers: httpx.Headers | None = None
    body_chunks: list[bytes] = []

    async def fetch_snippet(url: str) -> bool:
        nonlocal status_code, headers
        async with client.stream("GET", url) as resp:
            status_code = resp.status_code
            headers = resp.headers
            total = 0
            async for chunk in resp.aiter_bytes(chunk_size=4096):
                body_chunks.append(chunk)
                total += len(chunk)
                if total >= 16384:
                    break
            return True

    fetched = False
    try:
        fetched = await fetch_snippet(f"https://{domain}/")
    except TRANSPORT_ERRORS:
        # One retry with backoff before giving up on https; connect/protocol
        # errors then fall back to plain http as before.
        await asyncio.sleep(0.7)
        try:
            body_chunks.clear()
            status_code = None
            headers = None
            fetched = await fetch_snippet(f"https://{domain}/")
        except (httpx.ConnectError, httpx.RemoteProtocolError):
            try:
                body_chunks.clear()
                status_code = None
                headers = None
                fetched = await fetch_snippet(f"http://{domain}/")
            except Exception:
                fetched = False
        except Exception:
            fetched = False
    except Exception:
        fetched = False

    elapsed_ms = int((time.perf_counter() - start) * 1000)

    if not fetched or status_code is None or headers is None:
        return {
            "http_status": 0,
            "waf_detected": "none",
            "captcha_likely": False,
            "rate_limit_headers": False,
            "response_time_ms": elapsed_ms,
        }

    body_snippet = b"".join(body_chunks)[:8192].decode("utf-8", errors="ignore")
    waf_detected, captcha_likely = detect_waf_and_captcha(
        status_code, headers, body_snippet
    )
    lower_keys = {k.lower() for k in headers.keys()}
    rate_limit_headers = any(k in lower_keys for k in RATE_LIMIT_HEADER_KEYS)

    return {
        "http_status": status_code,
        "waf_detected": waf_detected,
        "captcha_likely": captcha_likely,
        "rate_limit_headers": rate_limit_headers,
        "response_time_ms": elapsed_ms,
    }


async def check_robots(client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    """Fetch and parse https://{domain}/robots.txt."""
    default_policy: dict[str, Any] = {
        "robots_txt_found": False,
        "gptbot": "unspecified",
        "claudebot": "unspecified",
        "google_extended": "unspecified",
        "ccbot": "unspecified",
        "check_status": "ok",
    }

    response = await fetch_with_retry(client, f"https://{domain}/robots.txt")
    if response is None:
        # No response at all: the check failed, it did not find "no robots.txt".
        return {**default_policy, "check_status": "unknown"}

    content_type = response.headers.get("content-type", "").lower()
    if response.status_code != 200 or "text/html" in content_type:
        return default_policy

    parsed = parse_robots_txt(response.text[:131072])
    return {
        "robots_txt_found": True,
        **parsed,
        "check_status": "ok",
    }


async def check_text_discovery(
    client: httpx.AsyncClient, url: str
) -> dict[str, Any]:
    """Check /llms.txt or /llms-full.txt with strict text/plain or text/markdown validation."""
    response = await fetch_with_retry(client, url)
    if response is None:
        return {"exists": False, "url": None, "bytes": 0, "check_status": "unknown"}

    absent = {"exists": False, "url": None, "bytes": 0, "check_status": "ok"}

    if response.status_code != 200:
        return absent

    content_type = response.headers.get("content-type", "").lower()
    if "text/html" in content_type:
        return absent

    if not ("text/plain" in content_type or "text/markdown" in content_type):
        return absent

    body_bytes = len(response.content)
    if body_bytes <= 50:
        return absent

    return {
        "exists": True,
        "url": str(response.url),
        "bytes": body_bytes,
        "check_status": "ok",
    }


async def check_json_discovery(
    client: httpx.AsyncClient, url: str, required_keys: tuple[str, ...]
) -> dict[str, Any]:
    """Check a JSON discovery endpoint and verify it parses as an object containing expected keys."""
    response = await fetch_with_retry(client, url)
    if response is None:
        return {"exists": False, "url": None, "check_status": "unknown"}

    absent = {"exists": False, "url": None, "check_status": "ok"}

    if response.status_code != 200:
        return absent

    content_type = response.headers.get("content-type", "").lower()
    if "text/html" in content_type:
        return absent

    try:
        payload = response.json()
    except Exception:
        return absent

    if not isinstance(payload, dict):
        return absent

    if not any(key in payload for key in required_keys):
        return absent

    return {
        "exists": True,
        "url": str(response.url),
        "check_status": "ok",
    }


async def check_discovery_endpoints(
    client: httpx.AsyncClient, domain: str
) -> dict[str, Any]:
    """Concurrently check llms.txt, llms-full.txt, openapi.json/swagger.json, and ai-plugin.json."""
    llms_task = check_text_discovery(client, f"https://{domain}/llms.txt")
    llms_full_task = check_text_discovery(client, f"https://{domain}/llms-full.txt")
    openapi_task = check_json_discovery(
        client, f"https://{domain}/openapi.json", ("openapi", "swagger")
    )
    swagger_task = check_json_discovery(
        client, f"https://{domain}/swagger.json", ("openapi", "swagger")
    )
    ai_plugin_task = check_json_discovery(
        client,
        f"https://{domain}/.well-known/ai-plugin.json",
        ("schema_version", "openapi", "swagger"),
    )

    llms_txt, llms_full_txt, openapi_res, swagger_res, ai_plugin_json = (
        await asyncio.gather(
            llms_task, llms_full_task, openapi_task, swagger_task, ai_plugin_task
        )
    )

    if openapi_res["exists"]:
        openapi_spec = openapi_res
    elif swagger_res["exists"]:
        openapi_spec = swagger_res
    elif openapi_res["check_status"] == "ok":
        openapi_spec = openapi_res
    elif swagger_res["check_status"] == "ok":
        openapi_spec = swagger_res
    else:
        openapi_spec = openapi_res

    return {
        "llms_txt": llms_txt,
        "llms_full_txt": llms_full_txt,
        "openapi_spec": openapi_spec,
        "ai_plugin_json": ai_plugin_json,
    }


def compute_score_and_strategy(
    discovery: dict[str, Any],
    robots_policy: dict[str, Any],
    friction_signals: dict[str, Any],
) -> tuple[int, str]:
    """Compute deterministic agent_score (0-100) and recommended_strategy per Section 3.3."""
    score = 50

    if discovery["llms_txt"]["exists"] or discovery["llms_full_txt"]["exists"]:
        score += 25

    if discovery["openapi_spec"]["exists"] or discovery["ai_plugin_json"]["exists"]:
        score += 15

    gptbot = robots_policy["gptbot"]
    claudebot = robots_policy["claudebot"]
    if robots_policy["robots_txt_found"]:
        if gptbot == "disallowed" or claudebot == "disallowed":
            score -= 20
        else:
            score += 10

    http_status = friction_signals["http_status"]
    if http_status in (403, 429, 503):
        score -= 30

    if friction_signals["waf_detected"] != "none":
        score -= 25

    score = max(0, min(100, score))

    if (
        discovery["openapi_spec"]["exists"]
        or discovery["llms_txt"]["exists"]
        or discovery["llms_full_txt"]["exists"]
    ):
        strategy = "direct_api_or_llms_txt"
    elif score >= 50:
        strategy = "lightweight_http_fetch"
    elif friction_signals["waf_detected"] != "none" or http_status in (403, 429, 503):
        strategy = "stealth_browser_with_proxy"
    else:
        strategy = "headless_browser"

    return score, strategy


async def probe_domain(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    domain: str,
    domains_dir: Path,
    progress: dict[str, Any],
) -> dict[str, Any]:
    """Probe a single domain with a hard 30s wall-clock cap and write its compact JSON record."""
    default_friction: dict[str, Any] = {
        "http_status": 0,
        "waf_detected": "none",
        "captcha_likely": False,
        "rate_limit_headers": False,
        "response_time_ms": 0,
    }
    # Defaults used when a check never ran or the whole probe failed: every
    # check is marked "unknown" so an unmeasured value is never published as a
    # negative result.
    default_robots: dict[str, Any] = {
        "robots_txt_found": False,
        "gptbot": "unspecified",
        "claudebot": "unspecified",
        "google_extended": "unspecified",
        "ccbot": "unspecified",
        "check_status": "unknown",
    }
    default_discovery: dict[str, Any] = {
        "llms_txt": {"exists": False, "url": None, "bytes": 0, "check_status": "unknown"},
        "llms_full_txt": {"exists": False, "url": None, "bytes": 0, "check_status": "unknown"},
        "openapi_spec": {"exists": False, "url": None, "check_status": "unknown"},
        "ai_plugin_json": {"exists": False, "url": None, "check_status": "unknown"},
    }

    async def _do_probe() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        friction = await check_homepage(client, domain)
        if friction["http_status"] == 0:
            return friction, default_robots, default_discovery
        robots, disc = await asyncio.gather(
            check_robots(client, domain),
            check_discovery_endpoints(client, domain),
        )
        return friction, robots, disc

    async with semaphore:
        try:
            friction_signals, robots_policy, discovery = await asyncio.wait_for(
                _do_probe(), timeout=30.0
            )
        except Exception:
            friction_signals = default_friction
            robots_policy = default_robots
            discovery = default_discovery

    # scan_status: "ok" only when the homepage responded and every check
    # completed. "homepage_failed" when no homepage response was obtained.
    # "partial" when the homepage responded but at least one check could not
    # be completed. Non-ok records carry agent_score null and are excluded
    # from every published statistic (see build_master_index).
    if friction_signals["http_status"] == 0:
        scan_status = "homepage_failed"
    elif (
        robots_policy.get("check_status") == "unknown"
        or any(
            item.get("check_status") == "unknown" for item in discovery.values()
        )
    ):
        scan_status = "partial"
    else:
        scan_status = "ok"

    if scan_status == "ok":
        agent_score, recommended_strategy = compute_score_and_strategy(
            discovery, robots_policy, friction_signals
        )
    else:
        agent_score = None
        recommended_strategy = "unknown"

    record = {
        "domain": domain,
        "scanned_at": utc_now_iso(),
        "scan_status": scan_status,
        "agent_score": agent_score,
        "recommended_strategy": recommended_strategy,
        "discovery": discovery,
        "robots_policy": robots_policy,
        "friction_signals": friction_signals,
    }

    out_path = domains_dir / f"{domain}.json"
    serialized = json.dumps(record, separators=(",", ":"))
    async with aiofiles.open(out_path, "w", encoding="utf-8") as fh:
        await fh.write(serialized)

    progress["done"] += 1
    if progress["done"] % 1000 == 0 or progress["done"] == progress["total"]:
        elapsed = time.perf_counter() - progress["start"]
        print(
            f"Progress: {progress['done']}/{progress['total']} domains scanned ({elapsed:.1f}s)",
            flush=True,
        )

    return record


def build_master_index(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate global telemetry metrics and top 25 agent-ready domains.

    Only records with scan_status "ok" enter the metric denominators or the
    top list. Failed and partial scans are counted as coverage, never as
    negative results.
    """
    total = len(records)
    ok_records = [r for r in records if r.get("scan_status") == "ok"]
    probed = len(ok_records)

    def pct(count: int) -> float:
        return round((count / probed) * 100, 2) if probed > 0 else 0.0

    with_llms = sum(
        1
        for r in ok_records
        if r["discovery"]["llms_txt"]["exists"]
        or r["discovery"]["llms_full_txt"]["exists"]
    )
    with_openapi = sum(
        1 for r in ok_records if r["discovery"]["openapi_spec"]["exists"]
    )
    blocking_gptbot = sum(
        1 for r in ok_records if r["robots_policy"]["gptbot"] == "disallowed"
    )
    blocking_claudebot = sum(
        1 for r in ok_records if r["robots_policy"]["claudebot"] == "disallowed"
    )
    waf_protected = sum(
        1 for r in ok_records if r["friction_signals"]["waf_detected"] != "none"
    )

    ranked = sorted(
        ok_records,
        key=lambda r: (
            -r["agent_score"],
            -(1 if r["discovery"]["llms_txt"]["exists"] else 0),
            -(1 if r["discovery"]["openapi_spec"]["exists"] else 0),
            r["friction_signals"]["response_time_ms"],
            r["domain"],
        ),
    )

    return {
        "generated_at": utc_now_iso(),
        "total_domains_scanned": total,
        "successfully_probed": probed,
        "scan_failed_or_partial": total - probed,
        "coverage_pct": round((probed / total) * 100, 2) if total > 0 else 0.0,
        "metrics": {
            "pct_with_llms_txt": pct(with_llms),
            "pct_with_openapi": pct(with_openapi),
            "pct_blocking_gptbot": pct(blocking_gptbot),
            "pct_blocking_claudebot": pct(blocking_claudebot),
            "pct_waf_protected": pct(waf_protected),
        },
        "top_agent_ready_domains": [
            r["domain"] for r in ranked if r["domain"] not in TOP_LIST_EXCLUSIONS
        ][:25],
    }


def load_domains(input_path: Path, limit: int | None) -> list[str]:
    if not input_path.exists():
        raise FileNotFoundError(
            f"Domain list not found at {input_path}. Run scripts/fetch_domains.py first."
        )
    domains: list[str] = []
    for raw_line in input_path.read_text(encoding="utf-8").splitlines():
        domain = raw_line.strip().lower()
        if domain and not domain.startswith("#"):
            domains.append(domain)
            if limit is not None and len(domains) >= limit:
                break
    return domains


async def run_probe(
    domains: list[str], output_dir: Path, concurrency: int
) -> dict[str, Any]:
    domains_dir = output_dir / "domains"
    domains_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / ".nojekyll").touch(exist_ok=True)

    limits = httpx.Limits(max_connections=350, max_keepalive_connections=50)
    timeout = httpx.Timeout(4.5, connect=2.5, pool=8.0)
    progress = {"done": 0, "total": len(domains), "start": time.perf_counter()}

    batch_size = 500
    records: list[dict[str, Any]] = []

    for offset in range(0, len(domains), batch_size):
        batch = domains[offset : offset + batch_size]
        semaphore = asyncio.Semaphore(concurrency)
        async with httpx.AsyncClient(
            http2=True,
            follow_redirects=True,
            max_redirects=3,
            timeout=timeout,
            limits=limits,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            tasks = [
                probe_domain(client, semaphore, domain, domains_dir, progress)
                for domain in batch
            ]
            batch_records = await asyncio.gather(*tasks)
            records.extend(batch_records)

    master_index = build_master_index(records)
    index_path = output_dir / "index.json"
    index_path.write_text(
        json.dumps(master_index, indent=2) + "\n", encoding="utf-8"
    )
    return master_index


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Probe domains for AI-agent readiness and write static JSON telemetry."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_INPUT,
        help=f"Input domains list (default: {DEFAULT_INPUT})",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Output docs directory (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional maximum number of domains to probe (default: all lines)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"Maximum concurrent domain probes (default: {DEFAULT_CONCURRENCY})",
    )
    args = parser.parse_args()

    try:
        domains = load_domains(args.input, args.limit)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not domains:
        print("Error: No domains to probe.", file=sys.stderr)
        return 1

    start = time.perf_counter()
    master_index = asyncio.run(run_probe(domains, args.output_dir, args.concurrency))
    elapsed = time.perf_counter() - start

    print(
        f"Scanned {master_index['total_domains_scanned']} domains in {elapsed:.2f}s -> {args.output_dir / 'index.json'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
