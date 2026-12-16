#!/usr/bin/env python3
"""Download the latest Tranco Top 1M list and extract the top 10,000 valid domains."""

from __future__ import annotations

import argparse
import csv
import io
import re
import sys
import zipfile
from pathlib import Path

import httpx

TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
DEFAULT_OUTPUT = Path("data/domains.txt")
DEFAULT_LIMIT = 10_000
USER_AGENT = "AgentReadinessBot/1.0 (+https://github.com)"

# RFC 1035 / 1123 hostname validation (requires at least one dot and a valid TLD)
DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def normalize_domain(raw: str) -> str | None:
    """Normalize and validate a raw domain string."""
    candidate = raw.strip().lower().rstrip(".")
    if not candidate:
        return None
    if DOMAIN_REGEX.match(candidate):
        return candidate
    return None


def extract_domains_from_zip(zip_bytes: bytes, limit: int) -> list[str]:
    """Unzip a Tranco CSV archive in memory and extract up to `limit` unique valid domains."""
    domains: list[str] = []
    seen: set[str] = set()

    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        csv_names = [name for name in zf.namelist() if name.lower().endswith(".csv")]
        target_name = csv_names[0] if csv_names else zf.namelist()[0]

        with zf.open(target_name, "r") as raw_file:
            text_stream = io.TextIOWrapper(raw_file, encoding="utf-8", errors="replace")
            reader = csv.reader(text_stream)
            for row in reader:
                if len(row) < 2:
                    continue
                domain = normalize_domain(row[1])
                if domain is None or domain in seen:
                    continue
                seen.add(domain)
                domains.append(domain)
                if len(domains) >= limit:
                    break

    return domains


def fetch_tranco_domains(url: str, limit: int) -> list[str]:
    """Download the Tranco zip archive and parse the top `limit` domains."""
    with httpx.Client(
        follow_redirects=True,
        timeout=httpx.Timeout(30.0, connect=10.0),
        headers={"User-Agent": USER_AGENT},
    ) as client:
        response = client.get(url)
        response.raise_for_status()
        return extract_domains_from_zip(response.content, limit)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fetch the latest Tranco Top 1M domains and write the top N to data/domains.txt."
    )
    parser.add_argument(
        "--url",
        default=TRANCO_ZIP_URL,
        help=f"Tranco CSV zip URL (default: {TRANCO_ZIP_URL})",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIMIT,
        help=f"Maximum number of domains to extract (default: {DEFAULT_LIMIT})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Destination file path (default: {DEFAULT_OUTPUT})",
    )
    args = parser.parse_args()

    try:
        domains = fetch_tranco_domains(args.url, args.limit)
        if not domains:
            raise ValueError("Extracted domain list from Tranco archive was empty.")

        args.output.parent.mkdir(parents=True, exist_ok=True)
        temp_path = args.output.with_suffix(".tmp")
        temp_path.write_text("\n".join(domains) + "\n", encoding="utf-8")
        temp_path.replace(args.output)
        print(f"Wrote {len(domains)} domains to {args.output}")
        return 0
    except Exception as exc:
        if args.output.exists() and args.output.stat().st_size > 0:
            existing_count = sum(
                1
                for line in args.output.read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
            print(
                f"Warning: Tranco download failed ({exc}). Retaining existing {args.output} ({existing_count} domains).",
                file=sys.stderr,
            )
            return 0

        print(
            f"Error: Tranco download failed ({exc}) and no fallback {args.output} exists.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
