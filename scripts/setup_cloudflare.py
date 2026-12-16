#!/usr/bin/env python3
"""
Idempotent Cloudflare DNS & US Geofencing WAF setup for hlbridge.i4bc.com.

Reads credentials from .env.local (or .env / environment variables):
  - CLOUDFLARE_API_TOKEN (required)
  - CLOUDFLARE_SUBDOMAIN (default: hlbridge.i4bc.com)
  - VPS_PUBLIC_IP (optional; falls back to 192.0.2.1 placeholder if unset)

Usage:
  python scripts/setup_cloudflare.py
  python scripts/setup_cloudflare.py --dry-run
  python scripts/setup_cloudflare.py --origin-ip 129.151.101.253
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

CF_API_BASE = "https://api.cloudflare.com/client/v4"
ZONE_NAME = "i4bc.com"
WAF_RULE_DESCRIPTION = "I4BC HL Bridge - Block US Traffic"
WAF_EXPRESSION = (
    '(http.host eq "hlbridge.i4bc.com" and ip.src.country eq "US" '
    'and not (http.request.uri.path in {"/robots.txt" "/sitemap.xml" "/guide"}))'
)


def load_config() -> tuple[str, str, str]:
    repo_root = Path(__file__).resolve().parent.parent
    for env_file in (repo_root / ".env.local", repo_root / ".env"):
        if env_file.exists():
            load_dotenv(env_file, override=False)

    token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    if not token:
        raise RuntimeError("CLOUDFLARE_API_TOKEN is not set in .env.local, .env, or environment.")

    subdomain = os.getenv("CLOUDFLARE_SUBDOMAIN", "hlbridge.i4bc.com").strip() or "hlbridge.i4bc.com"
    origin_ip = os.getenv("VPS_PUBLIC_IP", "").strip() or "192.0.2.1"
    return token, subdomain, origin_ip


def cf_request(
    client: httpx.Client,
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    resp = client.request(method, f"{CF_API_BASE}{path}", params=params, json=json_body)
    data = resp.json()
    if not resp.is_success or not data.get("success", False):
        errors = data.get("errors", [])
        raise RuntimeError(f"Cloudflare API error on {method} {path}: HTTP {resp.status_code} - {errors}")
    return data


def get_zone_id(client: httpx.Client, zone_name: str) -> str:
    data = cf_request(client, "GET", "/zones", params={"name": zone_name})
    results = data.get("result", [])
    if not results:
        raise RuntimeError(f"Zone '{zone_name}' not found in Cloudflare account.")
    return results[0]["id"]


def ensure_dns_record(
    client: httpx.Client,
    zone_id: str,
    hostname: str,
    origin_ip: str,
    dry_run: bool,
) -> None:
    data = cf_request(
        client,
        "GET",
        f"/zones/{zone_id}/dns_records",
        params={"type": "A", "name": hostname},
    )
    records = data.get("result", [])
    payload = {
        "type": "A",
        "name": hostname,
        "content": origin_ip,
        "proxied": True,
        "ttl": 1,  # Automatic when proxied=True
        "comment": "Managed by hl-bridge setup_cloudflare.py",
    }

    if not records:
        print(f"[DNS] Creating proxied A record: {hostname} -> {origin_ip}")
        if not dry_run:
            cf_request(client, "POST", f"/zones/{zone_id}/dns_records", json_body=payload)
        return

    existing = records[0]
    if existing.get("content") == origin_ip and existing.get("proxied") is True:
        print(f"[DNS] A record {hostname} -> {origin_ip} (proxied=True) already up to date.")
        return

    print(f"[DNS] Updating A record {hostname}: {existing.get('content')} -> {origin_ip} (proxied=True)")
    if not dry_run:
        cf_request(
            client,
            "PUT",
            f"/zones/{zone_id}/dns_records/{existing['id']}",
            json_body=payload,
        )


def ensure_waf_us_block_rule(
    client: httpx.Client,
    zone_id: str,
    hostname: str,
    dry_run: bool,
) -> None:
    expression = (
        f'(http.host eq "{hostname}" and ip.src.country eq "US" '
        'and not (http.request.uri.path in {"/robots.txt" "/sitemap.xml" "/guide"}))'
    )
    phase = "http_request_firewall_custom"
    target_rule = {
        "action": "block",
        "expression": expression,
        "description": WAF_RULE_DESCRIPTION,
        "enabled": True,
    }

    # Fetch existing custom firewall ruleset for this zone
    try:
        ruleset_resp = cf_request(
            client,
            "GET",
            f"/zones/{zone_id}/rulesets/phases/{phase}/entrypoint",
        )
        ruleset = ruleset_resp["result"]
        ruleset_id = ruleset["id"]
        rules = ruleset.get("rules", [])
    except RuntimeError as exc:
        msg = str(exc)
        if "HTTP 403" in msg or "Authentication error" in msg:
            raise RuntimeError(
                "Cloudflare API token lacks permission to read/write WAF Custom Rules "
                "(Zone -> Zone WAF -> Edit / Firewall Services -> Edit). "
                "Update the token in Cloudflare Dashboard and re-run."
            ) from exc
        # 404 / ruleset not found yet -> create entrypoint ruleset with our rule
        if "404" in msg or "not found" in msg.lower() or "10003" in msg:
            print(f"[WAF] Creating custom firewall ruleset with US block rule for {hostname}")
            if not dry_run:
                cf_request(
                    client,
                    "PUT",
                    f"/zones/{zone_id}/rulesets/phases/{phase}/entrypoint",
                    json_body={
                        "name": "default",
                        "kind": "zone",
                        "phase": phase,
                        "rules": [target_rule],
                    },
                )
            return
        raise

    existing_rule = next(
        (
            r
            for r in rules
            if r.get("description") == WAF_RULE_DESCRIPTION or r.get("expression") == expression
        ),
        None,
    )

    if existing_rule:
        if (
            existing_rule.get("action") == "block"
            and existing_rule.get("expression") == expression
            and existing_rule.get("enabled", True) is True
        ):
            print(f"[WAF] US block rule for {hostname} already up to date (rule_id={existing_rule['id']}).")
            return

        print(f"[WAF] Updating existing US block rule (rule_id={existing_rule['id']}) for {hostname}")
        if not dry_run:
            cf_request(
                client,
                "PATCH",
                f"/zones/{zone_id}/rulesets/{ruleset_id}/rules/{existing_rule['id']}",
                json_body=target_rule,
            )
        return

    print(f"[WAF] Adding US block rule to ruleset {ruleset_id} for {hostname}")
    if not dry_run:
        cf_request(
            client,
            "POST",
            f"/zones/{zone_id}/rulesets/{ruleset_id}/rules",
            json_body=target_rule,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Configure Cloudflare DNS & US Geofencing WAF for hlbridge.i4bc.com")
    parser.add_argument("--dry-run", action="store_true", help="Print planned changes without calling write APIs.")
    parser.add_argument("--dns-only", action="store_true", help="Only configure DNS record and skip WAF rule setup.")
    parser.add_argument("--origin-ip", help="Override origin IPv4 address for the A record.")
    args = parser.parse_args()

    try:
        token, subdomain, default_ip = load_config()
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    origin_ip = args.origin_ip or default_ip
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    with httpx.Client(headers=headers, timeout=20.0) as client:
        zone_id = get_zone_id(client, ZONE_NAME)
        print(f"[CF] Zone '{ZONE_NAME}' resolved to ID: {zone_id}")
        ensure_dns_record(client, zone_id, subdomain, origin_ip, dry_run=args.dry_run)
        if not args.dns_only:
            ensure_waf_us_block_rule(client, zone_id, subdomain, dry_run=args.dry_run)
        else:
            print("[WAF] Skipped (--dns-only).")

    print("[CF] Setup complete." + (" (dry-run)" if args.dry_run else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
