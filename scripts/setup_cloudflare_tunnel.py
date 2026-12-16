#!/usr/bin/env python3
"""
Idempotent Cloudflare Zero-Trust Tunnel setup for hlbridge.i4bc.com.

Reads from .env.local (or .env / environment):
  - CLOUDFLARE_API_TOKEN (requires Account -> Cloudflare Tunnel -> Edit & Zone -> DNS -> Edit)
  - CLOUDFLARE_ACCOUNT_ID
  - CLOUDFLARE_SUBDOMAIN (default: hlbridge.i4bc.com)

Actions:
  1. Create or reuse remotely-managed Cloudflare Tunnel 'i4bc-hl-bridge'.
  2. Configure ingress: hlbridge.i4bc.com -> http://hl-bridge:8000, fallback http_status:404.
  3. Replace existing A/CNAME DNS records for hlbridge.i4bc.com with a proxied CNAME to
     <tunnel_id>.cfargotunnel.com (hiding the VPS origin IP).
  4. Optionally write CLOUDFLARE_TUNNEL_TOKEN directly into a remote .env file via SSH
     without printing the secret token to stdout.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

CF_API_BASE = "https://api.cloudflare.com/client/v4"
ZONE_NAME = "i4bc.com"
TUNNEL_NAME = "i4bc-hl-bridge"


def load_config() -> tuple[str, str, str]:
    repo_root = Path(__file__).resolve().parent.parent
    for env_file in (repo_root / ".env.local", repo_root / ".env"):
        if env_file.exists():
            load_dotenv(env_file, override=False)

    token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    account_id = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
    subdomain = os.getenv("CLOUDFLARE_SUBDOMAIN", "hlbridge.i4bc.com").strip() or "hlbridge.i4bc.com"

    if not token:
        raise RuntimeError("CLOUDFLARE_API_TOKEN is not set in .env.local, .env, or environment.")
    if not account_id:
        raise RuntimeError("CLOUDFLARE_ACCOUNT_ID is not set in .env.local, .env, or environment.")
    return token, account_id, subdomain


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
    if resp.status_code == 403 or any(e.get("code") == 10000 for e in data.get("errors", [])):
        raise PermissionError(
            "Cloudflare API token lacks permission for this operation. "
            "Ensure the token has: Account -> Cloudflare Tunnel -> Edit (and Zone -> DNS -> Edit)."
        )
    if not resp.is_success or not data.get("success", False):
        raise RuntimeError(f"Cloudflare API error on {method} {path}: HTTP {resp.status_code} - {data.get('errors')}")
    return data


def get_zone_id(client: httpx.Client, zone_name: str) -> str:
    data = cf_request(client, "GET", "/zones", params={"name": zone_name})
    results = data.get("result", [])
    if not results:
        raise RuntimeError(f"Zone '{zone_name}' not found.")
    return results[0]["id"]


def ensure_tunnel(client: httpx.Client, account_id: str) -> tuple[str, str]:
    list_data = cf_request(
        client,
        "GET",
        f"/accounts/{account_id}/cfd_tunnel",
        params={"name": TUNNEL_NAME, "is_deleted": "false"},
    )
    tunnels = list_data.get("result", [])
    if tunnels:
        tunnel_id = tunnels[0]["id"]
        print(f"[Tunnel] Reusing existing tunnel '{TUNNEL_NAME}' (id={tunnel_id})")
    else:
        created = cf_request(
            client,
            "POST",
            f"/accounts/{account_id}/cfd_tunnel",
            json_body={"name": TUNNEL_NAME, "config_src": "cloudflare"},
        )
        tunnel_id = created["result"]["id"]
        print(f"[Tunnel] Created tunnel '{TUNNEL_NAME}' (id={tunnel_id})")

    token_data = cf_request(client, "GET", f"/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token")
    tunnel_token = token_data["result"]
    return tunnel_id, tunnel_token


def configure_tunnel_ingress(client: httpx.Client, account_id: str, tunnel_id: str, hostname: str) -> None:
    cf_request(
        client,
        "PUT",
        f"/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations",
        json_body={
            "config": {
                "ingress": [
                    {"hostname": hostname, "service": "http://hl-bridge:8000"},
                    {"service": "http_status:404"},
                ]
            }
        },
    )
    print(f"[Tunnel] Ingress configured: {hostname} -> http://hl-bridge:8000")


def ensure_tunnel_cname(client: httpx.Client, zone_id: str, hostname: str, tunnel_id: str) -> None:
    target = f"{tunnel_id}.cfargotunnel.com"
    existing_resp = cf_request(client, "GET", f"/zones/{zone_id}/dns_records", params={"name": hostname})
    records = existing_resp.get("result", [])

    # Delete any non-CNAME records (e.g., A/AAAA exposing origin IP)
    for rec in records:
        if rec.get("type") != "CNAME":
            print(f"[DNS] Removing {rec.get('type')} record {hostname} -> {rec.get('content')} (hiding origin IP)")
            cf_request(client, "DELETE", f"/zones/{zone_id}/dns_records/{rec['id']}")

    cname_records = [r for r in records if r.get("type") == "CNAME"]
    payload = {
        "type": "CNAME",
        "name": hostname,
        "content": target,
        "proxied": True,
        "ttl": 1,
        "comment": "Managed by hl-bridge setup_cloudflare_tunnel.py",
    }

    if not cname_records:
        print(f"[DNS] Creating proxied CNAME: {hostname} -> {target}")
        cf_request(client, "POST", f"/zones/{zone_id}/dns_records", json_body=payload)
        return

    existing = cname_records[0]
    if existing.get("content") == target and existing.get("proxied") is True:
        print(f"[DNS] Proxied CNAME {hostname} -> {target} already up to date.")
        return

    print(f"[DNS] Updating CNAME {hostname} -> {target}")
    cf_request(client, "PUT", f"/zones/{zone_id}/dns_records/{existing['id']}", json_body=payload)


def write_token_to_vps_env(ssh_target: str, ssh_key: str, remote_env_path: str, tunnel_token: str) -> None:
    remote_cmd = (
        f"REMOTE_ENV={remote_env_path} python3 -c "
        "'import os, sys, pathlib; "
        "p = pathlib.Path(os.environ[\"REMOTE_ENV\"]); "
        "tok = sys.stdin.read().strip(); "
        "lines = [l for l in (p.read_text().splitlines() if p.exists() else []) if not l.startswith(\"CLOUDFLARE_TUNNEL_TOKEN=\")]; "
        "lines.append(f\"CLOUDFLARE_TUNNEL_TOKEN={tok}\"); "
        "p.write_text(\"\\n\".join(lines) + \"\\n\"); "
        "p.chmod(0o600)'"
    )
    subprocess.run(
        ["ssh", "-i", os.path.expanduser(ssh_key), ssh_target, remote_cmd],
        input=tunnel_token,
        text=True,
        check=True,
    )
    print(f"[VPS] Updated CLOUDFLARE_TUNNEL_TOKEN in {ssh_target}:{remote_env_path} (secret not logged).")


def main() -> int:
    parser = argparse.ArgumentParser(description="Setup Cloudflare Tunnel & CNAME DNS for hlbridge.i4bc.com")
    parser.add_argument("--vps-ssh", help="Optional SSH target (e.g. ubuntu@129.151.101.253) to store token in .env")
    parser.add_argument("--ssh-key", default="~/.ssh/proiek-ingestor.key", help="SSH private key path")
    parser.add_argument("--remote-env", default="/opt/hl-bridge/.env", help="Remote .env path on VPS")
    args = parser.parse_args()

    try:
        token, account_id, subdomain = load_config()
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    try:
        with httpx.Client(headers=headers, timeout=20.0) as client:
            zone_id = get_zone_id(client, ZONE_NAME)
            tunnel_id, tunnel_token = ensure_tunnel(client, account_id)
            configure_tunnel_ingress(client, account_id, tunnel_id, subdomain)
            ensure_tunnel_cname(client, zone_id, subdomain, tunnel_id)
    except PermissionError as exc:
        print(f"Permission Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.vps_ssh:
        write_token_to_vps_env(args.vps_ssh, args.ssh_key, args.remote_env, tunnel_token)

    print("[CF] Cloudflare Tunnel setup complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
