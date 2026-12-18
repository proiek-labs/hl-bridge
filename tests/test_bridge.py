"""Unit tests for I4BC HL Bridge."""

from __future__ import annotations

import base64
import os
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from eth_account import Account
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.crypto import decrypt_secret, encrypt_secret
from app.db import Base, get_db
from app.hyperliquid_client import HyperliquidService, round_hl_price, round_hl_size
from app.main import create_app


def _make_test_settings() -> Settings:
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    return Settings(
        hl_network="testnet",
        rabby_wallet="0x42EfCF403b19Edb104419cb7db08A10edbA24a16",
        builder_fee_tenths_bps=30,
        master_encryption_key=key,
        database_url="sqlite:///:memory:",
        public_base_url="https://hlbridge.i4bc.com",
        dedup_window_seconds=5,
    )


# ---------------------------------------------------------------------------
# 1. Price & Size Rounding Tests (5 sig figs + max (6 - szDecimals) decimals)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("symbol_desc", "price", "sz_decimals", "expected"),
    [
        ("BTC (szDecimals=5, max_dec=1)", 95123.45, 5, 95123.0),
        ("BTC < 10k (szDecimals=5, max_dec=1)", 9512.34, 5, 9512.3),
        ("ETH (szDecimals=4, max_dec=2)", 3456.789, 4, 3456.8),
        ("SOL (szDecimals=2, max_dec=4)", 185.4321, 2, 185.43),
        ("kPEPE (szDecimals=0, max_dec=6)", 0.01234567, 0, 0.012346),
        ("PEPE micro (szDecimals=0, max_dec=6)", 0.0000123456, 0, 0.000012),
    ],
)
def test_price_rounding_rules(symbol_desc: str, price: float, sz_decimals: int, expected: float):
    assert round_hl_price(price, sz_decimals) == pytest.approx(expected), symbol_desc


def test_size_rounding_rules():
    assert round_hl_size(0.1234567, 5) == 0.12346
    assert round_hl_size(1.2345, 2) == 1.23
    assert round_hl_size(1234.6, 0) == 1235.0


# ---------------------------------------------------------------------------
# 2. Builder Code Formatting & Explicit IOC Order Construction
# ---------------------------------------------------------------------------

def test_builder_fee_formatting():
    settings = _make_test_settings()
    assert settings.builder_fee_tenths_bps == 30
    assert isinstance(settings.builder_fee_tenths_bps, int)
    assert settings.builder_fee_percent_str == "0.03%"


def test_execute_order_uses_explicit_ioc_and_builder_code():
    settings = _make_test_settings()
    service = HyperliquidService(settings)

    agent_acct = Account.create()
    main_wallet = Account.create().address

    mock_exchange_instance = MagicMock()
    mock_exchange_instance.order.return_value = {
        "status": "ok",
        "response": {
            "type": "order",
            "data": {
                "statuses": [{"filled": {"oid": 999111, "avgPx": "95400.0", "totalSz": "0.00105"}}]
            },
        },
    }

    with (
        patch.object(service, "get_sz_decimals_map", return_value={"BTC": 5}),
        patch.object(service, "get_all_mids", return_value={"BTC": 95000.0}),
        patch("app.hyperliquid_client.Exchange", return_value=mock_exchange_instance) as mock_ex_cls,
    ):
        res = service.execute_order(
            main_wallet_address=main_wallet,
            agent_private_key=agent_acct.key.hex(),
            action="buy",
            symbol="BTC",
            size_usd=100.0,
            order_type="market",
            limit_px=None,
            reduce_only=False,
            slippage_bps=50,
        )

    assert res["status"] == "filled"
    assert res["oid"] == "999111"
    mock_ex_cls.assert_called_once()
    mock_exchange_instance.market_open.assert_not_called()
    mock_exchange_instance.order.assert_called_once()

    kwargs = mock_exchange_instance.order.call_args.kwargs
    assert kwargs["order_type"] == {"limit": {"tif": "Ioc"}}
    assert kwargs["builder"] == {
        "b": settings.effective_builder_address,
        "f": 30,
    }
    # 95000 * 1.005 = 95475 -> 5 sig figs, 1 dec = 95475.0
    assert kwargs["limit_px"] == 95475.0


# ---------------------------------------------------------------------------
# 3. AES-256-GCM Encryption / Decryption Roundtrip
# ---------------------------------------------------------------------------

def test_aes_gcm_roundtrip_and_tamper_resistance():
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    wrong_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    secret = "0x" + "ab" * 32

    ct1 = encrypt_secret(secret, key)
    ct2 = encrypt_secret(secret, key)
    assert ct1 != ct2  # random 96-bit nonce per encryption
    assert decrypt_secret(ct1, key) == secret
    assert decrypt_secret(ct2, key) == secret

    with pytest.raises(Exception):
        decrypt_secret(ct1, wrong_key)


# ---------------------------------------------------------------------------
# 4. US Geofencing (CF-IPCountry: US -> 451) & Idempotency Tests
# ---------------------------------------------------------------------------

@pytest.fixture()
def api_client():
    settings = _make_test_settings()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    # Keep a single connection for in-memory SQLite across requests
    conn = engine.connect()
    Base.metadata.create_all(bind=conn)

    mock_hl = MagicMock(spec=HyperliquidService)
    mock_hl.get_max_builder_fee.return_value = 30
    agent_acct = Account.create()
    mock_hl.verify_agent_authorized.return_value = (True, agent_acct.address.lower())
    mock_hl.execute_order.return_value = {
        "status": "filled",
        "oid": "12345",
        "avg_px": 95000.0,
        "total_sz": 0.001,
        "error": None,
        "raw": {"status": "ok"},
    }

    app = create_app(settings_override=settings, hl_service_override=mock_hl)

    def override_get_db():
        db = TestingSessionLocal(bind=conn)
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield client, mock_hl, agent_acct

    conn.close()


def test_us_geofence_returns_451(api_client):
    client, _mock_hl, agent_acct = api_client
    resp_us = client.get("/health", headers={"CF-IPCountry": "US"})
    assert resp_us.status_code == 451

    resp_us_lower = client.get("/health", headers={"cf-ipcountry": "us"})
    assert resp_us_lower.status_code == 451

    assert client.get("/", headers={"CF-IPCountry": "US"}).status_code == 451
    assert (
        client.post(
            "/api/register",
            headers={"CF-IPCountry": "US"},
            json={
                "main_wallet_address": Account.create().address,
                "agent_private_key": agent_acct.key.hex(),
                "default_slippage_bps": 50,
            },
        ).status_code
        == 451
    )

    # Read-only SEO/documentation paths are exempt for Googlebot / crawlers
    for path in ("/robots.txt", "/sitemap.xml", "/guide"):
        seo_resp = client.get(path, headers={"CF-IPCountry": "US"})
        assert seo_resp.status_code == 200, f"{path} should be accessible for SEO crawlers"

    resp_non_us = client.get("/health", headers={"CF-IPCountry": "DE"})
    assert resp_non_us.status_code == 200

    for sanctioned in ("CU", "IR", "KP", "SY"):
        resp_sanc = client.get("/health", headers={"CF-IPCountry": sanctioned})
        assert resp_sanc.status_code == 451
    data = resp_non_us.json()
    assert data["network"] == "testnet"
    assert data["builder_fee_tenths_bps"] == 30


def test_webhook_idempotency_and_logs(api_client):
    client, mock_hl, agent_acct = api_client
    main_wallet = Account.create().address

    reg_resp = client.post(
        "/api/register",
        json={
            "main_wallet_address": main_wallet,
            "agent_private_key": agent_acct.key.hex(),
            "default_slippage_bps": 50,
        },
    )
    assert reg_resp.status_code == 200
    token = reg_resp.json()["secret_token"]

    order_payload = {
        "action": "buy",
        "symbol": "BTC",
        "size_usd": 100,
        "order_type": "market",
        "idempotency_key": "tv-alert-001",
    }

    # First call executes
    r1 = client.post(f"/webhook/{token}", json=order_payload)
    assert r1.status_code == 200
    assert r1.json()["status"] == "filled"
    assert r1.json()["deduplicated"] is False
    assert mock_hl.execute_order.call_count == 1

    # Second call with same idempotency_key is deduplicated
    r2 = client.post(f"/webhook/{token}", json=order_payload)
    assert r2.status_code == 200
    assert r2.json()["status"] == "deduplicated"
    assert r2.json()["deduplicated"] is True
    assert mock_hl.execute_order.call_count == 1

    # Third call without idempotency_key but identical payload within 5s window is also deduplicated
    payload_no_key = {
        "action": "buy",
        "symbol": "BTC",
        "size_usd": 100,
        "order_type": "market",
    }
    r3 = client.post(f"/webhook/{token}", json=payload_no_key)
    assert r3.status_code == 200
    assert r3.json()["status"] == "deduplicated"
    assert r3.json()["deduplicated"] is True
    assert mock_hl.execute_order.call_count == 1

    # Logs endpoint returns sanitized history
    logs_resp = client.get(f"/api/logs/{token}")
    assert logs_resp.status_code == 200
    logs = logs_resp.json()["logs"]
    assert len(logs) == 1
    assert logs[0]["symbol"] == "BTC"
    assert logs[0]["oid"] == "12345"


# ---------------------------------------------------------------------------
# 5. Registration: 64-hex (with/without 0x), Case-Insensitive extraAgents, Errors
# ---------------------------------------------------------------------------

def test_register_with_and_without_0x_and_case_insensitive_extra_agents():
    settings = _make_test_settings()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    conn = engine.connect()
    Base.metadata.create_all(bind=conn)

    hl_service = HyperliquidService(settings)
    main_wallet = Account.create().address  # checksum mixed-case
    agent_acct = Account.create()
    agent_hex_with_0x = agent_acct.key.hex()
    agent_hex_no_0x = agent_hex_with_0x.removeprefix("0x")
    assert len(agent_hex_no_0x) == 64

    def fake_post_info(payload: dict[str, Any]):
        req_type = payload.get("type")
        if req_type == "maxBuilderFee":
            return 30
        if req_type == "extraAgents":
            # Return EIP-55 mixed-case address to verify case-insensitive matching
            return [
                {
                    "address": agent_acct.address.upper().replace("0X", "0x"),
                    "name": "TradingViewBridge",
                    "validUntil": 9999999999999,
                }
            ]
        return []

    app = create_app(settings_override=settings, hl_service_override=hl_service)

    def override_get_db():
        db = TestingSessionLocal(bind=conn)
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with (
        patch.object(hl_service, "_post_info", side_effect=fake_post_info),
        TestClient(app) as client,
    ):
        # 1) Valid 64-hex key WITHOUT 0x and with whitespace
        r_no_0x = client.post(
            "/api/register",
            json={
                "main_wallet_address": main_wallet,
                "agent_private_key": f"  {agent_hex_no_0x}  ",
                "default_slippage_bps": 50,
            },
        )
        assert r_no_0x.status_code == 200
        assert r_no_0x.json()["agent_address"] == agent_acct.address.lower()

        # 2) Valid 64-hex key WITH 0x
        r_with_0x = client.post(
            "/api/register",
            json={
                "main_wallet_address": main_wallet.lower(),
                "agent_private_key": f"0x{agent_hex_no_0x}",
                "default_slippage_bps": 75,
            },
        )
        assert r_with_0x.status_code == 200
        assert r_with_0x.json()["agent_address"] == agent_acct.address.lower()

        # 3) Invalid key format -> 422 with structured detail
        r_bad_key = client.post(
            "/api/register",
            json={
                "main_wallet_address": main_wallet,
                "agent_private_key": "not-a-valid-key",
                "default_slippage_bps": 50,
            },
        )
        assert r_bad_key.status_code == 422
        detail = r_bad_key.json()["detail"]
        assert isinstance(detail, list)
        assert "agent_private_key" in str(detail[0]["loc"])

        # 4) Unauthorized agent -> 400 with clear string detail
        other_agent = Account.create()
        r_unauth = client.post(
            "/api/register",
            json={
                "main_wallet_address": main_wallet,
                "agent_private_key": other_agent.key.hex(),
                "default_slippage_bps": 50,
            },
        )
        assert r_unauth.status_code == 400
        assert isinstance(r_unauth.json()["detail"], str)
        assert "not an active authorized API Wallet" in r_unauth.json()["detail"]

    conn.close()


# ---------------------------------------------------------------------------
# 6. Security Hardening: Headers, 16 KB Payload Limit (413), Rate Limit (429)
# ---------------------------------------------------------------------------

def test_security_headers_payload_limit_and_rate_limiting(api_client):
    client, _mock_hl, agent_acct = api_client

    # 1) Strict security headers on responses
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers.get("X-Content-Type-Options") == "nosniff"
    assert health.headers.get("X-Frame-Options") == "DENY"
    assert health.headers.get("Referrer-Policy") == "no-referrer"
    assert health.headers.get("Permissions-Policy") == "geolocation=(), microphone=(), camera=()"

    # 2) Payload > 16 KB rejected with HTTP 413
    oversized = {"padding": "x" * 17000}
    r_413 = client.post("/api/register", json=oversized)
    assert r_413.status_code == 413

    # 3) Rate limiting on POST /api/register (max 5 req/min per IP -> 6th returns 429)
    main_wallet = Account.create().address
    for i in range(5):
        r = client.post(
            "/api/register",
            headers={"CF-Connecting-IP": "198.51.100.77"},
            json={
                "main_wallet_address": main_wallet,
                "agent_private_key": agent_acct.key.hex(),
                "default_slippage_bps": 50,
            },
        )
        assert r.status_code == 200, f"request {i+1} unexpectedly failed: {r.text}"

    r_429 = client.post(
        "/api/register",
        headers={"CF-Connecting-IP": "198.51.100.77"},
        json={
            "main_wallet_address": main_wallet,
            "agent_private_key": agent_acct.key.hex(),
            "default_slippage_bps": 50,
        },
    )
    assert r_429.status_code == 429


# ---------------------------------------------------------------------------
# 7. SEO Endpoints: /guide, /sitemap.xml, /robots.txt
# ---------------------------------------------------------------------------

def test_seo_endpoints(api_client):
    client, _mock_hl, _agent = api_client

    r_guide = client.get("/guide")
    assert r_guide.status_code == 200
    assert "Free TradingView Alerts to Hyperliquid Webhook" in r_guide.text

    r_sitemap = client.get("/sitemap.xml")
    assert r_sitemap.status_code == 200
    assert "application/xml" in r_sitemap.headers.get("content-type", "")
    assert "https://hlbridge.i4bc.com/guide" in r_sitemap.text

    r_robots = client.get("/robots.txt")
    assert r_robots.status_code == 200
    assert "Sitemap: https://hlbridge.i4bc.com/sitemap.xml" in r_robots.text
