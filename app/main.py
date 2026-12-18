"""FastAPI application for I4BC HL Bridge."""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.crypto import decrypt_secret, encrypt_secret
from app.db import get_db, init_db
from app.hyperliquid_client import HyperliquidService
from app.models import BridgeAccount, TradeLog
from app.schemas import (
    HealthResponse,
    LogsResponse,
    RegisterRequest,
    RegisterResponse,
    TradeLogItem,
    WebhookExecutionResponse,
    WebhookOrderRequest,
)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
MAX_BODY_BYTES = 16384  # 16 KB
SEO_EXEMPT_PATHS = {"/robots.txt", "/sitemap.xml", "/guide"}
logger = logging.getLogger(__name__)


class _SlidingWindowLimiter:
    """Simple in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        q = self._hits[key]
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


def _client_ip(request: Request) -> str:
    cf_ip = request.headers.get("CF-Connecting-IP", "").strip()
    if cf_ip:
        return cf_ip
    return request.client.host if request.client else "unknown"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def create_app(
    *,
    settings_override: Settings | None = None,
    hl_service_override: HyperliquidService | None = None,
) -> FastAPI:
    app = FastAPI(
        title="I4BC HL Bridge",
        description="Non-custodial TradingView-to-Hyperliquid webhook bridge powered by Builder Codes.",
        version="0.1.0",
        lifespan=lifespan,
    )

    def _get_settings() -> Settings:
        return settings_override or get_settings()

    def _get_hl_service() -> HyperliquidService:
        return hl_service_override or HyperliquidService(_get_settings())

    limiter = _SlidingWindowLimiter()

    @app.middleware("http")
    async def security_and_protection_middleware(request: Request, call_next):
        # 1. US & Sanctioned Jurisdiction Geofencing (exempt read-only SEO/documentation paths for crawlers)
        country = request.headers.get("CF-IPCountry", "").strip().upper()
        is_seo_exempt = request.method in ("GET", "HEAD") and request.url.path in SEO_EXEMPT_PATHS
        if country in {"US", "CU", "IR", "KP", "SY"} and not is_seo_exempt:
            resp = JSONResponse(
                status_code=451,
                content={"detail": "Unavailable For Legal Reasons: Service is not available in your jurisdiction."},
            )
        else:
            # 2. Payload size cap (16 KB)
            content_length = request.headers.get("content-length")
            too_large = False
            if content_length is not None:
                try:
                    if int(content_length) > MAX_BODY_BYTES:
                        too_large = True
                except ValueError:
                    too_large = True
            elif request.method in ("POST", "PUT", "PATCH"):
                body = await request.body()
                if len(body) > MAX_BODY_BYTES:
                    too_large = True

            if too_large:
                resp = JSONResponse(
                    status_code=413,
                    content={"detail": f"Payload Too Large: max {MAX_BODY_BYTES} bytes allowed."},
                )
            else:
                # 3. In-memory rate limiting
                path = request.url.path
                ip = _client_ip(request)
                allowed = True
                if path == "/api/register" and request.method == "POST":
                    allowed = limiter.allow(f"reg:{ip}", limit=5, window_seconds=60)
                elif path.startswith("/webhook/") and request.method == "POST":
                    token_part = path.removeprefix("/webhook/").split("/")[0]
                    allowed = limiter.allow(f"wh:{token_part}", limit=30, window_seconds=60)
                elif path.startswith("/api/logs/") and request.method == "GET":
                    allowed = limiter.allow(f"logs:{ip}", limit=60, window_seconds=60)

                if not allowed:
                    resp = JSONResponse(
                        status_code=429,
                        content={"detail": "Too Many Requests: rate limit exceeded."},
                    )
                else:
                    resp = await call_next(request)

        # 4. Strict security headers
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return resp

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_frontend():
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            return JSONResponse({"message": "I4BC HL Bridge API is running."})
        return FileResponse(str(index_path))

    @app.get("/guide", include_in_schema=False)
    def serve_guide():
        guide_path = STATIC_DIR / "guide.html"
        if not guide_path.exists():
            raise HTTPException(status_code=404, detail="Guide not found.")
        return FileResponse(str(guide_path))

    @app.get("/sitemap.xml", include_in_schema=False)
    def serve_sitemap(settings: Settings = Depends(_get_settings)):
        base = settings.public_base_url.rstrip("/")
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"  <url><loc>{base}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n"
            f"  <url><loc>{base}/guide</loc><changefreq>weekly</changefreq><priority>0.9</priority></url>\n"
            "</urlset>\n"
        )
        return Response(content=xml, media_type="application/xml")

    @app.get("/robots.txt", include_in_schema=False)
    def serve_robots(settings: Settings = Depends(_get_settings)):
        base = settings.public_base_url.rstrip("/")
        txt = f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n"
        return Response(content=txt, media_type="text/plain")

    @app.get("/health", response_model=HealthResponse)
    def health(settings: Settings = Depends(_get_settings)):
        return HealthResponse(
            status="ok",
            network=settings.hl_network,
            builder_address=settings.effective_builder_address,
            default_fee_bps=settings.builder_fee_tenths_bps / 10.0,
            builder_fee_tenths_bps=settings.builder_fee_tenths_bps,
        )

    @app.post("/api/register", response_model=RegisterResponse)
    def register_account(
        payload: RegisterRequest,
        db: Session = Depends(get_db),
        settings: Settings = Depends(_get_settings),
        hl: HyperliquidService = Depends(_get_hl_service),
    ):
        # 1. Verify Builder Fee approval >= 30 tenths of bps (0.03%)
        try:
            approved_fee = hl.get_max_builder_fee(payload.main_wallet_address)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Failed to query Hyperliquid maxBuilderFee: {exc}") from exc

        if approved_fee < settings.builder_fee_tenths_bps:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Builder fee not approved. Found {approved_fee} tenths-bps, "
                    f"need >= {settings.builder_fee_tenths_bps} ({settings.builder_fee_percent_str}). "
                    "Please approve the Builder Fee first."
                ),
            )

        # 2. Verify agent_private_key is an authorized agent for main_wallet_address
        try:
            is_authorized, agent_addr = hl.verify_agent_authorized(
                payload.main_wallet_address, payload.agent_private_key
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Failed to verify Hyperliquid extraAgents: {exc}") from exc

        if not is_authorized:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Agent address {agent_addr} is not an active authorized API Wallet for "
                    f"{payload.main_wallet_address} on Hyperliquid {settings.hl_network}."
                ),
            )

        # 3. Encrypt agent private key at rest and upsert account
        try:
            encrypted_key = encrypt_secret(payload.agent_private_key, settings.effective_encryption_key)
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Server MASTER_ENCRYPTION_KEY configuration error: {exc}",
            ) from exc
        existing = db.execute(
            select(BridgeAccount).where(BridgeAccount.main_wallet_address == payload.main_wallet_address)
        ).scalar_one_or_none()

        if existing:
            existing.agent_address = agent_addr
            existing.encrypted_agent_key = encrypted_key
            existing.default_slippage_bps = payload.default_slippage_bps
            account = existing
        else:
            account = BridgeAccount(
                main_wallet_address=payload.main_wallet_address,
                agent_address=agent_addr,
                encrypted_agent_key=encrypted_key,
                secret_token=secrets.token_urlsafe(32),
                default_slippage_bps=payload.default_slippage_bps,
            )
            db.add(account)

        try:
            db.commit()
            db.refresh(account)
        except Exception as exc:
            db.rollback()
            logger.exception("Database error while registering wallet %s: %s", payload.main_wallet_address, exc)
            raise HTTPException(
                status_code=500,
                detail="Failed to save registration in database. Check server storage permissions.",
            ) from exc

        base_url = settings.public_base_url.rstrip("/")
        webhook_url = f"{base_url}/webhook/{account.secret_token}"
        template: dict[str, Any] = {
            "action": "{{strategy.order.action}}",
            "symbol": "{{ticker}}",
            "size_usd": 100,
            "order_type": "market",
            "limit_px": None,
            "reduce_only": False,
            "slippage_bps": account.default_slippage_bps,
            "idempotency_key": "{{timenow}}_{{ticker}}_{{strategy.order.action}}",
        }

        return RegisterResponse(
            webhook_url=webhook_url,
            secret_token=account.secret_token,
            main_wallet_address=account.main_wallet_address,
            agent_address=account.agent_address,
            network=settings.hl_network,
            builder_address=settings.effective_builder_address,
            builder_fee_tenths_bps=settings.builder_fee_tenths_bps,
            tradingview_payload_template=template,
        )

    @app.post("/webhook/{secret_token}", response_model=WebhookExecutionResponse)
    def receive_webhook(
        secret_token: str,
        payload: WebhookOrderRequest,
        db: Session = Depends(get_db),
        settings: Settings = Depends(_get_settings),
        hl: HyperliquidService = Depends(_get_hl_service),
    ):
        account = db.execute(
            select(BridgeAccount).where(BridgeAccount.secret_token == secret_token)
        ).scalar_one_or_none()
        if not account:
            raise HTTPException(status_code=404, detail="Invalid webhook token.")

        fingerprint_src = (
            f"{payload.action}|{payload.symbol}|{payload.size_usd}|"
            f"{payload.order_type}|{payload.limit_px}|{payload.reduce_only}"
        )
        fingerprint = hashlib.sha256(fingerprint_src.encode("utf-8")).hexdigest()

        # Idempotency check 1: explicit idempotency_key
        if payload.idempotency_key:
            dup_key = db.execute(
                select(TradeLog).where(
                    TradeLog.account_id == account.id,
                    TradeLog.idempotency_key == payload.idempotency_key,
                    TradeLog.status != "deduplicated",
                )
            ).scalar_one_or_none()
            if dup_key:
                return WebhookExecutionResponse(
                    status="deduplicated",
                    oid=dup_key.oid,
                    avg_px=dup_key.avg_px,
                    total_sz=dup_key.total_sz,
                    symbol=payload.symbol,
                    action=payload.action,
                    builder_address=settings.effective_builder_address,
                    builder_fee_tenths_bps=settings.builder_fee_tenths_bps,
                    deduplicated=True,
                )

        # Idempotency check 2: 5-second anti-double-fire window on identical payload fingerprint
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=settings.dedup_window_seconds)
        recent_dup = db.execute(
            select(TradeLog)
            .where(
                TradeLog.account_id == account.id,
                TradeLog.fingerprint == fingerprint,
                TradeLog.created_at >= cutoff,
                TradeLog.status != "deduplicated",
            )
            .order_by(desc(TradeLog.id))
            .limit(1)
        ).scalar_one_or_none()

        if recent_dup:
            return WebhookExecutionResponse(
                status="deduplicated",
                oid=recent_dup.oid,
                avg_px=recent_dup.avg_px,
                total_sz=recent_dup.total_sz,
                symbol=payload.symbol,
                action=payload.action,
                builder_address=settings.effective_builder_address,
                builder_fee_tenths_bps=settings.builder_fee_tenths_bps,
                deduplicated=True,
            )

        # Decrypt agent key in memory and execute order
        slippage = payload.slippage_bps or account.default_slippage_bps
        try:
            agent_key = decrypt_secret(account.encrypted_agent_key, settings.effective_encryption_key)
            result = hl.execute_order(
                main_wallet_address=account.main_wallet_address,
                agent_private_key=agent_key,
                action=payload.action,
                symbol=payload.symbol,
                size_usd=payload.size_usd,
                order_type=payload.order_type,
                limit_px=payload.limit_px,
                reduce_only=payload.reduce_only,
                slippage_bps=slippage,
            )
        except Exception as exc:
            log_entry = TradeLog(
                account_id=account.id,
                idempotency_key=payload.idempotency_key,
                fingerprint=fingerprint,
                action=payload.action,
                symbol=payload.symbol,
                size_usd=payload.size_usd,
                order_type=payload.order_type,
                limit_px=payload.limit_px,
                reduce_only=payload.reduce_only,
                status="error",
                error_message=str(exc),
            )
            db.add(log_entry)
            db.commit()
            return WebhookExecutionResponse(
                status="error",
                symbol=payload.symbol,
                action=payload.action,
                builder_address=settings.effective_builder_address,
                builder_fee_tenths_bps=settings.builder_fee_tenths_bps,
                error=str(exc),
            )

        log_entry = TradeLog(
            account_id=account.id,
            idempotency_key=payload.idempotency_key,
            fingerprint=fingerprint,
            action=payload.action,
            symbol=payload.symbol,
            size_usd=payload.size_usd,
            order_type=payload.order_type,
            limit_px=payload.limit_px,
            reduce_only=payload.reduce_only,
            status=result["status"],
            oid=result.get("oid"),
            avg_px=result.get("avg_px"),
            total_sz=result.get("total_sz"),
            error_message=result.get("error"),
            raw_response_json=json.dumps(result.get("raw")) if result.get("raw") is not None else None,
        )
        db.add(log_entry)
        db.commit()

        return WebhookExecutionResponse(
            status=result["status"],
            oid=result.get("oid"),
            avg_px=result.get("avg_px"),
            total_sz=result.get("total_sz"),
            symbol=payload.symbol,
            action=payload.action,
            builder_address=settings.effective_builder_address,
            builder_fee_tenths_bps=settings.builder_fee_tenths_bps,
            error=result.get("error"),
        )

    @app.get("/api/logs/{secret_token}", response_model=LogsResponse)
    def get_logs(
        secret_token: str,
        db: Session = Depends(get_db),
        settings: Settings = Depends(_get_settings),
    ):
        account = db.execute(
            select(BridgeAccount).where(BridgeAccount.secret_token == secret_token)
        ).scalar_one_or_none()
        if not account:
            raise HTTPException(status_code=404, detail="Invalid webhook token.")

        rows = db.execute(
            select(TradeLog)
            .where(TradeLog.account_id == account.id)
            .order_by(desc(TradeLog.id))
            .limit(50)
        ).scalars().all()

        return LogsResponse(
            network=settings.hl_network,
            main_wallet_address=account.main_wallet_address,
            agent_address=account.agent_address,
            logs=[
                TradeLogItem(
                    id=r.id,
                    action=r.action,
                    symbol=r.symbol,
                    size_usd=r.size_usd,
                    order_type=r.order_type,
                    limit_px=r.limit_px,
                    reduce_only=r.reduce_only,
                    status=r.status,
                    oid=r.oid,
                    avg_px=r.avg_px,
                    total_sz=r.total_sz,
                    error_message=r.error_message,
                    created_at=r.created_at,
                )
                for r in rows
            ],
        )

    return app


app = create_app()
