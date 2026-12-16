"""Pydantic request and response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class HealthResponse(BaseModel):
    status: str
    network: str
    builder_address: str
    default_fee_bps: float
    builder_fee_tenths_bps: int


class RegisterRequest(BaseModel):
    main_wallet_address: str = Field(..., min_length=42, max_length=42)
    agent_private_key: str = Field(..., min_length=1)
    default_slippage_bps: int = Field(default=50, ge=1, le=1000)

    @field_validator("main_wallet_address")
    @classmethod
    def validate_wallet(cls, v: str) -> str:
        v = v.strip()
        if not v.startswith("0x") or len(v) != 42:
            raise ValueError("main_wallet_address must be a 42-character 0x EVM address.")
        return v.lower()

    @field_validator("agent_private_key")
    @classmethod
    def validate_privkey(cls, v: str) -> str:
        v = v.strip()
        if not v.startswith(("0x", "0X")):
            v = "0x" + v
        else:
            v = "0x" + v[2:]
        if len(v) != 66:
            raise ValueError("agent_private_key must be a 64-hex-character (32-byte) private key.")
        try:
            bytes.fromhex(v[2:])
        except ValueError as exc:
            raise ValueError("agent_private_key must contain valid hexadecimal characters.") from exc
        return v


class RegisterResponse(BaseModel):
    webhook_url: str
    secret_token: str
    main_wallet_address: str
    agent_address: str
    network: str
    builder_address: str
    builder_fee_tenths_bps: int
    tradingview_payload_template: dict[str, Any]


class WebhookOrderRequest(BaseModel):
    action: Literal["buy", "sell", "close"]
    symbol: str = Field(..., min_length=1, max_length=24)
    size_usd: float = Field(default=0.0, ge=0.0)
    order_type: Literal["market", "limit"] = "market"
    limit_px: float | None = Field(default=None, gt=0)
    reduce_only: bool = False
    slippage_bps: int | None = Field(default=None, ge=1, le=2000)
    idempotency_key: str | None = Field(default=None, max_length=128)

    @field_validator("symbol")
    @classmethod
    def normalize_symbol(cls, v: str) -> str:
        return v.strip().upper()


class WebhookExecutionResponse(BaseModel):
    status: Literal["filled", "resting", "error", "deduplicated"]
    oid: str | None = None
    avg_px: float | None = None
    total_sz: float | None = None
    symbol: str
    action: str
    builder_address: str
    builder_fee_tenths_bps: int
    error: str | None = None
    deduplicated: bool = False


class TradeLogItem(BaseModel):
    id: int
    action: str
    symbol: str
    size_usd: float
    order_type: str
    limit_px: float | None
    reduce_only: bool
    status: str
    oid: str | None
    avg_px: float | None
    total_sz: float | None
    error_message: str | None
    created_at: datetime


class LogsResponse(BaseModel):
    network: str
    main_wallet_address: str
    agent_address: str
    logs: list[TradeLogItem]
