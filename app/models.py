"""ORM models for registered bridge accounts and sanitized trade execution logs."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BridgeAccount(Base):
    __tablename__ = "bridge_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    main_wallet_address: Mapped[str] = mapped_column(String(42), index=True, nullable=False)
    agent_address: Mapped[str] = mapped_column(String(42), nullable=False)
    encrypted_agent_key: Mapped[str] = mapped_column(Text, nullable=False)
    secret_token: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    default_slippage_bps: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    logs: Mapped[list["TradeLog"]] = relationship(
        back_populates="account", cascade="all, delete-orphan"
    )


class TradeLog(Base):
    __tablename__ = "trade_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("bridge_accounts.id"), index=True, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    symbol: Mapped[str] = mapped_column(String(32), nullable=False)
    size_usd: Mapped[float] = mapped_column(Float, nullable=False)
    order_type: Mapped[str] = mapped_column(String(16), nullable=False)
    limit_px: Mapped[float | None] = mapped_column(Float, nullable=True)
    reduce_only: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)  # filled | resting | error | deduplicated
    oid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    avg_px: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_sz: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_response_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True, nullable=False)

    account: Mapped["BridgeAccount"] = relationship(back_populates="logs")
