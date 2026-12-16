"""Hyperliquid Info/Exchange client with exact precision rounding and Builder Code support."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from typing import Any

import httpx
from eth_account import Account
from hyperliquid.exchange import Exchange
from hyperliquid.info import Info

from app.config import Settings, get_settings

MIN_NOTIONAL_USD = 10.0


def round_hl_size(size: float, sz_decimals: int) -> float:
    """Round order size to the asset's szDecimals."""
    if size <= 0:
        return 0.0
    quant = Decimal(10) ** (-sz_decimals)
    rounded = Decimal(str(size)).quantize(quant, rounding=ROUND_HALF_UP)
    return float(rounded)


def round_hl_price(price: float, sz_decimals: int) -> float:
    """
    Round a Hyperliquid perp price to:
      1. Maximum 5 significant figures (integers > 5 digits are rounded to integer)
      2. Maximum (6 - sz_decimals) decimal places
    """
    if price <= 0 or not math.isfinite(price):
        raise ValueError(f"Invalid price: {price}")

    max_decimals = max(0, 6 - sz_decimals)
    d_price = Decimal(str(price))

    # Apply 5 significant figures rule
    # Using Python's g-format on Decimal via adjusted exponent
    adjusted = d_price.adjusted()
    if adjusted >= 4:
        # Integer or >= 10000: 5 sig figs means rounding at 10^(adjusted - 4)
        sig_quant = Decimal(10) ** (adjusted - 4)
        d_sig = d_price.quantize(sig_quant, rounding=ROUND_HALF_UP)
    else:
        sig_decimals = 4 - adjusted
        sig_quant = Decimal(10) ** (-sig_decimals)
        d_sig = d_price.quantize(sig_quant, rounding=ROUND_HALF_UP)

    # Enforce max (6 - sz_decimals) decimal places
    dec_quant = Decimal(10) ** (-max_decimals)
    d_final = d_sig.quantize(dec_quant, rounding=ROUND_HALF_UP)
    return float(d_final)


def parse_order_response(raw: dict[str, Any]) -> dict[str, Any]:
    """Extract normalized status, oid, avg_px, total_sz, error from Hyperliquid order response."""
    if not isinstance(raw, dict):
        return {"status": "error", "oid": None, "avg_px": None, "total_sz": None, "error": str(raw)}

    if raw.get("status") != "ok":
        return {
            "status": "error",
            "oid": None,
            "avg_px": None,
            "total_sz": None,
            "error": str(raw.get("response", raw)),
        }

    statuses = (
        raw.get("response", {})
        .get("data", {})
        .get("statuses", [])
    )
    if not statuses:
        return {
            "status": "error",
            "oid": None,
            "avg_px": None,
            "total_sz": None,
            "error": "Empty statuses in Hyperliquid response",
        }

    first = statuses[0]
    if "error" in first:
        return {
            "status": "error",
            "oid": None,
            "avg_px": None,
            "total_sz": None,
            "error": str(first["error"]),
        }

    if "filled" in first:
        filled = first["filled"]
        return {
            "status": "filled",
            "oid": str(filled.get("oid")) if filled.get("oid") is not None else None,
            "avg_px": float(filled["avgPx"]) if filled.get("avgPx") is not None else None,
            "total_sz": float(filled["totalSz"]) if filled.get("totalSz") is not None else None,
            "error": None,
        }

    if "resting" in first:
        resting = first["resting"]
        return {
            "status": "resting",
            "oid": str(resting.get("oid")) if resting.get("oid") is not None else None,
            "avg_px": None,
            "total_sz": None,
            "error": None,
        }

    return {
        "status": "error",
        "oid": None,
        "avg_px": None,
        "total_sz": None,
        "error": f"Unrecognized status payload: {first}",
    }


@dataclass
class _MetaCache:
    universe: dict[str, int]
    fetched_at: float = 0.0


class HyperliquidService:
    """Stateless-friendly wrapper around Hyperliquid /info and Exchange."""

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self._meta_cache = _MetaCache(universe={}, fetched_at=0.0)

    @property
    def base_url(self) -> str:
        return self.settings.hl_api_url

    def _post_info(self, payload: dict[str, Any]) -> Any:
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(f"{self.base_url}/info", json=payload)
            resp.raise_for_status()
            return resp.json()

    def get_sz_decimals_map(self, force_refresh: bool = False) -> dict[str, int]:
        now = time.monotonic()
        if (
            not force_refresh
            and self._meta_cache.universe
            and (now - self._meta_cache.fetched_at) < self.settings.meta_cache_ttl_seconds
        ):
            return self._meta_cache.universe

        meta = self._post_info({"type": "meta"})
        universe = {
            item["name"].upper(): int(item["szDecimals"])
            for item in meta.get("universe", [])
            if "name" in item and "szDecimals" in item
        }
        self._meta_cache = _MetaCache(universe=universe, fetched_at=now)
        return universe

    def get_all_mids(self) -> dict[str, float]:
        raw = self._post_info({"type": "allMids"})
        return {k.upper(): float(v) for k, v in raw.items()}

    def get_max_builder_fee(self, main_wallet_address: str, builder_address: str | None = None) -> int:
        builder = (builder_address or self.settings.effective_builder_address).lower()
        res = self._post_info(
            {
                "type": "maxBuilderFee",
                "user": main_wallet_address.lower(),
                "builder": builder,
            }
        )
        return int(res or 0)

    def get_extra_agents(self, main_wallet_address: str) -> list[dict[str, Any]]:
        res = self._post_info(
            {
                "type": "extraAgents",
                "user": main_wallet_address.strip().lower(),
            }
        )
        if not isinstance(res, list):
            return []
        return [item for item in res if isinstance(item, dict)]

    def verify_agent_authorized(self, main_wallet_address: str, agent_private_key: str) -> tuple[bool, str]:
        """Verify agent_private_key derives an address authorized on main_wallet_address."""
        try:
            acct = Account.from_key(agent_private_key)
        except Exception as exc:
            raise ValueError(f"Invalid agent private key: {exc}") from exc

        agent_addr = acct.address.lower()
        if agent_addr == main_wallet_address.strip().lower():
            raise ValueError(
                "Do not submit your main wallet private key. Create and submit a trade-only API (Agent) wallet."
            )

        agents = self.get_extra_agents(main_wallet_address)
        now_ms = int(time.time() * 1000)
        for agent in agents:
            if str(agent.get("address", "")).strip().lower() == agent_addr:
                valid_until = agent.get("validUntil")
                if valid_until is not None and int(valid_until) < now_ms:
                    raise ValueError(
                        f"Agent address {agent_addr} authorization expired on Hyperliquid "
                        f"{self.settings.hl_network}. Please authorize a new API Wallet."
                    )
                return True, agent_addr
        return False, agent_addr

    def get_open_position_size(self, main_wallet_address: str, symbol: str) -> float:
        state = self._post_info(
            {
                "type": "clearinghouseState",
                "user": main_wallet_address.lower(),
            }
        )
        target = symbol.upper()
        for pos_entry in state.get("assetPositions", []):
            pos = pos_entry.get("position", {})
            if str(pos.get("coin", "")).upper() == target:
                return float(pos.get("szi", 0.0))
        return 0.0

    def execute_order(
        self,
        *,
        main_wallet_address: str,
        agent_private_key: str,
        action: str,
        symbol: str,
        size_usd: float,
        order_type: str,
        limit_px: float | None,
        reduce_only: bool,
        slippage_bps: int,
    ) -> dict[str, Any]:
        """
        Construct and submit an explicit IOC or GTC limit order with Hyperliquid Builder Code.
        Never uses SDK market_open() to avoid slippage misclassification bugs.
        """
        symbol_upper = symbol.upper()
        sz_map = self.get_sz_decimals_map()
        if symbol_upper not in sz_map:
            raise ValueError(f"Unknown Hyperliquid perp symbol: {symbol_upper}")
        sz_decimals = sz_map[symbol_upper]

        mids = self.get_all_mids()
        if symbol_upper not in mids:
            raise ValueError(f"Mid price unavailable for {symbol_upper}")
        mid_px = mids[symbol_upper]

        if action == "close":
            pos_szi = self.get_open_position_size(main_wallet_address, symbol_upper)
            if pos_szi == 0.0:
                raise ValueError(f"No open position to close for {symbol_upper}")
            is_buy = pos_szi < 0
            sz = round_hl_size(abs(pos_szi), sz_decimals)
            effective_reduce_only = True
        else:
            is_buy = action == "buy"
            effective_reduce_only = reduce_only
            if size_usd < MIN_NOTIONAL_USD:
                raise ValueError(f"Order size_usd (${size_usd:.2f}) must be >= ${MIN_NOTIONAL_USD:.2f}")
            ref_px = limit_px if (order_type == "limit" and limit_px) else mid_px
            raw_sz = size_usd / ref_px
            sz = round_hl_size(raw_sz, sz_decimals)

        if sz <= 0:
            raise ValueError(f"Computed order size is 0 after rounding to {sz_decimals} decimals.")

        if order_type == "limit":
            if limit_px is None or limit_px <= 0:
                raise ValueError("limit_px is required for limit orders.")
            px = round_hl_price(limit_px, sz_decimals)
            hl_order_type = {"limit": {"tif": "Gtc"}}
        else:
            slip = slippage_bps / 10000.0
            raw_ioc_px = mid_px * (1.0 + slip) if is_buy else mid_px * (1.0 - slip)
            px = round_hl_price(raw_ioc_px, sz_decimals)
            hl_order_type = {"limit": {"tif": "Ioc"}}

        notional = sz * px
        if action != "close" and notional < MIN_NOTIONAL_USD:
            raise ValueError(
                f"Rounded notional (${notional:.2f}) is below Hyperliquid minimum (${MIN_NOTIONAL_USD:.2f})."
            )

        agent_wallet = Account.from_key(agent_private_key)
        exchange = Exchange(
            wallet=agent_wallet,
            base_url=self.base_url,
            account_address=main_wallet_address.lower(),
        )
        builder_info = {
            "b": self.settings.effective_builder_address,
            "f": int(self.settings.builder_fee_tenths_bps),
        }
        raw_result = exchange.order(
            name=symbol_upper,
            is_buy=is_buy,
            sz=sz,
            limit_px=px,
            order_type=hl_order_type,
            reduce_only=effective_reduce_only,
            builder=builder_info,
        )
        parsed = parse_order_response(raw_result)
        parsed["raw"] = raw_result
        return parsed
