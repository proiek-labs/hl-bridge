"""Application configuration loaded from .env.local, .env, or environment."""

from __future__ import annotations

import base64
import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

# Load .env.local first (if present), then .env without overriding explicit env vars
_REPO_ROOT = Path(__file__).resolve().parent.parent
for _env_file in (_REPO_ROOT / ".env.local", _REPO_ROOT / ".env"):
    if _env_file.exists():
        load_dotenv(_env_file, override=False)

_EPHEMERAL_DEV_KEY: str | None = None


def _get_or_create_dev_key() -> str:
    global _EPHEMERAL_DEV_KEY
    if _EPHEMERAL_DEV_KEY is None:
        _EPHEMERAL_DEV_KEY = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
        logger.warning(
            "MASTER_ENCRYPTION_KEY is not set; using an ephemeral in-memory key. "
            "Set MASTER_ENCRYPTION_KEY in .env for persistent key decryption across restarts."
        )
    return _EPHEMERAL_DEV_KEY


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    hl_network: Literal["testnet", "mainnet"] = "testnet"
    rabby_wallet: str = "0x42EfCF403b19Edb104419cb7db08A10edbA24a16"
    builder_address: str = ""
    builder_fee_tenths_bps: int = 30  # 30 tenths of a bps = 3 bps = 0.03%
    master_encryption_key: str = ""
    database_url: str = "sqlite:///./data/hl_bridge.db"
    public_base_url: str = "https://hlbridge.i4bc.com"
    meta_cache_ttl_seconds: int = 300
    dedup_window_seconds: int = 5

    @property
    def effective_builder_address(self) -> str:
        addr = (self.builder_address or self.rabby_wallet).strip()
        if not addr:
            raise ValueError("BUILDER_ADDRESS or RABBY_WALLET must be configured.")
        return addr.lower()

    @property
    def effective_encryption_key(self) -> str:
        key = self.master_encryption_key.strip()
        if key:
            return key
        return _get_or_create_dev_key()

    @property
    def hl_api_url(self) -> str:
        if self.hl_network == "mainnet":
            return "https://api.hyperliquid.xyz"
        return "https://api.hyperliquid-testnet.xyz"

    @property
    def builder_fee_percent_str(self) -> str:
        # 30 tenths of bps -> 0.03%
        pct = self.builder_fee_tenths_bps / 1000.0
        return f"{pct:g}%"


@lru_cache
def get_settings() -> Settings:
    return Settings()
