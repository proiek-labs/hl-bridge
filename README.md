# I4BC HL Bridge (`hlbridge.i4bc.com`)

**TradingView Alerts → Hyperliquid — $0/month, non-custodial, 0.03% builder fee only on fills.**

I4BC HL Bridge is an open-source, zero-subscription webhook bridge that routes TradingView alerts directly to Hyperliquid perpetuals using **Hyperliquid Builder Codes** (`3 bps` / `0.03%` on executed fills, revocable in 1 click anytime at [app.hyperliquid.xyz/builderCodes](https://app.hyperliquid.xyz/builderCodes)).

> **Compliance Notice:** Not available to US persons or residents. Enforced at the edge via Cloudflare WAF and in FastAPI middleware (`CF-IPCountry: US` → HTTP `451`).

---

## 2-Minute Hosted Setup (`https://hlbridge.i4bc.com`)

1. **Connect Wallet:** Open [https://hlbridge.i4bc.com](https://hlbridge.i4bc.com) and connect MetaMask or Rabby (auto-switches to Arbitrum `chainId 42161`).
2. **Approve Builder Fee (Max `0.03%`):** Click **Approve Builder Fee** to sign Hyperliquid's official EIP-712 `ApproveBuilderFee` typed data from your main wallet. No subscription, no upfront deposit.
3. **Register Trade-Only API (Agent) Wallet:** Create an API Wallet in Hyperliquid (`More → API`), authorize it, and paste its private key into Step 3. You immediately receive:
   - Your personal TradingView Webhook URL (`https://hlbridge.i4bc.com/webhook/<token>`)
   - Ready-to-paste TradingView JSON alert payload
   - **$12 Test Order** & **Close BTC Position** buttons to verify end-to-end execution in 10 seconds.

---

## TradingView Pine Script v6 Template

Use the included non-repainting (`barstate.isconfirmed`) EMA Crossover + ATR Stop/Target template:
- [`tradingview/i4bc_hl_bridge_template.pine`](tradingview/i4bc_hl_bridge_template.pine)

Set your TradingView Alert **Webhook URL** to your generated URL and the **Message** to:
```text
{{strategy.order.alert_message}}
```

Or use raw JSON in any TradingView alert:
```json
{
  "action": "buy",
  "symbol": "BTC",
  "size_usd": 100,
  "order_type": "market",
  "limit_px": null,
  "reduce_only": false,
  "slippage_bps": 50,
  "idempotency_key": "{{timenow}}_{{ticker}}_{{strategy.order.action}}"
}
```

---

## Self-Hosted Docker Setup

### 1. Configure Environment
```bash
git clone https://github.com/proiek-labs/hl-bridge.git
cd hl-bridge
cp .env.example .env

# Generate a 32-byte base64 MASTER_ENCRYPTION_KEY:
python3 -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```
Edit `.env` and set `MASTER_ENCRYPTION_KEY`, `BUILDER_ADDRESS` (or `RABBY_WALLET`), and `HL_NETWORK` (`testnet` or `mainnet`).

### 2. Run with Docker Compose
```bash
docker compose up -d --build
curl -s http://localhost:8000/health
```

### 3. Run Locally & Test
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -v
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

---

## Security & Non-Custodial Audit Notes

- **Zero Custody / Zero Withdrawal Capability:** The bridge **never** asks for or stores your main wallet private key (`verify_agent_authorized` explicitly rejects main-wallet keys). Hyperliquid API (Agent) wallets can only sign orders and **cannot withdraw or transfer funds**.
- **Encryption at Rest:** Submitted Agent private keys are encrypted with **AES-256-GCM** using a unique random 96-bit nonce per record and a server-side `MASTER_ENCRYPTION_KEY` ([`app/crypto.py`](app/crypto.py)).
- **Explicit IOC Limit Orders & Builder Code Precision:** Never relies on SDK `market_open` with builder fees. Constructs explicit `{"limit": {"tif": "Ioc"}}` (or `Gtc`) orders using live `allMids` ± `slippage_bps` and `builder={"b": BUILDER_ADDRESS, "f": 30}` ([`app/hyperliquid_client.py`](app/hyperliquid_client.py)).
- **Exact Hyperliquid Rounding:** Sizes are rounded to `szDecimals` (with `>= $10` notional enforcement); prices are rounded to **max 5 significant figures** and **max `6 - szDecimals` decimal places**.
- **Anti-Double-Fire Idempotency:** Deduplicates identical alerts within a 5-second window or by `idempotency_key` so TradingView retries never double-enter positions.
- **US Geofencing:** Enforced both at Cloudflare WAF edge and in FastAPI middleware (`CF-IPCountry: US` → HTTP `451`).
