# Agent-Readiness Telemetry Data Bank
[![Agent Readiness Databank MCP server](https://mcprush.com/badge/agent-readiness-databank-mcp/card.svg)](https://mcprush.com/to/agent-readiness-databank-mcp?ref=badge)

**Before your agent burns tokens on the wrong approach, check how the target site treats agents.**

Every day we probe the top 10,000 websites for the signals that decide whether an AI agent succeeds or gets blocked: `llms.txt`, OpenAPI specs, `robots.txt` rules for AI bots (GPTBot, ClaudeBot, Google-Extended, CCBot), and WAF/anti-bot friction. Each domain gets an agent-readiness score (0 to 100) and a recommended interaction strategy.

**Use it in 10 seconds, no key needed:**

```bash
curl https://agent-readiness-api.iykykblog.workers.dev/v1/domain/stripe.com
curl https://agent-readiness-api.iykykblog.workers.dev/v1/stats
```

**Or give your agent the MCP server** (Claude Desktop, Cursor, any MCP client):

```json
{
  "mcpServers": {
    "agent-readiness": {
      "command": "npx",
      "args": ["-y", "@agenttelemetrydatabank/mcp-server"]
    }
  }
}
```

## Pricing

- **Free** — 100 API requests/day per IP, no key, no signup. Enough for typical MCP use.
- **Pro, $9/month** — an `ar_live_` API key with unlimited requests, provisioned instantly by Stripe Checkout: https://agent-readiness-api.iykykblog.workers.dev/v1/subscribe
- **Lifetime, $19 one-time** — the same unlimited key, no subscription: https://agent-readiness-api.iykykblog.workers.dev/v1/subscribe?plan=lifetime

The API key is always optional. It only removes the free-tier rate limit.

### Free data mirror

The raw daily scan output is also published as static JSON on GitHub Pages (https://agenttelemetrydatabank.github.io/agent-readiness-databank/). It is the same underlying data with no API conveniences: no per-domain lookup API, no key support, GitHub's own rate limits and caching, and no uptime commitment. The API above is the supported way to consume the databank.

## How it works

A zero-cost ($0/month), fully automated data pipeline, Cloudflare Worker edge API, and Model Context Protocol (MCP) server that probes the top 10,000 websites daily for AI-agent compatibility.

## Architecture

1. **Daily Scanner (GitHub Actions + Python `httpx` / `asyncio`)**
   - `scripts/fetch_domains.py` downloads the latest Tranco Top 1M list and writes the top 10,000 valid domains to `data/domains.txt` (retaining the previous list if the download fails).
   - `scripts/probe.py` concurrently probes each domain's homepage friction/WAF headers, `robots.txt` policies (`GPTBot`, `ClaudeBot`, `Google-Extended`, `CCBot`), and AI discovery endpoints (`/llms.txt`, `/llms-full.txt`, `/openapi.json`, `/swagger.json`, `/.well-known/ai-plugin.json`).
   - `.github/workflows/daily_scan.yml` runs daily at 02:00 UTC and commits compact JSON files to `docs/`.

2. **Zero-Cost Storage & CDN (GitHub Pages)**
   - Static JSON files live in `docs/index.json` and `docs/domains/<domain>.json` and are served globally over HTTPS via GitHub Pages.

3. **Edge API & Monetization Layer (Cloudflare Workers + KV + Stripe)**
   - Proxies GitHub Pages with 1-hour edge caching (`cacheTtl: 3600`).
   - Exempts `/`, `/llms.txt`, `/openapi.json`, `/v1/subscribe`, `/v1/webhook/stripe`, and `/v1/success` from rate limiting.
   - Enforces a 100 requests/day per-IP free tier on `/v1/domain/*` and `/v1/stats` via Cloudflare KV (`API_KEYS`), and unlocks unlimited requests with `Authorization: Bearer <token>`.
   - Serverless Stripe Checkout (`GET /v1/subscribe`) + Web Crypto HMAC-SHA256 webhook (`POST /v1/webhook/stripe`) auto-provisions `ar_live_` API keys in KV and displays them at `GET /v1/success?session_id={CHECKOUT_SESSION_ID}`.

4. **MCP Server (`mcp-server/`)**
   - Stdio Model Context Protocol server exposing `check_domain_agent_readiness` and `get_databank_global_stats` to Claude Desktop, Cursor, and other MCP clients.

## Repository Layout

```text
agent-readiness-databank/
├── .github/workflows/daily_scan.yml
├── scripts/
│   ├── fetch_domains.py
│   ├── probe.py
│   └── requirements.txt
├── worker/
│   ├── src/index.ts
│   ├── wrangler.toml
│   ├── tsconfig.json
│   └── package.json
├── mcp-server/
│   ├── src/index.ts
│   ├── tsconfig.json
│   └── package.json
├── docs/
│   ├── .nojekyll
│   ├── index.json
│   └── domains/example.com.json
└── README.md
```

## Deterministic Scoring Rules

Every domain starts at `agent_score = 50` (clamped to `[0, 100]`):

- `+25` if `/llms.txt` or `/llms-full.txt` returns HTTP `200`, `Content-Type` is `text/plain` or `text/markdown` (rejecting `text/html`), and body > 50 bytes.
- `+15` if `/openapi.json`, `/swagger.json`, or `/.well-known/ai-plugin.json` returns HTTP `200` and valid JSON containing `openapi`, `swagger`, or `schema_version`.
- `+10` if `robots.txt` was fetched and neither `GPTBot` nor `ClaudeBot` is disallowed.
- `-20` if `robots.txt` explicitly disallows `GPTBot` or `ClaudeBot`.
- `-30` if homepage `GET https://{domain}/` returns HTTP `403`, `429`, or `503`.
- `-25` if WAF/anti-bot friction is detected (`cf-mitigated`, `x-datadome`, `x-akamai-transformed`, `x-sucuri-id`, `x-px-*`, or Cloudflare `403`/`503`/challenge interstitial).

### Recommended Strategy

1. `direct_api_or_llms_txt` — `openapi_spec.exists` or `llms_txt.exists` (or `llms_full_txt.exists`)
2. `lightweight_http_fetch` — `agent_score >= 50`
3. `stealth_browser_with_proxy` — WAF detected or homepage returned `403` / `429` / `503`
4. `headless_browser` — all other cases

## Live Endpoints

- **Edge API:** https://agent-readiness-api.iykykblog.workers.dev
- **Agent Docs (`llms.txt`):** https://agent-readiness-api.iykykblog.workers.dev/llms.txt
- **OpenAPI 3.1.0 Spec:** https://agent-readiness-api.iykykblog.workers.dev/openapi.json
- **GitHub Pages CDN:** https://agenttelemetrydatabank.github.io/agent-readiness-databank/
- **Pro Monthly ($9/month):** https://agent-readiness-api.iykykblog.workers.dev/v1/subscribe
- **Lifetime Early-Adopter ($19 one-time):** https://agent-readiness-api.iykykblog.workers.dev/v1/subscribe?plan=lifetime

## Quickstart & Deployment

### 1. Local Scanner Test

```bash
pip install -r scripts/requirements.txt
python scripts/fetch_domains.py
python scripts/probe.py --limit 20
```

### 2. Clone & GitHub Pages

```bash
git clone https://github.com/agenttelemetrydatabank/agent-readiness-databank.git
cd agent-readiness-databank
```

GitHub Pages is served from branch `main` folder `/docs` at https://agenttelemetrydatabank.github.io/agent-readiness-databank/.

### 3. Deploy the Cloudflare Worker

```bash
cd worker
npm install
npx wrangler login
npx wrangler secret put STRIPE_SECRET_KEY
npx wrangler secret put STRIPE_PRICE_ID
npx wrangler secret put STRIPE_LIFETIME_PRICE_ID
npx wrangler secret put STRIPE_WEBHOOK_SECRET
npx wrangler deploy
```

### 4. Run the MCP Server

No clone or build needed — see the install configs at the top of this README or in `mcp-server/README.md`. The API key (`DATABANK_API_KEY`) is optional; the free tier allows 100 requests/day per IP, and the server only sends the key header when one is set.

To run from source instead:

```bash
cd mcp-server
npm install
npm run build
DATABANK_API_URL="https://agent-readiness-api.iykykblog.workers.dev" \
DATABANK_API_KEY="ar_live_..." \
npm start
```

### 5. Verify Live Endpoints

```bash
curl -i https://agent-readiness-api.iykykblog.workers.dev/llms.txt
curl -s https://agent-readiness-api.iykykblog.workers.dev/openapi.json | head -c 400
curl -s https://agent-readiness-api.iykykblog.workers.dev/v1/stats
curl -s https://agent-readiness-api.iykykblog.workers.dev/v1/domain/cloudflare.com
```
