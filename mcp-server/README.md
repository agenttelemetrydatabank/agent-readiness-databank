# Agent-Readiness Telemetry Data Bank — MCP Server

An MCP server that tells your AI agent how to approach any major website before it spends tokens on the wrong strategy.

Every day we scan the top 10,000 domains for the things that decide whether an agent succeeds or gets blocked: `llms.txt`, OpenAPI specs, `robots.txt` rules for AI bots (GPTBot, ClaudeBot, and others), and WAF/anti-bot friction. Each domain gets an agent-readiness score from 0 to 100 and a recommended interaction strategy.

## Tools

- `check_domain_agent_readiness` — score, discovery artifacts, robots policy, WAF signals, and the recommended strategy for one domain.
- `get_databank_global_stats` — global adoption numbers (llms.txt, OpenAPI, bot blocking, WAF) plus the 25 most agent-ready domains.

## Install (no clone, no build)

Claude Desktop — add to `claude_desktop_config.json`:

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

Cursor — add to `.cursor/mcp.json`:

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

## API key: optional

No key is needed to start. The free tier allows 100 API requests per day per IP, which covers typical MCP use.

If you outgrow it, a Pro key ($9/month, or $19 one-time lifetime) removes the limit:

- Pro: https://agent-readiness-api.iykykblog.workers.dev/v1/subscribe
- Lifetime: https://agent-readiness-api.iykykblog.workers.dev/v1/subscribe?plan=lifetime

Then pass the key in the config:

```json
{
  "mcpServers": {
    "agent-readiness": {
      "command": "npx",
      "args": ["-y", "@agenttelemetrydatabank/mcp-server"],
      "env": { "DATABANK_API_KEY": "ar_live_..." }
    }
  }
}
```

## REST API

The same data is available over plain HTTPS, no key needed for the free tier:

```bash
curl https://agent-readiness-api.iykykblog.workers.dev/v1/domain/stripe.com
curl https://agent-readiness-api.iykykblog.workers.dev/v1/stats
```

Full docs: https://agent-readiness-api.iykykblog.workers.dev/llms.txt
OpenAPI spec: https://agent-readiness-api.iykykblog.workers.dev/openapi.json

## Source

Scanner, API, and this server: https://github.com/agenttelemetrydatabank/agent-readiness-databank

MIT licensed.
