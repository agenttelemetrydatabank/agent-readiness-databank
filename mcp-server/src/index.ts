#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const API_BASE_URL = (
  process.env.DATABANK_API_URL ||
  "https://agent-readiness-api.YOUR_SUBDOMAIN.workers.dev"
).replace(/\/+$/, "");

function sanitizeDomainInput(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
    .split(/[/?#]/, 1)[0]
    .split(":", 1)[0]
    .replace(/^\.+|\.+$/g, "");
}

function buildRequestHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "User-Agent": "AgentReadinessMCP/1.0",
  };
  const apiKey = process.env.DATABANK_API_KEY?.trim();
  if (apiKey) {
    headers["Authorization"] = `Bearer ${apiKey}`;
  }
  return headers;
}

async function fetchJsonEndpoint(path: string): Promise<{
  ok: boolean;
  status: number;
  data: unknown;
}> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    method: "GET",
    headers: buildRequestHeaders(),
  });

  const text = await response.text();
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw_body: text };
  }

  return {
    ok: response.ok,
    status: response.status,
    data,
  };
}

const server = new McpServer({
  name: "agent-readiness-databank",
  version: "1.0.0",
});

server.tool(
  "check_domain_agent_readiness",
  "Check AI-agent compatibility telemetry, discovery endpoints (llms.txt, OpenAPI), robots.txt rules, WAF friction signals, and recommended interaction strategy for a given domain.",
  {
    domain: z
      .string()
      .min(1)
      .describe("Domain name to query, e.g. 'stripe.com' or 'cloudflare.com'"),
  },
  async ({ domain }) => {
    const cleanDomain = sanitizeDomainInput(domain);
    if (!cleanDomain) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                error: "invalid_domain",
                message: "Please provide a valid domain name such as 'stripe.com'.",
              },
              null,
              2
            ),
          },
        ],
      };
    }

    try {
      const result = await fetchJsonEndpoint(
        `/v1/domain/${encodeURIComponent(cleanDomain)}`
      );

      return {
        isError: !result.ok,
        content: [
          {
            type: "text",
            text: JSON.stringify(result.data, null, 2),
          },
        ],
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                error: "request_failed",
                domain: cleanDomain,
                message,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  }
);

server.tool(
  "get_databank_global_stats",
  "Fetch global AI-agent readiness adoption metrics across all scanned domains and the top 25 highest-scoring agent-ready domains.",
  {},
  async () => {
    try {
      const result = await fetchJsonEndpoint("/v1/stats");
      return {
        isError: !result.ok,
        content: [
          {
            type: "text",
            text: JSON.stringify(result.data, null, 2),
          },
        ],
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                error: "request_failed",
                message,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  }
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("Fatal MCP server error:", error);
  process.exit(1);
});
