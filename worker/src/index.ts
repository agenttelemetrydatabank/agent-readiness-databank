export interface Env {
  GITHUB_PAGES_BASE_URL: string;
  API_KEYS: KVNamespace;
  STRIPE_SECRET_KEY?: string;
  STRIPE_PRICE_ID?: string;
  STRIPE_LIFETIME_PRICE_ID?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  STRIPE_MODE?: string;
}

const FREE_DAILY_LIMIT = 100;
const EDGE_CACHE_TTL_SECONDS = 3600;
const RATE_LIMIT_TTL_SECONDS = 86400;
const SESSION_KEY_TTL_SECONDS = 86400;
const STRIPE_WEBHOOK_TOLERANCE_SECONDS = 300;

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Stripe-Signature",
};

function utcDateKey(): string {
  return new Date().toISOString().slice(0, 10);
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function htmlResponse(
  html: string,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeDomain(raw: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return null;
  }

  let value = decoded.trim().toLowerCase();
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  value = value.split(/[/?#]/, 1)[0] ?? "";
  value = value.split(":", 1)[0] ?? "";
  value = value.replace(/^\.+|\.+$/g, "");

  if (!value || value.length > 253) {
    return null;
  }

  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value)) {
    return null;
  }

  return value;
}

function generateApiKey(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `ar_live_${hex}`;
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function verifyStripeSignature(
  rawBody: string,
  signatureHeader: string | null,
  webhookSecret: string
): Promise<boolean> {
  if (!signatureHeader) {
    return false;
  }

  let timestamp: string | null = null;
  const v1Signatures: string[] = [];

  for (const part of signatureHeader.split(",")) {
    const [rawKey, ...rest] = part.trim().split("=");
    if (!rawKey || rest.length === 0) continue;
    const value = rest.join("=");
    if (rawKey === "t") {
      timestamp = value;
    } else if (rawKey === "v1") {
      v1Signatures.push(value);
    }
  }

  if (!timestamp || v1Signatures.length === 0) {
    return false;
  }

  const parsedTs = Number.parseInt(timestamp, 10);
  if (!Number.isFinite(parsedTs)) {
    return false;
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSeconds - parsedTs) > STRIPE_WEBHOOK_TOLERANCE_SECONDS) {
    return false;
  }

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(webhookSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signedPayload = `${timestamp}.${rawBody}`;
  const macBuffer = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(signedPayload)
  );
  const expectedHex = Array.from(new Uint8Array(macBuffer), (b) =>
    b.toString(16).padStart(2, "0")
  ).join("");

  return v1Signatures.some((sig) => timingSafeEqual(sig.toLowerCase(), expectedHex));
}

function buildLlmsTxt(origin: string): string {
  return `# Agent-Readiness Telemetry Data Bank API

> Daily AI-agent compatibility telemetry for the top 10,000 web domains, served at the edge.

## Purpose
This API helps autonomous AI agents, scrapers, and orchestration frameworks decide the lowest-cost, most compliant way to interact with a target domain before making a request.

## Base URL
${origin}

## Discovery Endpoints (Exempt from Rate Limits)
- \`GET /\` or \`GET /llms.txt\` — This markdown documentation for AI agents.
- \`GET /openapi.json\` — OpenAPI 3.1.0 machine-readable specification.

## Telemetry Endpoints
- \`GET /v1/domain/{domain}\` — Returns the latest agent-readiness score, discovery artifacts (\`llms.txt\`, \`llms-full.txt\`, OpenAPI, \`ai-plugin.json\`), \`robots.txt\` policy for AI bots, WAF/friction signals, and \`recommended_strategy\`.
- \`GET /v1/stats\` — Returns global adoption metrics across all scanned domains plus the top 25 highest-scoring agent-ready domains.

## Authentication, Rate Limits & Upgrade
- **Free Tier (no key):** ${FREE_DAILY_LIMIT} requests per IP per UTC day.
- **Pro Monthly ($9/month):** Upgrade at ${origin}/v1/subscribe to receive an instant \`ar_live_...\` API key via Stripe Checkout.
- **Lifetime Early-Adopter ($19 one-time):** Purchase at ${origin}/v1/subscribe?plan=lifetime for unlimited lifetime access with no recurring subscription.
- **Using Your Key:** Pass \`Authorization: Bearer <YOUR_API_KEY>\` on \`/v1/*\` requests for unlimited daily access.

## Billing Endpoints
- \`GET /v1/subscribe\` — Redirects to Stripe Checkout for the $9/month Pro subscription.
- \`GET /v1/subscribe?plan=lifetime\` — Redirects to Stripe Checkout for the $19 one-time Lifetime Early-Adopter key.
- \`GET /v1/success?session_id={CHECKOUT_SESSION_ID}\` — Returns the provisioned API key (HTML or JSON when \`Accept: application/json\` is sent).

## Response Schema (\`/v1/domain/{domain}\`)
\`\`\`json
{
  "domain": "stripe.com",
  "scanned_at": "2026-12-16T02:14:05Z",
  "agent_score": 85,
  "recommended_strategy": "direct_api_or_llms_txt",
  "discovery": {
    "llms_txt": { "exists": true, "url": "https://stripe.com/llms.txt", "bytes": 4120 },
    "llms_full_txt": { "exists": false, "url": null, "bytes": 0 },
    "openapi_spec": { "exists": true, "url": "https://stripe.com/openapi.json" },
    "ai_plugin_json": { "exists": false, "url": null }
  },
  "robots_policy": {
    "robots_txt_found": true,
    "gptbot": "allowed",
    "claudebot": "allowed",
    "google_extended": "allowed",
    "ccbot": "disallowed"
  },
  "friction_signals": {
    "http_status": 200,
    "waf_detected": "none",
    "captcha_likely": false,
    "rate_limit_headers": false,
    "response_time_ms": 142
  }
}
\`\`\`

## How Agents Should Act on \`recommended_strategy\`
1. \`direct_api_or_llms_txt\` — Prefer fetching \`discovery.llms_txt.url\`, \`discovery.llms_full_txt.url\`, or calling endpoints documented in \`discovery.openapi_spec.url\`. Avoid HTML scraping.
2. \`lightweight_http_fetch\` — Standard HTTP GET (\`fetch\` / \`httpx\` / \`curl\`) works reliably without browser rendering.
3. \`headless_browser\` — Use a standard headless browser (e.g. Playwright/Chromium) to render client-side content.
4. \`stealth_browser_with_proxy\` — Strong WAF or anti-bot friction detected (403/429/503 or WAF headers). Respect \`robots_policy\` and use authorized APIs or hardened browser infrastructure if permitted.
`;
}

function buildOpenApiSpec(origin: string): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "Agent-Readiness Telemetry Data Bank API",
      version: "1.0.0",
      description: `Edge API serving daily AI-agent compatibility telemetry, discovery endpoints, robots.txt policies, and WAF friction signals for the top 10,000 web domains. Free tier includes 100 requests/day per IP; upgrade for unlimited access at ${origin}/v1/subscribe.`,
    },
    servers: [{ url: origin }],
    components: {
      securitySchemes: {
        BearerAuth: {
          type: "http",
          scheme: "bearer",
          description: `Optional Bearer API key for unlimited daily requests. Obtain a key at ${origin}/v1/subscribe.`,
        },
      },
      schemas: {
        DiscoveryTextArtifact: {
          type: "object",
          required: ["exists", "url", "bytes"],
          properties: {
            exists: { type: "boolean" },
            url: { type: ["string", "null"], format: "uri" },
            bytes: { type: "integer", minimum: 0 },
          },
        },
        DiscoveryJsonArtifact: {
          type: "object",
          required: ["exists", "url"],
          properties: {
            exists: { type: "boolean" },
            url: { type: ["string", "null"], format: "uri" },
          },
        },
        DomainTelemetry: {
          type: "object",
          required: [
            "domain",
            "scanned_at",
            "agent_score",
            "recommended_strategy",
            "discovery",
            "robots_policy",
            "friction_signals",
          ],
          properties: {
            domain: { type: "string", example: "stripe.com" },
            scanned_at: { type: "string", format: "date-time" },
            agent_score: { type: "integer", minimum: 0, maximum: 100 },
            recommended_strategy: {
              type: "string",
              enum: [
                "direct_api_or_llms_txt",
                "lightweight_http_fetch",
                "headless_browser",
                "stealth_browser_with_proxy",
              ],
            },
            discovery: {
              type: "object",
              required: [
                "llms_txt",
                "llms_full_txt",
                "openapi_spec",
                "ai_plugin_json",
              ],
              properties: {
                llms_txt: {
                  $ref: "#/components/schemas/DiscoveryTextArtifact",
                },
                llms_full_txt: {
                  $ref: "#/components/schemas/DiscoveryTextArtifact",
                },
                openapi_spec: {
                  $ref: "#/components/schemas/DiscoveryJsonArtifact",
                },
                ai_plugin_json: {
                  $ref: "#/components/schemas/DiscoveryJsonArtifact",
                },
              },
            },
            robots_policy: {
              type: "object",
              required: [
                "robots_txt_found",
                "gptbot",
                "claudebot",
                "google_extended",
                "ccbot",
              ],
              properties: {
                robots_txt_found: { type: "boolean" },
                gptbot: {
                  type: "string",
                  enum: ["allowed", "disallowed", "unspecified"],
                },
                claudebot: {
                  type: "string",
                  enum: ["allowed", "disallowed", "unspecified"],
                },
                google_extended: {
                  type: "string",
                  enum: ["allowed", "disallowed", "unspecified"],
                },
                ccbot: {
                  type: "string",
                  enum: ["allowed", "disallowed", "unspecified"],
                },
              },
            },
            friction_signals: {
              type: "object",
              required: [
                "http_status",
                "waf_detected",
                "captcha_likely",
                "rate_limit_headers",
                "response_time_ms",
              ],
              properties: {
                http_status: { type: "integer" },
                waf_detected: {
                  type: "string",
                  enum: [
                    "none",
                    "cloudflare",
                    "datadome",
                    "akamai",
                    "perimeterx",
                    "sucuri",
                  ],
                },
                captcha_likely: { type: "boolean" },
                rate_limit_headers: { type: "boolean" },
                response_time_ms: { type: "integer", minimum: 0 },
              },
            },
          },
        },
        GlobalStats: {
          type: "object",
          required: [
            "generated_at",
            "total_domains_scanned",
            "metrics",
            "top_agent_ready_domains",
          ],
          properties: {
            generated_at: { type: "string", format: "date-time" },
            total_domains_scanned: { type: "integer", minimum: 0 },
            metrics: {
              type: "object",
              required: [
                "pct_with_llms_txt",
                "pct_with_openapi",
                "pct_blocking_gptbot",
                "pct_blocking_claudebot",
                "pct_waf_protected",
              ],
              properties: {
                pct_with_llms_txt: { type: "number" },
                pct_with_openapi: { type: "number" },
                pct_blocking_gptbot: { type: "number" },
                pct_blocking_claudebot: { type: "number" },
                pct_waf_protected: { type: "number" },
              },
            },
            top_agent_ready_domains: {
              type: "array",
              items: { type: "string" },
            },
          },
        },
        ProvisionedKeyResponse: {
          type: "object",
          required: ["api_key", "curl_example"],
          properties: {
            api_key: { type: "string", example: "ar_live_0123456789abcdef0123456789abcdef" },
            curl_example: { type: "string" },
            docs_url: { type: "string", format: "uri" },
          },
        },
        ErrorResponse: {
          type: "object",
          required: ["error"],
          properties: {
            error: { type: "string" },
            message: { type: "string" },
            domain: { type: "string" },
            upgrade_url: { type: "string", format: "uri" },
          },
        },
      },
    },
    paths: {
      "/v1/domain/{domain}": {
        get: {
          operationId: "getDomainAgentReadiness",
          summary: "Get AI-agent readiness telemetry for a domain",
          security: [{}, { BearerAuth: [] }],
          parameters: [
            {
              name: "domain",
              in: "path",
              required: true,
              description: "Domain name to inspect (e.g. stripe.com)",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Domain telemetry payload",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/DomainTelemetry" },
                },
              },
            },
            "400": {
              description: "Invalid domain parameter",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "401": {
              description: "Invalid Bearer API key",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "404": {
              description: "Domain not indexed in the data bank",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "429": {
              description: `Free-tier daily IP rate limit exceeded. Upgrade at ${origin}/v1/subscribe.`,
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
      "/v1/stats": {
        get: {
          operationId: "getDatabankGlobalStats",
          summary: "Get global agent-readiness adoption statistics",
          security: [{}, { BearerAuth: [] }],
          responses: {
            "200": {
              description: "Global telemetry index",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/GlobalStats" },
                },
              },
            },
            "401": {
              description: "Invalid Bearer API key",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "429": {
              description: `Free-tier daily IP rate limit exceeded. Upgrade at ${origin}/v1/subscribe.`,
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
      "/v1/subscribe": {
        get: {
          operationId: "startProSubscriptionCheckout",
          summary: "Redirect to Stripe Checkout for $9/month Pro or $19 one-time Lifetime API key",
          parameters: [
            {
              name: "plan",
              in: "query",
              required: false,
              description: "Pricing plan: 'monthly' ($9/mo, default) or 'lifetime' ($19 one-time early-adopter)",
              schema: { type: "string", enum: ["monthly", "lifetime"], default: "monthly" },
            },
          ],
          responses: {
            "303": {
              description: "Redirect to Stripe Checkout Session URL",
            },
            "503": {
              description: "Stripe checkout is not configured",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
      "/v1/success": {
        get: {
          operationId: "getProvisionedApiKey",
          summary: "Retrieve the provisioned API key after completing Stripe Checkout",
          parameters: [
            {
              name: "session_id",
              in: "query",
              required: true,
              description: "Stripe Checkout Session ID",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Provisioned API key (HTML page or JSON if Accept: application/json)",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ProvisionedKeyResponse" },
                },
                "text/html": {
                  schema: { type: "string" },
                },
              },
            },
            "202": {
              description: "Key provisioning is still in progress",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
    },
  };
}

async function handleSubscribe(url: URL, env: Env): Promise<Response> {
  const requestedPlan = (url.searchParams.get("plan") || "monthly").trim().toLowerCase();
  const isLifetime = requestedPlan === "lifetime";

  const priceId = isLifetime ? env.STRIPE_LIFETIME_PRICE_ID : env.STRIPE_PRICE_ID;
  if (!env.STRIPE_SECRET_KEY || !priceId) {
    return jsonResponse(
      {
        error: "billing_not_configured",
        message: isLifetime
          ? "Lifetime checkout is not configured on this Worker. Set STRIPE_SECRET_KEY and STRIPE_LIFETIME_PRICE_ID via wrangler secret put."
          : "Stripe checkout is not configured on this Worker. Set STRIPE_SECRET_KEY and STRIPE_PRICE_ID via wrangler secret put.",
      },
      503
    );
  }

  const mode = isLifetime
    ? "payment"
    : env.STRIPE_MODE === "payment"
      ? "payment"
      : "subscription";
  const form = new URLSearchParams();
  form.set("mode", mode);
  form.set("line_items[0][price]", priceId);
  form.set("line_items[0][quantity]", "1");
  form.set("metadata[plan]", isLifetime ? "lifetime" : "pro");
  form.set(
    "success_url",
    `${url.origin}/v1/success?session_id={CHECKOUT_SESSION_ID}`
  );
  form.set("cancel_url", `${url.origin}/`);

  const stripeRes = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
  });

  const payload = (await stripeRes.json()) as {
    url?: string;
    error?: { message?: string };
  };

  if (!stripeRes.ok || !payload.url) {
    return jsonResponse(
      {
        error: "stripe_checkout_failed",
        message: payload.error?.message || "Failed to create Stripe Checkout Session.",
      },
      502
    );
  }

  return new Response(null, {
    status: 303,
    headers: {
      Location: payload.url,
      ...CORS_HEADERS,
    },
  });
}

async function handleStripeWebhook(
  request: Request,
  env: Env
): Promise<Response> {
  if (!env.STRIPE_WEBHOOK_SECRET) {
    return jsonResponse(
      {
        error: "webhook_not_configured",
        message: "STRIPE_WEBHOOK_SECRET is not configured on this Worker.",
      },
      503
    );
  }

  const rawBody = await request.text();
  const signature = request.headers.get("Stripe-Signature");
  const isValid = await verifyStripeSignature(
    rawBody,
    signature,
    env.STRIPE_WEBHOOK_SECRET
  );

  if (!isValid) {
    return jsonResponse(
      {
        error: "invalid_signature",
        message: "Stripe webhook signature verification failed.",
      },
      400
    );
  }

  let event: {
    type?: string;
    data?: {
      object?: {
        id?: string;
        customer_email?: string | null;
        customer_details?: { email?: string | null };
        metadata?: { plan?: string };
      };
    };
  };

  try {
    event = JSON.parse(rawBody);
  } catch {
    return jsonResponse(
      { error: "invalid_payload", message: "Webhook body is not valid JSON." },
      400
    );
  }

  if (event.type === "checkout.session.completed") {
    const session = event.data?.object;
    const sessionId = session?.id;

    if (!sessionId) {
      return jsonResponse(
        { error: "missing_session_id", message: "Checkout session ID missing." },
        400
      );
    }

    // Idempotency guard for Stripe webhook retries
    const existingSession = await env.API_KEYS.get(`session:${sessionId}`);
    if (existingSession) {
      return jsonResponse({ received: true, duplicate: true }, 200);
    }

    const customerEmail =
      session.customer_details?.email ?? session.customer_email ?? null;
    const tier = session.metadata?.plan === "lifetime" ? "lifetime" : "pro";
    const apiKey = generateApiKey();
    const createdAt = new Date().toISOString();

    await Promise.all([
      env.API_KEYS.put(
        `key:${apiKey}`,
        JSON.stringify({
          tier,
          email: customerEmail,
          created_at: createdAt,
        })
      ),
      env.API_KEYS.put(
        `session:${sessionId}`,
        JSON.stringify({ api_key: apiKey }),
        { expirationTtl: SESSION_KEY_TTL_SECONDS }
      ),
    ]);
  }

  return jsonResponse({ received: true }, 200);
}

async function handleSuccess(
  request: Request,
  url: URL,
  env: Env
): Promise<Response> {
  const sessionId = url.searchParams.get("session_id")?.trim();
  const wantsJson = (request.headers.get("Accept") || "").includes(
    "application/json"
  );

  if (!sessionId) {
    if (wantsJson) {
      return jsonResponse(
        {
          error: "missing_session_id",
          message: "Missing required query parameter: session_id.",
        },
        400
      );
    }
    return htmlResponse(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Missing Session</title></head><body style="font-family:system-ui,sans-serif;max-width:640px;margin:4rem auto;padding:0 1.5rem;color:#0f172a;"><h1>Missing Checkout Session</h1><p>No <code>session_id</code> was provided. Start a subscription at <a href="${escapeHtml(url.origin)}/v1/subscribe">${escapeHtml(url.origin)}/v1/subscribe</a>.</p></body></html>`,
      400
    );
  }

  const rawSession = await env.API_KEYS.get(`session:${sessionId}`);
  if (!rawSession) {
    if (wantsJson) {
      return jsonResponse(
        {
          error: "key_pending",
          message:
            "Your API key is being provisioned by the Stripe webhook. Retry in a few seconds.",
        },
        202
      );
    }
    return htmlResponse(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="3"><title>Provisioning API Key...</title></head><body style="font-family:system-ui,sans-serif;max-width:640px;margin:4rem auto;padding:0 1.5rem;color:#0f172a;"><h1>Provisioning Your API Key</h1><p>Payment received. Waiting for Stripe webhook confirmation&mdash;this page will refresh automatically in 3 seconds.</p></body></html>`,
      202
    );
  }

  let apiKey = "";
  try {
    const parsed = JSON.parse(rawSession) as { api_key?: string };
    apiKey = parsed.api_key || "";
  } catch {
    apiKey = "";
  }

  if (!apiKey) {
    return jsonResponse(
      { error: "corrupt_session", message: "Stored session record is invalid." },
      500
    );
  }

  const curlExample = `curl -H "Authorization: Bearer ${apiKey}" "${url.origin}/v1/domain/cloudflare.com"`;

  if (wantsJson) {
    return jsonResponse(
      {
        api_key: apiKey,
        curl_example: curlExample,
        docs_url: `${url.origin}/llms.txt`,
      },
      200,
      { "Cache-Control": "no-store" }
    );
  }

  const safeKey = escapeHtml(apiKey);
  const safeCurl = escapeHtml(curlExample);
  const safeOrigin = escapeHtml(url.origin);

  return htmlResponse(
    `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Your Agent-Readiness API Key</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 3rem 1.5rem; }
    .card { max-width: 720px; margin: 0 auto; background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 2rem; }
    h1 { margin-top: 0; font-size: 1.5rem; color: #f8fafc; }
    p { color: #94a3b8; line-height: 1.6; }
    .label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.08em; color: #64748b; margin: 1.5rem 0 0.5rem; }
    pre { background: #030712; border: 1px solid #1f2937; border-radius: 8px; padding: 1rem; overflow-x: auto; color: #38bdf8; font-size: 0.9rem; margin: 0; }
    button { margin-top: 0.75rem; background: #2563eb; color: #fff; border: none; border-radius: 6px; padding: 0.5rem 1rem; font-size: 0.875rem; cursor: pointer; }
    button:hover { background: #1d4ed8; }
    a { color: #60a5fa; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Your Pro API Key Is Ready</h1>
    <p>Save this key now&mdash;for security, this confirmation link expires after 24 hours. Pass it as a Bearer token on all <code>/v1/*</code> requests for unlimited access.</p>
    <div class="label">API Key</div>
    <pre id="api-key">${safeKey}</pre>
    <button onclick="navigator.clipboard.writeText(document.getElementById('api-key').textContent)">Copy API Key</button>
    <div class="label">Quick Test (curl)</div>
    <pre id="curl-cmd">${safeCurl}</pre>
    <button onclick="navigator.clipboard.writeText(document.getElementById('curl-cmd').textContent)">Copy curl Command</button>
    <p style="margin-top:1.75rem;">View machine-readable docs at <a href="${safeOrigin}/llms.txt">${safeOrigin}/llms.txt</a> or <a href="${safeOrigin}/openapi.json">${safeOrigin}/openapi.json</a>.</p>
  </div>
</body>
</html>`,
    200
  );
}

async function incrementKvCounter(
  kv: KVNamespace,
  key: string,
  ttlSeconds?: number
): Promise<void> {
  const existing = await kv.get(key);
  const nextCount = (existing ? parseInt(existing, 10) || 0 : 0) + 1;
  if (ttlSeconds !== undefined) {
    await kv.put(key, String(nextCount), { expirationTtl: ttlSeconds });
  } else {
    await kv.put(key, String(nextCount));
  }
}

async function enforceAuthAndRateLimit(
  request: Request,
  origin: string,
  env: Env,
  ctx: ExecutionContext
): Promise<Response | null> {
  const authHeader = request.headers.get("Authorization");
  const today = utcDateKey();

  if (authHeader !== null) {
    const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
    if (!match) {
      return jsonResponse(
        {
          error: "unauthorized",
          message:
            "Invalid Authorization header format. Expected: Authorization: Bearer <token>.",
        },
        401
      );
    }

    const token = match[1];
    const keyRecord = await env.API_KEYS.get(`key:${token}`);
    if (!keyRecord) {
      return jsonResponse(
        {
          error: "unauthorized",
          message: "Invalid or revoked API key.",
        },
        401
      );
    }

    try {
      const parsed: unknown = JSON.parse(keyRecord);
      if (typeof parsed !== "object" || parsed === null) {
        throw new Error("Key metadata is not a JSON object");
      }
    } catch {
      return jsonResponse(
        {
          error: "unauthorized",
          message: "API key metadata is invalid.",
        },
        401
      );
    }

    ctx.waitUntil(incrementKvCounter(env.API_KEYS, `usage:${token}:${today}`));
    return null;
  }

  const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
  const rateLimitKey = `rl:${clientIp}:${today}`;
  const currentRaw = await env.API_KEYS.get(rateLimitKey);
  const currentCount = currentRaw ? parseInt(currentRaw, 10) || 0 : 0;

  if (currentCount >= FREE_DAILY_LIMIT) {
    const upgradeUrl = `${origin}/v1/subscribe`;
    const lifetimeUrl = `${origin}/v1/subscribe?plan=lifetime`;
    return jsonResponse(
      {
        error: "rate_limit_exceeded",
        limit: FREE_DAILY_LIMIT,
        upgrade_url: upgradeUrl,
        lifetime_url: lifetimeUrl,
        message: `Free-tier limit of 100 requests per day reached for this IP. Upgrade for $9/month at ${upgradeUrl} or $19 one-time lifetime access at ${lifetimeUrl}, then pass your key via 'Authorization: Bearer <token>'.`,
      },
      429,
      { "Retry-After": String(RATE_LIMIT_TTL_SECONDS) }
    );
  }

  ctx.waitUntil(
    env.API_KEYS.put(rateLimitKey, String(currentCount + 1), {
      expirationTtl: RATE_LIMIT_TTL_SECONDS,
    })
  );
  return null;
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const pathname = url.pathname;

    // Stripe webhook route (POST, exempt from API key / IP rate limit)
    if (pathname === "/v1/webhook/stripe") {
      if (request.method !== "POST") {
        return jsonResponse(
          { error: "method_not_allowed", message: "Stripe webhook requires POST." },
          405
        );
      }
      return handleStripeWebhook(request, env);
    }

    if (request.method !== "GET") {
      return jsonResponse(
        { error: "method_not_allowed", message: "Only GET requests are supported on this endpoint." },
        405
      );
    }

    // Agent discovery routes (exempt from rate limits)
    if (pathname === "/" || pathname === "/llms.txt") {
      return new Response(buildLlmsTxt(url.origin), {
        status: 200,
        headers: {
          "Content-Type": "text/markdown; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
          ...CORS_HEADERS,
        },
      });
    }

    if (pathname === "/openapi.json") {
      return jsonResponse(buildOpenApiSpec(url.origin), 200, {
        "Cache-Control": "public, max-age=3600",
      });
    }

    // Billing & key pickup routes (exempt from rate limits)
    if (pathname === "/v1/subscribe") {
      return handleSubscribe(url, env);
    }

    if (pathname === "/v1/success") {
      return handleSuccess(request, url, env);
    }

    if (!pathname.startsWith("/v1/")) {
      return jsonResponse(
        {
          error: "not_found",
          message:
            "Unknown route. See /llms.txt or /openapi.json for available endpoints.",
        },
        404
      );
    }

    // Auth & rate limiting middleware for telemetry /v1/* routes
    const gateResponse = await enforceAuthAndRateLimit(
      request,
      url.origin,
      env,
      ctx
    );
    if (gateResponse) {
      return gateResponse;
    }

    const baseUrl = env.GITHUB_PAGES_BASE_URL.replace(/\/+$/, "");

    if (pathname === "/v1/stats") {
      const upstream = await fetch(`${baseUrl}/index.json`, {
        cf: {
          cacheTtl: EDGE_CACHE_TTL_SECONDS,
          cacheEverything: true,
        },
      });

      if (!upstream.ok) {
        return jsonResponse(
          {
            error: "upstream_unavailable",
            status: upstream.status,
            message: "Unable to load global statistics from GitHub Pages.",
          },
          502
        );
      }

      const body = await upstream.text();
      return new Response(body, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": `public, max-age=${EDGE_CACHE_TTL_SECONDS}`,
          "X-Cache-Source": "edge-databank",
          ...CORS_HEADERS,
        },
      });
    }

    if (pathname.startsWith("/v1/domain/")) {
      const rawDomain = pathname.slice("/v1/domain/".length);
      const domain = sanitizeDomain(rawDomain);

      if (!domain) {
        return jsonResponse(
          {
            error: "invalid_domain",
            message: "Provide a valid domain name such as 'stripe.com'.",
          },
          400
        );
      }

      const upstream = await fetch(`${baseUrl}/domains/${domain}.json`, {
        cf: {
          cacheTtl: EDGE_CACHE_TTL_SECONDS,
          cacheEverything: true,
        },
      });

      if (upstream.status === 404) {
        return jsonResponse(
          {
            error: "domain_not_indexed",
            domain,
          },
          404
        );
      }

      if (!upstream.ok) {
        return jsonResponse(
          {
            error: "upstream_unavailable",
            domain,
            status: upstream.status,
          },
          502
        );
      }

      const body = await upstream.text();
      return new Response(body, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": `public, max-age=${EDGE_CACHE_TTL_SECONDS}`,
          "X-Cache-Source": "edge-databank",
          ...CORS_HEADERS,
        },
      });
    }

    return jsonResponse(
      {
        error: "not_found",
        message: "Unknown /v1 endpoint. Use /v1/domain/{domain} or /v1/stats.",
      },
      404
    );
  },
};
