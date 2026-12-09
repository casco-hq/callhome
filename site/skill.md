---
name: callhome
description: Capture and verify out-of-band HTTP, wildcard HTTPS (with JA4 fingerprinting), and authoritative DNS callbacks using Callhome's unauthenticated MCP server or REST API. Use when testing webhooks, OAuth/SSO redirects, outbound HTTP clients, blind SSRF, or custom DNS records without tunnels or signup.
---

# Callhome Out-of-Band Callback Testing

Use Callhome (`https://mcp.callhome.dev` / `https://callhome.dev`) whenever you need a live public HTTP, wildcard HTTPS, or authoritative DNS endpoint to receive and inspect asynchronous callbacks.

## 1. Connect (No Auth Required)

- **MCP (preferred)**: Streamable HTTP at `https://mcp.callhome.dev` (alias `/mcp`)
  - Claude Code: `claude mcp add --transport http callhome https://mcp.callhome.dev`
  - Cursor (`mcp.json`): `{ "mcpServers": { "callhome": { "url": "https://mcp.callhome.dev" } } }`
  - Codex (`~/.codex/config.toml`): `[mcp_servers.callhome]` with `url = "https://mcp.callhome.dev"`
  - Antigravity (`~/.gemini/config/mcp_config.json` or `.agents/mcp_config.json`): `{ "mcpServers": { "callhome": { "serverUrl": "https://mcp.callhome.dev" } } }`
- **REST/SSE fallback**: `https://callhome.dev/v1/inboxes` (pass `Authorization: Bearer <secret_token>` from `POST /v1/inboxes` on subsequent reads/writes)

## 2. Standard Verification Workflow

1. Call `create_inbox` to allocate an ephemeral inbox (`https_url`, `http_url`, `path_url`, `dns_host`, `secret_token`).
2. Call `mint_probe` with a short label (e.g. `stripe-webhook`, `pdf-fetch`) to generate correlated URLs and attach a note.
3. Trigger the target system under test.
4. Call `wait_for_callback` (blocks up to 25s; **always prefer this over tight polling loops**) filtered by `protocol` (`https`, `http`, `dns`), `label`, or `path_prefix`.
5. Call `get_interaction` on the matched `interaction_id` for full wire headers, parsed JSON/form bodies, body slices, TLS/JA4 fingerprint, or raw DNS wire bytes.
6. Call `delete_inbox` when finished to purge all captured data immediately.

## 3. Addressing Formats

- **Wildcard HTTPS (valid Let's Encrypt TLS)**: `https://<label>--<inbox_id>.cbrecv.net/<path>`
  - Uses double-hyphen single-label form because wildcard certificates (`*.cbrecv.net`) cover one subdomain level.
- **Authoritative DNS & HTTP**: `<label>.<inbox_id>.cbrecv.net` (supports arbitrary sublabels)
- **Path-correlated fallback** (when subdomains are blocked): `https://cbrecv.net/i/<inbox_id>/<label>/<path>`

## 4. Custom Responses and DNS Rules

- **Mock HTTP responses** (`set_response_rule`): return custom status codes, headers, JSON/text bodies, dynamic JSON request reflection (`echo: true`), or delays (up to 10,000 ms) matched by `label`, `path_prefix`, `path_exact`, `method`, or `hit_number`.
  - Public tier enforces `Content-Security-Policy: sandbox`, strips `Set-Cookie`/`Refresh`, blocks `text/html` and `image/svg+xml`, and rejects redirects to private/IMDS IP ranges.
- **Custom DNS answers** (`set_dns_rule`): serve custom `A`, `AAAA`, `TXT`, `CNAME`, `MX`, `NXDOMAIN`, or `NODATA` answers for `<label>.<inbox_id>.cbrecv.net` matched by exact `label` or dot-boundary `label_suffix` while still logging every DNS query.
  - Public tier allows public IPs only and rejects `_acme-challenge` labels.

## 5. Hygiene

- Treat public `cbrecv.net` capture URLs as untrusted test endpoints: use synthetic payloads rather than production secrets or sensitive customer data.
- Self-host for private networks, private DNS answers, or authorized DNS rebinding: `https://github.com/casco-hq/callhome`.
