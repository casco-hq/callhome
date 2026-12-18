# Callhome

Unauthenticated, MCP-first out-of-band (OOB) callback and webhook testing service (HTTP, wildcard HTTPS with JA4 fingerprinting, and authoritative DNS) with a Streamable HTTP MCP server and REST/SSE parity API.

Built by [Casco](https://casco.com). Hosted public instance at [callhome.dev](https://callhome.dev) (`https://mcp.callhome.dev`, agent skill at [callhome.dev/skill.md](https://callhome.dev/skill.md)).

## Connect to the Hosted MCP Server

No login or API key required:

```bash
# Claude Code
claude mcp add --transport http callhome https://mcp.callhome.dev
```

```json
// Cursor / MCP clients (mcp.json)
{
  "mcpServers": {
    "callhome": {
      "url": "https://mcp.callhome.dev"
    }
  }
}
```

```toml
# Codex (~/.codex/config.toml)
[mcp_servers.callhome]
url = "https://mcp.callhome.dev"
```

```json
// Antigravity (~/.gemini/config/mcp_config.json or .agents/mcp_config.json)
{
  "mcpServers": {
    "callhome": {
      "serverUrl": "https://mcp.callhome.dev"
    }
  }
}
```

## Architecture

One Go binary (`callhome`) runs two isolated planes backed by Valkey (or Redis):

- **`callhome capture-edge`**: Untrusted capture plane on your capture domain (e.g. `cbrecv.net`). Handles raw HTTP/1.1 wire capture, TLS `ClientHello` JA4 fingerprinting, self-hosted ACME DNS-01 wildcard certificates stored in Valkey, authoritative UDP/TCP DNS (`miekg/dns`) with custom rule evaluation, and edge rate limiting.
- **`callhome mcp-server`**: Capability-token control plane serving Streamable HTTP MCP at `/` (with `/mcp` alias: 9 tools + 2 subscribable resources), `/v1/*` REST/SSE parity, and the embedded web UI/docs.
- **`callhome all`**: Runs both planes in one process for local development or single-host self-hosting.

## Quickstart (Self-Hosting)

### Docker Compose

```bash
docker compose up --build
```

- MCP endpoint: `http://127.0.0.1:18090` (alias: `http://127.0.0.1:18090/mcp`)
- REST/SSE API: `http://127.0.0.1:18090/v1/inboxes`
- Capture HTTP / HTTPS / DNS: `127.0.0.1:18080`, `127.0.0.1:18443`, `127.0.0.1:15353`

### Prebuilt Container Image

Multi-architecture (`linux/amd64`, `linux/arm64`) images are published to GitHub Container Registry:

```bash
docker pull ghcr.io/casco-hq/callhome:latest
```

### Go Install

```bash
go install github.com/casco-hq/callhome/cmd/callhome@latest
```

## MCP Tools

| Tool | REST Equivalent | Purpose |
| --- | --- | --- |
| `create_inbox` | `POST /v1/inboxes` | Provision an ephemeral HTTP/HTTPS/DNS inbox (`inbox_id` + `secret_token`) |
| `mint_probe` | `POST /v1/inboxes/{id}/probes` | Generate correlated probe URLs (`<label>--<inbox>.<domain>`) with notes |
| `wait_for_callback` | `POST /v1/inboxes/{id}/wait` | Block up to 25s until matching HTTP/HTTPS/DNS interactions arrive |
| `list_interactions` | `GET /v1/inboxes/{id}/interactions` | Cursor-paginated summaries with scanner/favicon noise suppressed by default |
| `get_interaction` | `GET /v1/inboxes/{id}/interactions/{int_id}` | Full raw wire headers, parsed JSON/form, sliced body bytes, JA4, raw DNS |
| `set_response_rule` | `POST /v1/inboxes/{id}/rules` | Deterministic mock HTTP responses (status, headers, body, delay, hit number) |
| `set_dns_rule` | `POST /v1/inboxes/{id}/dns-rules` | Custom authoritative DNS answers (`A`, `AAAA`, `TXT`, `CNAME`, `MX`, `NXDOMAIN`, `NODATA`) |
| `extend_inbox` | `POST /v1/inboxes/{id}/extend` | Extend inbox TTL |
| `delete_inbox` | `DELETE /v1/inboxes/{id}` | Immediately purge an inbox and all captured data |

Live streaming is available via `GET /v1/inboxes/{id}/stream` (SSE) and MCP resource subscriptions (`callback://inboxes/{inbox_id}/summary`).

## Configuration

| Environment Variable | Default | Description |
| --- | --- | --- |
| `CALLHOME_VALKEY_ADDR` | `127.0.0.1:6379` | Valkey/Redis address |
| `CALLHOME_VALKEY_PASSWORD` | `""` | Valkey/Redis password |
| `CALLHOME_VALKEY_TLS` | `false` | Enable TLS for Valkey/Redis |
| `CALLHOME_CAPTURE_DOMAINS` | `localhost.localtest` | Comma-separated authoritative capture domains |
| `CALLHOME_DEFAULT_CAPTURE_DOMAIN` | first capture domain | Default domain used for newly created inboxes |
| `CALLHOME_CAPTURE_PUBLIC_IPS` | `""` | Comma-separated static IPv4/IPv6 answers for authoritative DNS |
| `CALLHOME_CAPTURE_PUBLIC_HOST` | `""` | Fallback hostname resolved periodically for DNS answers |
| `CALLHOME_DNS_CAA_RECORDS` | `""` | Pipe- or newline-separated authoritative apex `CAA` records (e.g. `0 issue "letsencrypt.org; accounturi=...; validationmethods=dns-01"`) |
| `CALLHOME_HTTP_ADDR` | `:8080` | Capture HTTP listen address (`off` to disable) |
| `CALLHOME_HTTPS_ADDR` | `:8443` | Capture HTTPS listen address (`off` to disable) |
| `CALLHOME_DNS_ADDR` | `:5353` | Capture authoritative DNS UDP+TCP listen address (`off` to disable) |
| `CALLHOME_HEALTH_ADDR` | `:8081` | Capture health endpoint (`/healthz`, `/readyz`, `off` to disable) |
| `CALLHOME_TLS_MODE` | `selfsigned` | `acme`, `selfsigned`, or `off` |
| `CALLHOME_ACME_EMAIL` | `""` | ACME registration email (required when `CALLHOME_TLS_MODE=acme`) |
| `CALLHOME_ACME_STAGING` | `false` | Use Let's Encrypt staging CA |
| `CALLHOME_MCP_ADDR` | `:8080` | Control-plane HTTP listen address |
| `CALLHOME_MCP_HOST` | `""` | Optional dedicated MCP hostname (browser `GET /` redirects to `CALLHOME_WEB_ORIGIN`) |
| `CALLHOME_WEB_ORIGIN` | `""` | Canonical web origin for landing/docs links |
| `CALLHOME_TRUST_PROXY_HEADERS` | `false` | Extract client IP from `X-Forwarded-For` (set `true` behind a trusted reverse proxy/ALB) |
| `CALLHOME_TRUSTED_PROXY_HOPS` | `1` | Number of trusted proxy hops for `X-Forwarded-For` |
| `CALLHOME_GEOIP_ASN_PATH` | `""` | Optional MaxMind GeoLite2-ASN `.mmdb` path for ASN/cloud enrichment |
| `CALLHOME_AUDIT_LOG_MODE` | `metadata` | Structured `"audit": true` stdout logging: `metadata`, `full`, or `off` |
| `CALLHOME_POLICY_FILE` | `""` | Path to a JSON file overriding default tier quotas and response guardrails (mutually exclusive with `CALLHOME_POLICY_JSON`; self-hosted/private deployments only) |
| `CALLHOME_POLICY_JSON` | `""` | Inline JSON object overriding default tier quotas and response guardrails (mutually exclusive with `CALLHOME_POLICY_FILE`; self-hosted/private deployments only) |
| `CALLHOME_ALLOW_PRIVATE_DNS_ANSWERS` | `false` | Allow RFC1918/loopback/link-local/IMDS DNS answers (self-hosted/authorized use only) |
| `CALLHOME_ALLOW_DNS_REBINDING` | `false` | Allow multi-step alternating DNS sequences, `hit_number`, and `max_hits` (self-hosted/authorized use only) |
| `CALLHOME_WEBHOOK_URL` | `""` | Optional outbound HTTP(S) webhook sink URL receiving `interaction.captured` events asynchronously (disabled when empty) |
| `CALLHOME_WEBHOOK_SECRET` | `""` | Optional shared secret for signing outbound webhook deliveries (`X-Callhome-Signature: sha256=<hmac>`) |
| `CALLHOME_WEBHOOK_FILTER` | `all` | Which inboxes emit outbound webhooks: `all` or `persistent` |
| `CALLHOME_WEBHOOK_TIMEOUT_MS` | `5000` | Per-attempt outbound webhook request timeout in milliseconds (`100`–`30000`) |

### Custom Policy Overrides (Self-Hosted)

By default, Callhome runs with strict public-tier quotas and response guardrails. Private/self-hosted deployments can selectively override fields on top of those defaults by passing a JSON object via `CALLHOME_POLICY_FILE` or `CALLHOME_POLICY_JSON` (unknown keys fail fast on startup; omitted fields keep defaults; `0` disables per-IP inbox and MCP session quotas; `[]` clears `allowed_response_content_types` or `disallowed_response_headers`; `{}` disables `force_security_headers`; `false` disables `force_attachment_on_octet_stream`):

```json
{
  "name": "self-hosted",
  "max_active_inboxes_per_ip": 0,
  "max_inboxes_per_hour_per_ip": 0,
  "max_concurrent_waiters_per_ip": 50,
  "allow_private_dns_answers": true,
  "allow_dns_rebinding": true,
  "allow_persistent_inboxes": true,
  "allow_custom_inbox_id": true,
  "persistent_event_ttl_seconds": 86400,
  "disallow_private_redirects": false,
  "block_html_and_svg": false,
  "allowed_response_content_types": [],
  "disallowed_response_headers": [],
  "force_attachment_on_octet_stream": false,
  "force_security_headers": {}
}
```

## Structured Audit Logging

Callhome writes structured JSON logs to `stdout` using Go's `log/slog` and has no external logging infrastructure dependencies. Audit events carry `"audit": true` and can be routed by your container log collector (Fluent Bit, Vector, Loki, CloudWatch, Datadog) or adjusted with `CALLHOME_AUDIT_LOG_MODE`:

- `metadata` (default): emits operational metadata (IPs, paths, status/rcode, body size/SHA-256, JA4, matched rule IDs) while stripping raw payloads.
- `full`: emits full captured headers, query params, base64 body, TLS/JA4, raw DNS wire, and rule payloads.
- `off`: disables structured audit events while preserving operational logs.

## License

Licensed under the [Apache License 2.0](./LICENSE).
