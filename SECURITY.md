# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@casco.com** rather than opening a public GitHub issue.

Include:
- A description of the vulnerability and affected component (`capture-edge`, `mcp-server`, capability-token auth, ACME/TLS handling, or hosted `callhome.dev` / `cbrecv.net`)
- Minimal reproduction steps or proof of concept
- Any suggested mitigation or patch

We will acknowledge receipt and work with you on a coordinated fix and disclosure timeline.

## Scope

### In Scope
- Capability-token, session-binding, or cross-inbox authorization bypasses (reading or modifying another caller's inbox without its `secret_token`)
- Remote code execution, memory corruption, or unauthenticated denial of service against `capture-edge` or `mcp-server`
- Unauthorized TLS certificate issuance or ACME challenge tampering on capture domains (e.g., satisfying DNS-01 or HTTP-01 challenges through user rules)
- Leakage of inbox `secret_token` values or bypass of header redaction when `redact_sensitive_headers: true` is enabled

### Out of Scope (Best-Effort Anti-Abuse Controls)
- Callhome intentionally accepts untrusted inbound HTTP, HTTPS, and DNS traffic on `capture-edge`.
- Public-tier HTTP and DNS rule guardrails (content-type allowlists, forced security headers, private-IP redirect checks, private-IP/internal-host DNS checks) are **best-effort anti-abuse controls** designed to reduce direct abuse on hosted instances, not hard security boundaries.
- Bypasses that rely on third-party DNS or rebinding services (for example, `nip.io` or `localtest.me`), external redirectors, or content served directly from caller-controlled public IPs via public `A`/`AAAA` DNS rules are expected limitations and are out of scope.
- Self-hosted operators who explicitly enable `CALLHOME_ALLOW_PRIVATE_DNS_ANSWERS=true` or `CALLHOME_ALLOW_DNS_REBINDING=true` are responsible for isolating and authenticating their instance.
