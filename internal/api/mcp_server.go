package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/casco-hq/callhome/internal/store"
)

type ctxKeyClientIP struct{}
type ctxKeyAuthBearer struct{}
type ctxKeyMCPSessionID struct{}

const mcpSessionHeader = "Mcp-Session-Id"

const mcpInstructions = `Unauthenticated, agent-first OOB callback & webhook testing service (HTTP/HTTPS + authoritative DNS).

Recommended workflow:
1. Call create_inbox once per testing task. Your MCP session automatically remembers inbox_id and secret_token.
2. Call mint_probe(label) (or format https://<label>--<inbox_id>.<domain>/ and <label>.<inbox_id>.<domain> directly) to attribute concurrent probes.
3. Optional: call set_response_rule for custom HTTP responses or set_dns_rule for custom authoritative DNS records (A, AAAA, TXT, CNAME, MX, NXDOMAIN).
4. Call wait_for_callback with match filters instead of polling list_interactions in a loop.
5. Call get_interaction(interaction_id) only for hits where you need full headers, raw wire capture, or body slices.
6. Call delete_inbox when finished.`

// MCPBridge owns the Streamable HTTP MCP server backed by shared Valkey session and subscription state
// so cookie-less MCP clients can traverse any control-plane task behind an ALB.
type MCPBridge struct {
	svc    *Service
	server *mcp.Server
	logger *slog.Logger
}

func NewMCPBridge(svc *Service, logger *slog.Logger) *MCPBridge {
	b := &MCPBridge{
		svc:    svc,
		logger: logger,
	}

	b.server = mcp.NewServer(&mcp.Implementation{
		Name:    "callhome",
		Title:   "Callhome OOB Callback Service",
		Version: "0.1.0",
	}, &mcp.ServerOptions{
		Instructions:              mcpInstructions,
		Logger:                    logger,
		SubscribeHandler:          b.handleSubscribe,
		UnsubscribeHandler:        b.handleUnsubscribe,
		SupportedProtocolVersions: []string{"2025-11-25", "2025-06-18", "2025-03-26"},
	})

	b.registerTools()
	b.registerResources()
	return b
}

func (b *MCPBridge) Handler() http.Handler {
	streamHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return b.server
	}, &mcp.StreamableHTTPOptions{
		Stateless:       true,
		Logger:          b.logger,
		StreamKeepAlive: 15 * time.Second,
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			b.handleMCPPost(w, r, streamHandler)
		case http.MethodGet:
			b.handleMCPGet(w, r)
		case http.MethodDelete:
			b.handleMCPDelete(w, r)
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		}
	})
}

func (b *MCPBridge) handleMCPPost(w http.ResponseWriter, r *http.Request, streamHandler http.Handler) {
	sid := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	if sid == "" {
		if !peekIsInitialize(r) {
			streamHandler.ServeHTTP(w, r)
			return
		}
		newSID, err := generateMCPSessionID()
		if err != nil {
			http.Error(w, "failed to allocate session", http.StatusInternalServerError)
			return
		}
		if err := b.svc.CreateMCPSession(r.Context(), clientIPFromContext(r.Context()), newSID); err != nil {
			if errors.Is(err, store.ErrQuotaExceeded) {
				http.Error(w, err.Error(), http.StatusTooManyRequests)
				return
			}
			http.Error(w, "session store unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set(mcpSessionHeader, newSID)
		cw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
		ctx := context.WithValue(r.Context(), ctxKeyMCPSessionID{}, newSID)
		streamHandler.ServeHTTP(cw, r.WithContext(ctx))
		if cw.status >= http.StatusBadRequest {
			_ = b.svc.DeleteMCPSession(context.Background(), newSID)
		}
		return
	}

	ok, err := b.svc.TouchMCPSession(r.Context(), sid)
	if err != nil {
		http.Error(w, "session store unavailable", http.StatusServiceUnavailable)
		return
	}
	if !ok {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	ctx := context.WithValue(r.Context(), ctxKeyMCPSessionID{}, sid)
	streamHandler.ServeHTTP(w, r.WithContext(ctx))
}

func (b *MCPBridge) handleMCPGet(w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream") {
		http.Error(w, "Accept must contain 'text/event-stream' for GET requests", http.StatusBadRequest)
		return
	}
	sid := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	if sid == "" {
		http.Error(w, "Bad Request: GET requires an Mcp-Session-Id header", http.StatusBadRequest)
		return
	}
	ok, err := b.svc.TouchMCPSession(r.Context(), sid)
	if err != nil {
		http.Error(w, "session store unavailable", http.StatusServiceUnavailable)
		return
	}
	if !ok {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	updates, refreshSlot, releaseSlot, maxDuration, err := b.svc.OpenMCPSessionStream(r.Context(), clientIPFromContext(r.Context()), sid)
	if err != nil {
		if errors.Is(err, store.ErrQuotaExceeded) {
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		http.Error(w, "failed to open notification stream", http.StatusServiceUnavailable)
		return
	}
	defer releaseSlot()
	defer func() { _ = updates.Close() }()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	maxTimer := time.NewTimer(maxDuration)
	defer maxTimer.Stop()

	keepAlive := time.NewTicker(15 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-maxTimer.C:
			_, _ = fmt.Fprint(w, ": max stream duration reached\n\n")
			flusher.Flush()
			return
		case <-keepAlive.C:
			refreshSlot(r.Context())
			_, _ = b.svc.TouchMCPSession(r.Context(), sid)
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case uri, ok := <-updates.URIs():
			if !ok {
				return
			}
			notif, err := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"method":  "notifications/resources/updated",
				"params":  map[string]string{"uri": uri},
			})
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", notif)
			flusher.Flush()
		}
	}
}

func (b *MCPBridge) handleMCPDelete(w http.ResponseWriter, r *http.Request) {
	sid := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	if sid == "" {
		http.Error(w, "Bad Request: DELETE requires an Mcp-Session-Id header", http.StatusBadRequest)
		return
	}
	_ = b.svc.DeleteMCPSession(r.Context(), sid)
	w.WriteHeader(http.StatusNoContent)
}

func (b *MCPBridge) Close() {}

type statusCapturingWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func peekIsInitialize(r *http.Request) bool {
	if r.Body == nil {
		return false
	}
	const maxPeek = 128 * 1024
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPeek+1))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), r.Body))
	if err != nil || len(raw) == 0 || len(raw) > maxPeek {
		return false
	}
	var rpc struct {
		Method string `json:"method"`
	}
	return json.Unmarshal(raw, &rpc) == nil && rpc.Method == "initialize"
}

func generateMCPSessionID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func mcpSessionFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyMCPSessionID{}).(string); ok {
		return v
	}
	return ""
}

func sessionIDFromExtra(ctx context.Context, extra *mcp.RequestExtra, sess *mcp.ServerSession) string {
	if extra != nil && extra.Header != nil {
		if sid := strings.TrimSpace(extra.Header.Get(mcpSessionHeader)); sid != "" {
			return sid
		}
	}
	if sid := mcpSessionFromContext(ctx); sid != "" {
		return sid
	}
	if sess != nil {
		return sess.ID()
	}
	return ""
}

func bearerFromExtra(ctx context.Context, extra *mcp.RequestExtra) string {
	if extra != nil && extra.Header != nil {
		if token := parseBearer(extra.Header.Get("Authorization")); token != "" {
			return token
		}
	}
	return bearerFromContext(ctx)
}

func (b *MCPBridge) authFromRequest(ctx context.Context, req *mcp.CallToolRequest) AuthContext {
	var extra *mcp.RequestExtra
	var sess *mcp.ServerSession
	if req != nil {
		extra = req.Extra
		sess = req.Session
	}
	return AuthContext{
		SessionID:   sessionIDFromExtra(ctx, extra, sess),
		SecretToken: bearerFromExtra(ctx, extra),
		ClientIP:    clientIPFromContext(ctx),
	}
}

func (b *MCPBridge) registerTools() {
	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "create_inbox",
		Description: "Provision a private, ephemeral callback inbox (HTTP/HTTPS + authoritative DNS) with no authentication required. Auto-binds to the current MCP session.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CreateInboxInput) (*mcp.CallToolResult, CreateInboxOutput, error) {
		out, err := b.svc.CreateInbox(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})

	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "mint_probe",
		Description: "Register a named probe label on an inbox and return correlated HTTPS (<label>--<inbox> for valid wildcard TLS), HTTP, path-fallback, and DNS hostnames.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in MintProbeInput) (*mcp.CallToolResult, MintProbeOutput, error) {
		out, err := b.svc.MintProbe(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})

	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "wait_for_callback",
		Description: "Block until matching HTTP/HTTPS/DNS callback interaction(s) arrive or timeout_ms elapses. Preferred over polling list_interactions.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in WaitForCallbackInput) (*mcp.CallToolResult, WaitForCallbackOutput, error) {
		out, err := b.svc.WaitForCallback(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})

	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "list_interactions",
		Description: "Return cursor-paginated, token-efficient summaries of captured HTTP/HTTPS/DNS interactions with scanner/favicon noise suppressed by default.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ListInteractionsInput) (*mcp.CallToolResult, ListInteractionsOutput, error) {
		out, err := b.svc.ListInteractions(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})

	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "get_interaction",
		Description: "Fetch full headers, parsed JSON/form fields, sliced body bytes, TLS/JA4 details, and optional raw wire capture for one interaction.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in GetInteractionInput) (*mcp.CallToolResult, GetInteractionOutput, error) {
		out, err := b.svc.GetInteraction(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})

	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "set_response_rule",
		Description: "Configure a deterministic mock HTTP response (status, headers, body, size_bytes, delay_ms) for an inbox or probe label, subject to tier anti-abuse guardrails.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SetResponseRuleInput) (*mcp.CallToolResult, SetResponseRuleOutput, error) {
		out, err := b.svc.SetResponseRule(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})

	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "set_dns_rule",
		Description: "Configure a deterministic authoritative DNS response (A, AAAA, TXT, CNAME, MX, CAA, DEFAULT, NXDOMAIN, or NODATA with TTL 1-300s) for an inbox or probe label while capturing every DNS query, subject to tier safety guardrails.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SetDNSRuleInput) (*mcp.CallToolResult, SetDNSRuleOutput, error) {
		out, err := b.svc.SetDNSRule(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})

	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "extend_inbox",
		Description: "Extend an active inbox's TTL up to the tier's maximum lifetime.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ExtendInboxInput) (*mcp.CallToolResult, ExtendInboxOutput, error) {
		out, err := b.svc.ExtendInbox(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})

	mcp.AddTool(b.server, &mcp.Tool{
		Name:        "delete_inbox",
		Description: "Immediately delete an inbox along with its response rules and captured interactions.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in DeleteInboxInput) (*mcp.CallToolResult, DeleteInboxOutput, error) {
		out, err := b.svc.DeleteInbox(ctx, b.authFromRequest(ctx, req), in)
		return nil, out, err
	})
}

func (b *MCPBridge) registerResources() {
	b.server.AddResource(&mcp.Resource{
		URI:         "callback://session/inboxes",
		Name:        "Session Inboxes",
		Description: "Active callback inboxes bound to the current MCP session.",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		var extra *mcp.RequestExtra
		var sess *mcp.ServerSession
		if req != nil {
			extra = req.Extra
			sess = req.Session
		}
		items, err := b.svc.ListSessionInboxes(ctx, sessionIDFromExtra(ctx, extra, sess))
		if err != nil {
			return nil, err
		}
		raw, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      "callback://session/inboxes",
				MIMEType: "application/json",
				Text:     string(raw),
			}},
		}, nil
	})

	b.server.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "callback://inboxes/{inbox_id}/summary",
		Name:        "Inbox Summary",
		Description: "Rolling protocol/hit counters, active rules, and TTL for an inbox.",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		inboxID, err := parseInboxSummaryURI(req.Params.URI)
		if err != nil {
			return nil, err
		}
		sum, err := b.svc.GetInboxSummary(ctx, AuthContext{
			SessionID:   sessionIDFromExtra(ctx, req.Extra, req.Session),
			SecretToken: bearerFromExtra(ctx, req.Extra),
			ClientIP:    clientIPFromContext(ctx),
		}, inboxID)
		if err != nil {
			return nil, err
		}
		raw, err := json.MarshalIndent(sum, "", "  ")
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: "application/json",
				Text:     string(raw),
			}},
		}, nil
	})
}

func (b *MCPBridge) handleSubscribe(ctx context.Context, req *mcp.SubscribeRequest) error {
	inboxID, err := parseInboxSummaryURI(req.Params.URI)
	if err != nil {
		return err
	}
	sid := sessionIDFromExtra(ctx, req.Extra, req.Session)
	auth := AuthContext{
		SessionID:   sid,
		SecretToken: bearerFromExtra(ctx, req.Extra),
		ClientIP:    clientIPFromContext(ctx),
	}

	if err := b.svc.AuthorizeInbox(ctx, auth, inboxID); err != nil {
		return err
	}
	return b.svc.AddSessionSubscription(ctx, sid, inboxID)
}

func (b *MCPBridge) handleUnsubscribe(ctx context.Context, req *mcp.UnsubscribeRequest) error {
	inboxID, err := parseInboxSummaryURI(req.Params.URI)
	if err != nil {
		return err
	}
	sid := sessionIDFromExtra(ctx, req.Extra, req.Session)
	return b.svc.RemoveSessionSubscription(ctx, sid, inboxID)
}

func parseInboxSummaryURI(uri string) (string, error) {
	const prefix = "callback://inboxes/"
	const suffix = "/summary"
	if !strings.HasPrefix(uri, prefix) || !strings.HasSuffix(uri, suffix) {
		return "", fmt.Errorf("unsupported resource URI %q", uri)
	}
	id := strings.TrimSuffix(strings.TrimPrefix(uri, prefix), suffix)
	if id == "" || strings.Contains(id, "/") {
		return "", fmt.Errorf("invalid inbox_id in URI %q", uri)
	}
	return id, nil
}

// ContextMiddleware extracts normalized client IP (respecting trusted proxy hops) and optional bearer token.
func ContextMiddleware(trustProxy bool, trustedHops int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := extractClientIP(r, trustProxy, trustedHops)
		ctx := context.WithValue(r.Context(), ctxKeyClientIP{}, ip)
		if token := parseBearer(r.Header.Get("Authorization")); token != "" {
			ctx = context.WithValue(ctx, ctxKeyAuthBearer{}, token)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func clientIPFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyClientIP{}).(string); ok {
		return v
	}
	return ""
}

func bearerFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyAuthBearer{}).(string); ok {
		return v
	}
	return ""
}

func extractClientIP(r *http.Request, trustProxy bool, trustedHops int) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			hops := max(1, trustedHops)
			idx := len(parts) - hops
			if idx < 0 {
				idx = 0
			}
			if candidate := strings.TrimSpace(parts[idx]); candidate != "" {
				return candidate
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func parseBearer(authHeader string) string {
	parts := strings.SplitN(strings.TrimSpace(authHeader), " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}
