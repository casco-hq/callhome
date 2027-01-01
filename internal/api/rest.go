package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/casco-hq/callhome/internal/store"
	"github.com/casco-hq/callhome/site"
)

// HTTPOption configures optional host-aware routing on the control-plane HTTP handler.
type HTTPOption func(*httpOptions)

type httpOptions struct {
	mcpHost   string
	webOrigin string
}

// WithHostRouting configures the dedicated MCP hostname (e.g. "mcp.callhome.dev")
// and canonical web origin (e.g. "https://callhome.dev") so browser visits to the
// MCP host redirect to the landing page while MCP Streamable HTTP serves at "/".
func WithHostRouting(mcpHost, webOrigin string) HTTPOption {
	return func(o *httpOptions) {
		o.mcpHost = strings.ToLower(strings.TrimSpace(mcpHost))
		o.webOrigin = strings.TrimRight(strings.TrimSpace(webOrigin), "/")
	}
}

func isMatchingHost(reqHost, target string) bool {
	if target == "" {
		return false
	}
	host := strings.TrimSpace(reqHost)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(target, "."))
}

func wantsJSONOnly(accept string) bool {
	return strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html")
}

// NewHTTPHandler wires Streamable HTTP MCP at / (with /mcp alias), /v1/* (REST + SSE parity),
// embedded landing site/docs, and health endpoints.
func NewHTTPHandler(svc *Service, st store.Store, bridge *MCPBridge, trustProxy bool, trustedHops int, logger *slog.Logger, opts ...HTTPOption) http.Handler {
	var cfg httpOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	mux := http.NewServeMux()
	mcpHandler := bridge.Handler()

	siteCSP := buildSiteCSP(svc.DefaultCaptureDomain())
	serveHTML := func(w http.ResponseWriter, r *http.Request, name string) {
		w.Header().Set("Content-Security-Policy", siteCSP)
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		setHSTSIfHTTPS(w, r)
		serveEmbeddedFile(w, name, "text/html; charset=utf-8")
	}

	mux.HandleFunc("POST /{$}", mcpHandler.ServeHTTP)
	mux.HandleFunc("DELETE /{$}", mcpHandler.ServeHTTP)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		accept := strings.ToLower(r.Header.Get("Accept"))
		if r.Header.Get(mcpSessionHeader) != "" || strings.Contains(accept, "text/event-stream") {
			mcpHandler.ServeHTTP(w, r)
			return
		}
		if isMatchingHost(r.Host, cfg.mcpHost) && cfg.webOrigin != "" {
			if wantsJSONOnly(accept) {
				writeJSON(w, http.StatusOK, map[string]any{
					"service":       "callhome",
					"description":   "Unauthenticated, agent-first OOB callback & webhook testing service (HTTP/HTTPS + authoritative DNS)",
					"mcp_endpoint":  "https://" + cfg.mcpHost,
					"web_url":       cfg.webOrigin,
					"rest_endpoint": "/v1/inboxes",
				})
				return
			}
			setHSTSIfHTTPS(w, r)
			http.Redirect(w, r, cfg.webOrigin+"/", http.StatusMovedPermanently)
			return
		}
		if wantsJSONOnly(accept) {
			mcpEndpoint := "/"
			if cfg.mcpHost != "" {
				mcpEndpoint = "https://" + cfg.mcpHost
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"service":       "callhome",
				"description":   "Unauthenticated, agent-first OOB callback & webhook testing service (HTTP/HTTPS + authoritative DNS)",
				"mcp_endpoint":  mcpEndpoint,
				"rest_endpoint": "/v1/inboxes",
			})
			return
		}
		serveHTML(w, r, "index.html")
	})

	mux.HandleFunc("GET /docs", func(w http.ResponseWriter, r *http.Request) {
		serveHTML(w, r, "docs.html")
	})
	mux.HandleFunc("GET /docs.html", func(w http.ResponseWriter, r *http.Request) {
		serveHTML(w, r, "docs.html")
	})
	mux.HandleFunc("GET /llms.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		setHSTSIfHTTPS(w, r)
		serveEmbeddedFile(w, "llms.txt", "text/plain; charset=utf-8")
	})
	mux.HandleFunc("GET /skill.md", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		setHSTSIfHTTPS(w, r)
		serveEmbeddedFile(w, "skill.md", "text/markdown; charset=utf-8")
	})
	for _, cssFile := range []string{"styles.css", "base.css", "controls.css", "patchbay.css", "sections.css"} {
		file := cssFile
		mux.HandleFunc("GET /"+file, func(w http.ResponseWriter, _ *http.Request) {
			serveEmbeddedFile(w, file, "text/css; charset=utf-8")
		})
	}
	for _, jsFile := range []string{"app.js", "trace-view.js", "theme.js"} {
		file := jsFile
		mux.HandleFunc("GET /"+file, func(w http.ResponseWriter, _ *http.Request) {
			serveEmbeddedFile(w, file, "application/javascript; charset=utf-8")
		})
	}
	mux.HandleFunc("GET /og-image.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		serveEmbeddedFile(w, "og-image.png", "image/png")
	})

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 1*time.Second)
		defer cancel()
		if err := st.Ping(ctx); err != nil {
			http.Error(w, "valkey unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})

	mux.Handle("/mcp", mcpHandler)

	// REST parity routes (/v1/*)
	mux.HandleFunc("POST /v1/inboxes", func(w http.ResponseWriter, r *http.Request) {
		var in CreateInboxInput
		if err := decodeJSON(w, r, &in); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, fmt.Errorf("%w: %w", ErrInvalidInput, err))
			return
		}
		out, err := svc.CreateInbox(r.Context(), restAuth(r), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	})

	mux.HandleFunc("GET /v1/inboxes/{id}", func(w http.ResponseWriter, r *http.Request) {
		out, err := svc.GetInboxSummary(r.Context(), restAuth(r), r.PathValue("id"))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /v1/inboxes/{id}/probes", func(w http.ResponseWriter, r *http.Request) {
		var in MintProbeInput
		if err := decodeJSONLimit(w, r, &in, ruleRequestMaxBytes(svc)); err != nil {
			writeError(w, fmt.Errorf("%w: %w", ErrInvalidInput, err))
			return
		}
		in.InboxID = r.PathValue("id")
		out, err := svc.MintProbe(r.Context(), restAuth(r), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	})

	mux.HandleFunc("GET /v1/inboxes/{id}/interactions", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		in := ListInteractionsInput{
			InboxID: r.PathValue("id"),
		}
		if v := q.Get("after_seq"); v != "" {
			afterSeq, err := strconv.ParseInt(v, 10, 64)
			if err != nil || afterSeq < 0 {
				writeError(w, fmt.Errorf("%w: after_seq must be a non-negative integer", ErrInvalidInput))
				return
			}
			in.AfterSeq = afterSeq
		}
		if v := q.Get("limit"); v != "" {
			limit, err := strconv.Atoi(v)
			if err != nil || limit < 0 {
				writeError(w, fmt.Errorf("%w: limit must be a non-negative integer", ErrInvalidInput))
				return
			}
			in.Limit = limit
		}
		if v := q.Get("exclude_noise"); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				writeError(w, fmt.Errorf("%w: exclude_noise must be a boolean", ErrInvalidInput))
				return
			}
			in.ExcludeNoise = &b
		}
		if q.Get("label") != "" || q.Get("protocol") != "" || q.Get("method") != "" || q.Get("path_prefix") != "" {
			in.Filter = &store.InteractionFilter{
				Label:      q.Get("label"),
				Protocol:   q.Get("protocol"),
				Method:     q.Get("method"),
				PathPrefix: q.Get("path_prefix"),
			}
		}
		out, err := svc.ListInteractions(r.Context(), restAuth(r), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /v1/inboxes/{id}/interactions/{int_id}", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		in := GetInteractionInput{
			InboxID:       r.PathValue("id"),
			InteractionID: r.PathValue("int_id"),
		}
		if v := q.Get("body_offset"); v != "" {
			bodyOffset, err := strconv.Atoi(v)
			if err != nil || bodyOffset < 0 {
				writeError(w, fmt.Errorf("%w: body_offset must be a non-negative integer", ErrInvalidInput))
				return
			}
			in.BodyOffset = bodyOffset
		}
		if v := q.Get("body_max_bytes"); v != "" {
			bodyMaxBytes, err := strconv.Atoi(v)
			if err != nil || bodyMaxBytes < 0 {
				writeError(w, fmt.Errorf("%w: body_max_bytes must be a non-negative integer", ErrInvalidInput))
				return
			}
			in.BodyMaxBytes = bodyMaxBytes
		}
		if v := q.Get("include_raw_wire"); v != "" {
			includeRawWire, err := strconv.ParseBool(v)
			if err != nil {
				writeError(w, fmt.Errorf("%w: include_raw_wire must be a boolean", ErrInvalidInput))
				return
			}
			in.IncludeRawWire = includeRawWire
		}
		out, err := svc.GetInteraction(r.Context(), restAuth(r), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /v1/inboxes/{id}/wait", func(w http.ResponseWriter, r *http.Request) {
		var in WaitForCallbackInput
		if err := decodeJSON(w, r, &in); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, fmt.Errorf("%w: %w", ErrInvalidInput, err))
			return
		}
		in.InboxID = r.PathValue("id")
		out, err := svc.WaitForCallback(r.Context(), restAuth(r), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /v1/inboxes/{id}/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
			return
		}
		sub, refreshSlot, releaseSlot, maxDuration, err := svc.OpenInboxStream(r.Context(), restAuth(r), r.PathValue("id"))
		if err != nil {
			writeError(w, err)
			return
		}
		defer releaseSlot()
		defer func() { _ = sub.Close() }()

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
				_, _ = fmt.Fprint(w, ": ping\n\n")
				flusher.Flush()
			case ev, ok := <-sub.Events():
				if !ok {
					return
				}
				raw, err := json.Marshal(ev)
				if err != nil {
					continue
				}
				_, _ = fmt.Fprintf(w, "id: %d\nevent: interaction\ndata: %s\n\n", ev.Seq, raw)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("POST /v1/inboxes/{id}/rules", func(w http.ResponseWriter, r *http.Request) {
		var in SetResponseRuleInput
		if err := decodeJSONLimit(w, r, &in, ruleRequestMaxBytes(svc)); err != nil {
			writeError(w, fmt.Errorf("%w: %w", ErrInvalidInput, err))
			return
		}
		in.InboxID = r.PathValue("id")
		out, err := svc.SetResponseRule(r.Context(), restAuth(r), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	})

	mux.HandleFunc("DELETE /v1/inboxes/{id}/rules/{rule_id}", func(w http.ResponseWriter, r *http.Request) {
		if err := svc.DeleteResponseRule(r.Context(), restAuth(r), r.PathValue("id"), r.PathValue("rule_id")); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	})

	mux.HandleFunc("POST /v1/inboxes/{id}/dns-rules", func(w http.ResponseWriter, r *http.Request) {
		var in SetDNSRuleInput
		if err := decodeJSONLimit(w, r, &in, ruleRequestMaxBytes(svc)); err != nil {
			writeError(w, fmt.Errorf("%w: %w", ErrInvalidInput, err))
			return
		}
		in.InboxID = r.PathValue("id")
		out, err := svc.SetDNSRule(r.Context(), restAuth(r), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	})

	mux.HandleFunc("GET /v1/inboxes/{id}/dns-rules", func(w http.ResponseWriter, r *http.Request) {
		out, err := svc.ListDNSRules(r.Context(), restAuth(r), r.PathValue("id"))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("DELETE /v1/inboxes/{id}/dns-rules/{rule_id}", func(w http.ResponseWriter, r *http.Request) {
		if err := svc.DeleteDNSRule(r.Context(), restAuth(r), r.PathValue("id"), r.PathValue("rule_id")); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	})

	mux.HandleFunc("POST /v1/inboxes/{id}/extend", func(w http.ResponseWriter, r *http.Request) {
		var in ExtendInboxInput
		if err := decodeJSON(w, r, &in); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, fmt.Errorf("%w: %w", ErrInvalidInput, err))
			return
		}
		in.InboxID = r.PathValue("id")
		out, err := svc.ExtendInbox(r.Context(), restAuth(r), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("DELETE /v1/inboxes/{id}", func(w http.ResponseWriter, r *http.Request) {
		out, err := svc.DeleteInbox(r.Context(), restAuth(r), DeleteInboxInput{InboxID: r.PathValue("id")})
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	return corsMiddleware(ContextMiddleware(trustProxy, trustedHops, requestLogMiddleware(logger, mux)))
}

func serveEmbeddedFile(w http.ResponseWriter, name, contentType string) {
	data, err := site.FS.ReadFile(name)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func buildSiteCSP(captureDomain string) string {
	connectSrc := "'self'"
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(captureDomain), "."))
	if d != "" && !strings.ContainsAny(d, " \t\r\n;\"'") {
		connectSrc += " https://*." + d
		if d == "localhost" || strings.HasSuffix(d, ".localtest") {
			connectSrc += " http://*." + d
		}
	}
	return "default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self'; connect-src " + connectSrc + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

func setHSTSIfHTTPS(w http.ResponseWriter, r *http.Request) {
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Callhome-Secret")
			w.Header().Set("Access-Control-Max-Age", "600")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func restAuth(r *http.Request) AuthContext {
	secret := bearerFromContext(r.Context())
	if secret == "" {
		secret = strings.TrimSpace(r.Header.Get("X-Callhome-Secret"))
	}
	return AuthContext{
		SecretToken: secret,
		ClientIP:    clientIPFromContext(r.Context()),
	}
}

func ruleRequestMaxBytes(svc *Service) int64 {
	const minLimit int64 = 128 * 1024
	if svc == nil {
		return minLimit
	}
	// Account for base64 expansion (~4/3) plus JSON/header overhead for response rules.
	needed := (int64(svc.pol.MaxResponseBodyBytes)*4)/3 + 64*1024
	if needed > minLimit {
		return needed
	}
	return minLimit
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeJSONLimit(w, r, dst, 128*1024)
}

func decodeJSONLimit(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil {
		return io.EOF
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return err
		}
		return errors.New("request body must contain a single JSON value")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytesErr):
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
	case errors.Is(err, ErrInvalidInput):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrUnauthorizedOrNotFound), errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": ErrUnauthorizedOrNotFound.Error()})
	case errors.Is(err, store.ErrQuotaExceeded):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
	}
}

func requestLogMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if r.URL.Path != "/healthz" {
			logger.Info("control_plane_request",
				"method", r.Method,
				"path", r.URL.Path,
				"client_ip", clientIPFromContext(r.Context()),
				"duration_ms", time.Since(start).Milliseconds(),
			)
		}
	})
}
