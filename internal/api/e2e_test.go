package api_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/miekg/dns"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/casco-hq/callhome/internal/api"
	"github.com/casco-hq/callhome/internal/capture"
	"github.com/casco-hq/callhome/internal/config"
	"github.com/casco-hq/callhome/internal/enrich"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

func TestFullEndToEnd_MCPCaptureHTTPSAndDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	defer func() { _ = rdb.Close() }()
	st := store.NewValkeyStore(rdb)

	auditLogs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(auditLogs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	pol := policy.AnonymousPolicy()
	captureDomain := "cbrecv.localtest"

	enr, err := enrich.New("")
	if err != nil {
		t.Fatalf("enrich.New: %v", err)
	}
	capCfg := config.Config{
		CaptureDomains:       []string{captureDomain},
		DefaultCaptureDomain: captureDomain,
		CapturePublicIPs:     []string{"127.0.0.1"},
		HTTPAddr:             "127.0.0.1:0",
		HTTPSAddr:            "127.0.0.1:0",
		DNSAddr:              "127.0.0.1:0",
		HealthAddr:           "off",
		TLSMode:              "selfsigned",
	}
	capSrv := capture.NewServer(capCfg, st, enr, pol, logger)
	if err := capSrv.Start(ctx); err != nil {
		t.Fatalf("capSrv.Start: %v", err)
	}
	defer func() { _ = capSrv.Shutdown(context.Background()) }()

	svc := api.NewService(st, pol, captureDomain, logger)
	bridge := api.NewMCPBridge(svc, logger)
	defer bridge.Close()
	mcpHTTP := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	defer mcpHTTP.Close()

	// 1. Connect an unauthenticated official MCP client over Streamable HTTP.
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	toolsRes, err := session.ListTools(ctx, nil)
	if err != nil || len(toolsRes.Tools) != 9 {
		t.Fatalf("ListTools got %d tools, err=%v", len(toolsRes.Tools), err)
	}

	// 2. Call create_inbox (zero auth).
	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{
		"label":                    "ssrf-check",
		"redact_sensitive_headers": true,
	}, &created)
	if created.InboxID == "" || !strings.HasPrefix(created.SecretToken, "ch_sec_") {
		t.Fatalf("unexpected create_inbox output: %+v", created)
	}

	// 3. Call mint_probe omitting inbox_id & secret_token (auto-bound to MCP session!).
	var probe api.MintProbeOutput
	callToolJSON(t, ctx, session, "mint_probe", map[string]any{
		"label": "img-proxy",
		"note":  "avatar URL parameter",
	}, &probe)
	expectedHTTPSPrefix := "https://img-proxy--" + created.InboxID + "." + captureDomain + "/"
	if probe.HTTPSURL != expectedHTTPSPrefix {
		t.Fatalf("probe.HTTPSURL = %q, want %q", probe.HTTPSURL, expectedHTTPSPrefix)
	}

	// 4. Configure a custom JSON mock response rule (also verify private redirect is rejected!).
	badRuleRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "set_response_rule",
		Arguments: map[string]any{
			"match": map[string]any{"label": "img-proxy"},
			"response": map[string]any{
				"status":  302,
				"headers": map[string]any{"Location": "http://169.254.169.254/latest/meta-data/"},
			},
		},
	})
	if err != nil {
		t.Fatalf("CallTool bad rule protocol error: %v", err)
	}
	if !badRuleRes.IsError {
		t.Fatalf("expected private IMDS redirect rule to fail with IsError=true")
	}

	var ruleOut api.SetResponseRuleOutput
	callToolJSON(t, ctx, session, "set_response_rule", map[string]any{
		"match": map[string]any{"label": "img-proxy", "method": "POST"},
		"response": map[string]any{
			"status":  202,
			"headers": map[string]any{"Content-Type": "application/json", "Set-Cookie": "nope=1"},
			"body":    `{"accepted":true}`,
		},
	}, &ruleOut)

	// 5. Start wait_for_callback concurrently, then send a real HTTPS POST callback!
	type waitResult struct {
		res *mcp.CallToolResult
		err error
	}
	waitDone := make(chan waitResult, 1)
	go func() {
		res, callErr := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "wait_for_callback",
			Arguments: map[string]any{
				"match":      map[string]any{"label": "img-proxy", "protocol": "https"},
				"timeout_ms": 5000,
			},
		})
		waitDone <- waitResult{res: res, err: callErr}
	}()

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, capSrv.HTTPSAddr())
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://img-proxy--"+created.InboxID+"."+captureDomain+"/hook?env=staging",
		strings.NewReader(`{"hello":"world"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret-token")
	req.Header.Set("X-Custom-Header", "preserve-me")
	resp, err := httpsClient.Do(req)
	if err != nil {
		t.Fatalf("HTTPS callback failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != 202 || string(respBody) != `{"accepted":true}` {
		t.Fatalf("unexpected mock response: status=%d body=%q", resp.StatusCode, string(respBody))
	}
	if resp.Header.Get("Content-Security-Policy") != "sandbox; default-src 'none'" {
		t.Fatalf("forced CSP missing: %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie should have been stripped")
	}

	waitRes := <-waitDone
	var waitOut api.WaitForCallbackOutput
	decodeToolResult(t, "wait_for_callback", waitRes.res, waitRes.err, &waitOut)
	if !waitOut.Matched || len(waitOut.Interactions) != 1 {
		t.Fatalf("wait_for_callback failed: %+v", waitOut)
	}
	hit := waitOut.Interactions[0]
	if hit.TLS == nil || hit.TLS.JA4 == "" {
		t.Fatalf("expected JA4 TLS fingerprint on HTTPS hit, got %+v", hit.TLS)
	}
	if hit.ProbeNote != "avatar URL parameter" {
		t.Fatalf("expected ProbeNote correlation, got %q", hit.ProbeNote)
	}

	// 6. Inspect full interaction via get_interaction and verify redaction + parsed JSON.
	var detail api.GetInteractionOutput
	callToolJSON(t, ctx, session, "get_interaction", map[string]any{
		"interaction_id":   hit.ID,
		"include_raw_wire": true,
	}, &detail)
	if detail.ParsedJSON == nil {
		t.Fatalf("expected parsed_json on JSON callback")
	}
	if !strings.Contains(detail.RawWire, "Authorization") {
		t.Fatalf("expected Authorization header name in raw_wire, got %q", detail.RawWire)
	}
	if !strings.Contains(detail.RawWire, "redacted:sha256:") {
		t.Fatalf("expected redacted:sha256: hash in raw_wire, got %q", detail.RawWire)
	}
	if strings.Contains(detail.RawWire, "top-secret-token") {
		t.Fatalf("plaintext secret leaked into raw_wire despite redact_sensitive_headers=true")
	}

	// 7. Send a real UDP DNS callback + verify out-of-zone REFUSED + RFC 8482 ANY.
	dnsClient := new(dns.Client)
	q := new(dns.Msg)
	q.SetQuestion("img-proxy."+created.InboxID+"."+captureDomain+".", dns.TypeA)
	ans, _, err := dnsClient.Exchange(q, capSrv.DNSAddr())
	if err != nil || ans.Rcode != dns.RcodeSuccess || len(ans.Answer) != 1 {
		t.Fatalf("DNS A query failed: err=%v ans=%v", err, ans)
	}

	oos := new(dns.Msg)
	oos.SetQuestion("example.com.", dns.TypeA)
	oosAns, _, err := dnsClient.Exchange(oos, capSrv.DNSAddr())
	if err != nil || oosAns.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED for out-of-zone DNS query, got err=%v rcode=%v", err, oosAns)
	}

	anyQ := new(dns.Msg)
	anyQ.SetQuestion(created.InboxID+"."+captureDomain+".", dns.TypeANY)
	anyAns, _, err := dnsClient.Exchange(anyQ, capSrv.DNSAddr())
	if err != nil || len(anyAns.Answer) != 1 || anyAns.Answer[0].Header().Rrtype != dns.TypeHINFO {
		t.Fatalf("expected RFC 8482 HINFO response for ANY, got err=%v ans=%v", err, anyAns)
	}

	var dnsWait api.WaitForCallbackOutput
	callToolJSON(t, ctx, session, "wait_for_callback", map[string]any{
		"after_seq":  waitOut.NextSeq,
		"match":      map[string]any{"protocol": "dns", "label": "img-proxy"},
		"timeout_ms": 3000,
	}, &dnsWait)
	if !dnsWait.Matched || len(dnsWait.Interactions) != 1 || dnsWait.Interactions[0].DNS == nil {
		t.Fatalf("expected DNS interaction via wait_for_callback, got %+v", dnsWait)
	}

	// 8. Verify cross-session MCP subscription isolation + REST capability-token isolation.
	summaryURI := "callback://inboxes/" + created.InboxID + "/summary"
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: summaryURI}); err != nil {
		t.Fatalf("authorized session Subscribe failed: %v", err)
	}
	client2 := mcp.NewClient(&mcp.Implementation{Name: "other-agent", Version: "1.0.0"}, nil)
	session2, err := client2.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatalf("second MCP Connect: %v", err)
	}
	defer func() { _ = session2.Close() }()
	if err := session2.Subscribe(ctx, &mcp.SubscribeParams{URI: summaryURI}); err == nil {
		t.Fatalf("unauthorized second MCP session was allowed to subscribe to %s", summaryURI)
	}
	if err := session.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: summaryURI}); err != nil {
		t.Fatalf("authorized session Unsubscribe failed: %v", err)
	}

	unauthReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, mcpHTTP.URL+"/v1/inboxes/"+created.InboxID+"/interactions", nil)
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth REST request: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 without secret_token, got %d", unauthResp.StatusCode)
	}

	authReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, mcpHTTP.URL+"/v1/inboxes/"+created.InboxID+"/interactions", nil)
	authReq.Header.Set("Authorization", "Bearer "+created.SecretToken)
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatalf("auth REST request: %v", err)
	}
	var restList api.ListInteractionsOutput
	_ = json.NewDecoder(authResp.Body).Decode(&restList)
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK || len(restList.Interactions) < 2 {
		t.Fatalf("expected >=2 interactions via REST with secret_token, status=%d list=%+v", authResp.StatusCode, restList)
	}

	// 9. Verify noise suppression (/favicon.ico).
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, capSrv.HTTPAddr())
			},
		},
	}
	favReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+created.InboxID+"."+captureDomain+"/favicon.ico", nil)
	favResp, err := httpClient.Do(favReq)
	if err != nil {
		t.Fatalf("favicon HTTP hit: %v", err)
	}
	_ = favResp.Body.Close()

	var listNoNoise api.ListInteractionsOutput
	callToolJSON(t, ctx, session, "list_interactions", map[string]any{}, &listNoNoise)
	if listNoNoise.SuppressedNoiseCount < 1 {
		t.Fatalf("expected /favicon.ico to be suppressed as noise, got %+v", listNoNoise)
	}

	// 10. Delete inbox and verify immediate purge.
	var delOut api.DeleteInboxOutput
	callToolJSON(t, ctx, session, "delete_inbox", map[string]any{}, &delOut)
	if !delOut.Deleted {
		t.Fatalf("expected deleted=true")
	}

	afterDelReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, mcpHTTP.URL+"/v1/inboxes/"+created.InboxID+"/interactions", nil)
	afterDelReq.Header.Set("Authorization", "Bearer "+created.SecretToken)
	afterDelResp, err := http.DefaultClient.Do(afterDelReq)
	if err != nil {
		t.Fatalf("post-delete REST request: %v", err)
	}
	_ = afterDelResp.Body.Close()
	if afterDelResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after delete_inbox, got %d", afterDelResp.StatusCode)
	}

	afterDelToolRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "get_interaction",
		Arguments: map[string]any{
			"inbox_id":       created.InboxID,
			"secret_token":   created.SecretToken,
			"interaction_id": hit.ID,
		},
	})
	if err == nil && !afterDelToolRes.IsError {
		t.Fatalf("expected get_interaction for purged hit %s to fail after delete_inbox", hit.ID)
	}

	// Verify REST create works cleanly too.
	createReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, mcpHTTP.URL+"/v1/inboxes", bytes.NewReader([]byte(`{"ttl_seconds":300}`)))
	createResp, err := http.DefaultClient.Do(createReq)
	if err != nil || createResp.StatusCode != http.StatusCreated {
		t.Fatalf("REST POST /v1/inboxes failed: err=%v resp=%v", err, createResp)
	}
	if got := createResp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("expected CORS Access-Control-Allow-Origin=*, got %q", got)
	}
	_ = createResp.Body.Close()

	// Verify CORS preflight on /v1/inboxes.
	optReq, _ := http.NewRequestWithContext(ctx, http.MethodOptions, mcpHTTP.URL+"/v1/inboxes", nil)
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil || optResp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS /v1/inboxes failed: err=%v resp=%v", err, optResp)
	}
	if got := optResp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("OPTIONS expected Access-Control-Allow-Origin=*, got %q", got)
	}
	_ = optResp.Body.Close()

	// Verify content-negotiated landing site, docs, llms.txt, and static assets.
	htmlReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, mcpHTTP.URL+"/", nil)
	htmlReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	htmlResp, err := http.DefaultClient.Do(htmlReq)
	if err != nil || htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / (html) failed: err=%v resp=%v", err, htmlResp)
	}
	htmlBody, _ := io.ReadAll(htmlResp.Body)
	_ = htmlResp.Body.Close()
	if !strings.Contains(htmlResp.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(htmlBody), "callhome.dev") {
		t.Fatalf("unexpected GET / (html) response: ct=%q len=%d", htmlResp.Header.Get("Content-Type"), len(htmlBody))
	}

	jsonReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, mcpHTTP.URL+"/", nil)
	jsonReq.Header.Set("Accept", "application/json")
	jsonResp, err := http.DefaultClient.Do(jsonReq)
	if err != nil || jsonResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / (json) failed: err=%v resp=%v", err, jsonResp)
	}
	_ = jsonResp.Body.Close()
	if !strings.Contains(jsonResp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("unexpected GET / (json) content-type: %q", jsonResp.Header.Get("Content-Type"))
	}

	for _, tc := range []struct {
		path string
		ct   string
	}{
		{"/docs", "text/html"},
		{"/llms.txt", "text/plain"},
		{"/styles.css", "text/css"},
		{"/base.css", "text/css"},
		{"/controls.css", "text/css"},
		{"/patchbay.css", "text/css"},
		{"/sections.css", "text/css"},
		{"/app.js", "application/javascript"},
		{"/trace-view.js", "application/javascript"},
	} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, mcpHTTP.URL+tc.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: err=%v resp=%v", tc.path, err, resp)
		}
		_ = resp.Body.Close()
		if !strings.Contains(resp.Header.Get("Content-Type"), tc.ct) {
			t.Fatalf("GET %s content-type=%q, want substring %q", tc.path, resp.Header.Get("Content-Type"), tc.ct)
		}
	}

	// Verify structured full-payload audit logs were emitted without leaking inbox secrets.
	logText := auditLogs.String()
	for _, wantEvent := range []string{
		`"audit":true`,
		`"event_type":"audit.inbox_created"`,
		`"event_type":"audit.probe_minted"`,
		`"event_type":"audit.rule_rejected"`,
		`169.254.169.254`,
		`"event_type":"audit.rule_set"`,
		`"body_base64":`,
		`"event_type":"audit.capture_http"`,
		`"headers":`,
		`Bearer top-secret-token`,
		`"event_type":"audit.capture_dns"`,
		`"raw_dns_query":`,
		`"event_type":"audit.inbox_deleted"`,
	} {
		if !strings.Contains(logText, wantEvent) {
			t.Fatalf("expected audit log to contain %s", wantEvent)
		}
	}
	if strings.Contains(logText, created.SecretToken) {
		t.Fatalf("audit logs must never contain inbox secret_token")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func callToolJSON(t *testing.T, ctx context.Context, session *mcp.ClientSession, name string, args map[string]any, dst any) {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	decodeToolResult(t, name, res, err, dst)
}

func decodeToolResult(t *testing.T, name string, res *mcp.CallToolResult, err error, dst any) {
	t.Helper()
	if err != nil {
		t.Fatalf("CallTool(%s) error: %v", name, err)
	}
	if res.IsError {
		var msgs []string
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				msgs = append(msgs, tc.Text)
			}
		}
		t.Fatalf("CallTool(%s) returned tool error: %v", name, msgs)
	}
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatalf("marshal structured content for %s: %v", name, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("unmarshal structured content for %s: %v", name, err)
		}
		return
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			if err := json.Unmarshal([]byte(tc.Text), dst); err != nil {
				t.Fatalf("unmarshal text content for %s: %v (raw: %s)", name, err, tc.Text)
			}
			return
		}
	}
	t.Fatalf("CallTool(%s) returned no decodable content", name)
}
