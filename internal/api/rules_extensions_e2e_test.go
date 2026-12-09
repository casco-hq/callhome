package api_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestRuleExtensions_EchoPathExactCustomHeadersAndDNSSuffix(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	ov, err := policy.ParseOverrideJSON([]byte(`{
		"name": "self-hosted",
		"disallowed_response_headers": [],
		"force_attachment_on_octet_stream": false,
		"force_security_headers": {},
		"allow_private_dns_answers": true
	}`))
	if err != nil {
		t.Fatalf("ParseOverrideJSON: %v", err)
	}
	pol, err := policy.ApplyOverride(policy.AnonymousPolicy(), ov)
	if err != nil {
		t.Fatalf("ApplyOverride: %v", err)
	}

	captureDomain := "cbrecv.localtest"
	enr, err := enrich.New("")
	if err != nil {
		t.Fatalf("enrich.New: %v", err)
	}
	capSrv := capture.NewServer(config.Config{
		CaptureDomains:       []string{captureDomain},
		DefaultCaptureDomain: captureDomain,
		CapturePublicIPs:     []string{"127.0.0.1"},
		HTTPAddr:             "127.0.0.1:0",
		HTTPSAddr:            "off",
		DNSAddr:              "127.0.0.1:0",
		HealthAddr:           "off",
		TLSMode:              "off",
	}, st, enr, pol, logger)
	if err := capSrv.Start(ctx); err != nil {
		t.Fatalf("capSrv.Start: %v", err)
	}
	t.Cleanup(func() { _ = capSrv.Shutdown(context.Background()) })

	svc := api.NewService(st, pol, captureDomain, logger)
	bridge := api.NewMCPBridge(svc, logger)
	t.Cleanup(bridge.Close)
	mcpHTTP := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	t.Cleanup(mcpHTTP.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "ext-test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{
		"label":                    "ext-test",
		"redact_sensitive_headers": true,
	}, &created)

	// 1. Broad prefix "/" rule (lower ID) must NOT shadow exact "/" or exact "/echo" rules.
	var prefixOut api.SetResponseRuleOutput
	callToolJSON(t, ctx, session, "set_response_rule", map[string]any{
		"rule_id":  "rule_a_prefix",
		"match":    map[string]any{"path_prefix": "/"},
		"response": map[string]any{"status": 200, "body": "prefix-fallback"},
	}, &prefixOut)

	var exactOut api.SetResponseRuleOutput
	callToolJSON(t, ctx, session, "set_response_rule", map[string]any{
		"rule_id": "rule_m_root_exact",
		"match":   map[string]any{"path_exact": "/"},
		"response": map[string]any{
			"status": 200,
			"headers": map[string]string{
				"Set-Cookie": "probe=1; Path=/",
				"Refresh":    "0; url=https://example.com",
			},
			"body": "root-only",
		},
	}, &exactOut)

	// 2. Echo rule on exact "/echo" (higher ID) beats prefix "/" and reflects request metadata.
	var echoOut api.SetResponseRuleOutput
	callToolJSON(t, ctx, session, "set_response_rule", map[string]any{
		"rule_id":  "rule_z_echo",
		"match":    map[string]any{"path_exact": "/echo"},
		"response": map[string]any{"status": 200, "echo": true},
	}, &echoOut)

	httpClient := &http.Client{Timeout: 5 * time.Second}
	doReq := func(reqPath string, hdrs map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+capSrv.HTTPAddr()+reqPath, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = created.InboxID + "." + captureDomain
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("httpClient.Do(%s): %v", reqPath, err)
		}
		return resp
	}

	rootResp := doReq("/", nil)
	rootBody, _ := io.ReadAll(rootResp.Body)
	_ = rootResp.Body.Close()
	if string(rootBody) != "root-only" {
		t.Fatalf("expected root-only body, got %q", string(rootBody))
	}
	if got := rootResp.Header.Get("Set-Cookie"); got != "probe=1; Path=/" {
		t.Fatalf("expected Set-Cookie header on self-hosted policy, got %q", got)
	}
	if got := rootResp.Header.Get("Refresh"); got != "0; url=https://example.com" {
		t.Fatalf("expected Refresh header on self-hosted policy, got %q", got)
	}

	otherResp := doReq("/other", nil)
	otherBody, _ := io.ReadAll(otherResp.Body)
	_ = otherResp.Body.Close()
	if string(otherBody) != "prefix-fallback" {
		t.Fatalf("expected prefix-fallback body for /other, got %q", string(otherBody))
	}

	echoResp := doReq("/echo?foo=bar", map[string]string{
		"X-Trace-Id":    "abc123",
		"Authorization": "Bearer super-secret",
	})
	echoRaw, _ := io.ReadAll(echoResp.Body)
	_ = echoResp.Body.Close()
	var reflected struct {
		Method   string              `json:"method"`
		Path     string              `json:"path"`
		Query    map[string][]string `json:"query"`
		Headers  []policy.HeaderPair `json:"headers"`
		SourceIP string              `json:"source_ip"`
	}
	if err := json.Unmarshal(echoRaw, &reflected); err != nil {
		t.Fatalf("unmarshal echo response %q: %v", string(echoRaw), err)
	}
	if reflected.Method != "GET" || reflected.Path != "/echo" || reflected.Query["foo"][0] != "bar" || reflected.SourceIP == "" {
		t.Fatalf("unexpected echo payload: %+v", reflected)
	}
	sawTrace, sawRedactedAuth := false, false
	for _, pair := range reflected.Headers {
		if pair.Name == "X-Trace-Id" && pair.Value == "abc123" {
			sawTrace = true
		}
		if pair.Name == "Authorization" && strings.HasPrefix(pair.Value, "redacted:sha256:") {
			sawRedactedAuth = true
		}
	}
	if !sawTrace || !sawRedactedAuth {
		t.Fatalf("expected reflected X-Trace-Id and redacted Authorization, got %+v", reflected.Headers)
	}

	// Verify the echo hit was also persisted as a normal interaction.
	var listOut api.ListInteractionsOutput
	callToolJSON(t, ctx, session, "list_interactions", map[string]any{"exclude_noise": false}, &listOut)
	if len(listOut.Interactions) < 2 {
		t.Fatalf("expected at least 2 recorded HTTP interactions, got %d", len(listOut.Interactions))
	}

	// 3. DNS specificity: exact label > label_suffix > catch-all even when broader rules have lower IDs.
	var dnsCatchallOut api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"rule_id":  "dns_a_catchall",
		"match":    map[string]any{},
		"response": map[string]any{"type": "A", "values": []string{"10.10.10.1"}},
	}, &dnsCatchallOut)

	var dnsRuleOut api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"rule_id":  "dns_m_suffix",
		"match":    map[string]any{"label_suffix": "exfil"},
		"response": map[string]any{"type": "A", "values": []string{"10.10.10.10"}},
	}, &dnsRuleOut)

	var dnsExactOut api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"rule_id":  "dns_z_exact",
		"match":    map[string]any{"label": "pin.exfil"},
		"response": map[string]any{"type": "A", "values": []string{"10.10.10.99"}},
	}, &dnsExactOut)

	queryA := func(fqdn string) string {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(fqdn), dns.TypeA)
		c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
		r, _, err := c.Exchange(m, capSrv.DNSAddr())
		if err != nil {
			t.Fatalf("dns exchange(%s): %v", fqdn, err)
		}
		for _, ans := range r.Answer {
			if a, ok := ans.(*dns.A); ok {
				return a.A.String()
			}
		}
		return ""
	}

	if got := queryA("pin.exfil." + created.DNSHost); got != "10.10.10.99" {
		t.Fatalf("expected exact label rule to beat suffix rule (10.10.10.99), got %q", got)
	}
	if got := queryA("chunk1.chunk2.exfil." + created.DNSHost); got != "10.10.10.10" {
		t.Fatalf("expected multi-label suffix match 10.10.10.10 to beat catch-all, got %q", got)
	}
	if got := queryA("exfil." + created.DNSHost); got != "10.10.10.10" {
		t.Fatalf("expected exact suffix match 10.10.10.10 to beat catch-all, got %q", got)
	}
	if got := queryA("notexfil." + created.DNSHost); got != "10.10.10.1" {
		t.Fatalf("expected dot-boundary non-match to fall through to catch-all 10.10.10.1, got %q", got)
	}
}
