package api_test

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestMCPControlPlaneRateAndStreamCaps(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	pol := policy.AnonymousPolicy()
	pol.MaxMCPSessionsPerHourPerIP = 2
	pol.MaxConcurrentStreamsPerIP = 1
	pol.MaxConcurrentStreamsPerInbox = 1

	svc := api.NewService(st, pol, "cbrecv.localtest", logger)
	bridge := api.NewMCPBridge(svc, logger)
	t.Cleanup(bridge.Close)
	srv := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	t.Cleanup(srv.Close)

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	doInit := func() (int, string) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader(initBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST initialize: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Mcp-Session-Id")
	}

	// 1. First two sessions succeed; third from the same IP is rejected with 429.
	st1, sid1 := doInit()
	st2, sid2 := doInit()
	st3, _ := doInit()
	if st1 != http.StatusOK || sid1 == "" || st2 != http.StatusOK || sid2 == "" {
		t.Fatalf("expected first 2 MCP initializations to succeed, got (%d,%q) and (%d,%q)", st1, sid1, st2, sid2)
	}
	if st3 != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd MCP initialize within hourly IP cap, got %d", st3)
	}

	// 2. First MCP GET SSE stream succeeds; second concurrent stream from same IP gets 429.
	openStream := func(sid string) *http.Response {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Mcp-Session-Id", sid)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET MCP stream: %v", err)
		}
		return resp
	}

	stream1 := openStream(sid1)
	if stream1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on first MCP SSE stream, got %d", stream1.StatusCode)
	}
	line, err := bufio.NewReader(stream1.Body).ReadString('\n')
	if err != nil || !strings.Contains(line, ": connected") {
		t.Fatalf("expected connected comment on MCP SSE stream, got %q err=%v", line, err)
	}

	stream2 := openStream(sid2)
	_ = stream2.Body.Close()
	if stream2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second concurrent MCP SSE stream, got %d", stream2.StatusCode)
	}

	// Closing stream1 releases the slot so stream3 can connect.
	_ = stream1.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		stream3 := openStream(sid2)
		if stream3.StatusCode == http.StatusOK {
			_ = stream3.Body.Close()
			break
		}
		_ = stream3.Body.Close()
		if time.Now().After(deadline) {
			t.Fatalf("expected MCP stream slot to be released after disconnect, still got %d", stream3.StatusCode)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDNSTruncationAndApexAntiSpoofingRecords(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	pol := policy.AnonymousPolicy()
	captureDomain := "cbrecv.localtest"

	enr, err := enrich.New("")
	if err != nil {
		t.Fatalf("enrich.New: %v", err)
	}
	capSrv := capture.NewServer(config.Config{
		CaptureDomains:       []string{captureDomain},
		DefaultCaptureDomain: captureDomain,
		CapturePublicIPs:     []string{"127.0.0.1"},
		HTTPAddr:             "off",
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

	client := mcp.NewClient(&mcp.Implementation{Name: "dns-hardening-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{"label": "trunc-test"}, &created)

	// 1. Apex SPF, _dmarc reject, and RFC 7505 null MX.
	udpClient := &dns.Client{Net: "udp"}
	query := func(c *dns.Client, qname string, qtype uint16) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(qname), qtype)
		ans, _, err := c.Exchange(m, capSrv.DNSAddr())
		if err != nil {
			t.Fatalf("DNS %s exchange(%s %s): %v", c.Net, qname, dns.TypeToString[qtype], err)
		}
		return ans
	}

	spfAns := query(udpClient, captureDomain, dns.TypeTXT)
	if len(spfAns.Answer) != 1 || spfAns.Answer[0].(*dns.TXT).Txt[0] != "v=spf1 -all" {
		t.Fatalf("expected apex SPF v=spf1 -all, got %v", spfAns)
	}
	dmarcAns := query(udpClient, "_dmarc."+captureDomain, dns.TypeTXT)
	if len(dmarcAns.Answer) != 1 || !strings.Contains(dmarcAns.Answer[0].(*dns.TXT).Txt[0], "v=DMARC1; p=reject; sp=reject;") {
		t.Fatalf("expected zone _dmarc reject policy, got %v", dmarcAns)
	}
	mxAns := query(udpClient, captureDomain, dns.TypeMX)
	if len(mxAns.Answer) != 1 || mxAns.Answer[0].(*dns.MX).Preference != 0 || mxAns.Answer[0].(*dns.MX).Mx != "." {
		t.Fatalf("expected RFC 7505 null MX (0 .) at apex, got %v", mxAns)
	}

	// 2. Large (>512 byte) TXT rule truncates over non-EDNS UDP (TC=true) and succeeds in full over TCP.
	bigVal1 := strings.Repeat("a", 400)
	bigVal2 := strings.Repeat("b", 400)
	var bigRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "bigtxt"},
		"response": map[string]any{"type": "TXT", "values": []string{bigVal1, bigVal2}},
	}, &bigRule)

	udpAns := query(udpClient, "bigtxt."+created.DNSHost, dns.TypeTXT)
	if !udpAns.Truncated {
		t.Fatalf("expected TC=true on >512B non-EDNS UDP response, got %v", udpAns)
	}
	udpAns.Compress = true
	packedUDP, err := udpAns.Pack()
	if err != nil || len(packedUDP) > 512 {
		t.Fatalf("expected truncated UDP wire packet <= 512 bytes, got len=%d err=%v", len(packedUDP), err)
	}

	tcpClient := &dns.Client{Net: "tcp"}
	tcpAns := query(tcpClient, "bigtxt."+created.DNSHost, dns.TypeTXT)
	if tcpAns.Truncated || len(tcpAns.Answer) != 2 {
		t.Fatalf("expected full untruncated 2-record TXT response over TCP, got tc=%v answers=%d", tcpAns.Truncated, len(tcpAns.Answer))
	}
}

func TestSiteSecurityHeadersAndConfigDefaults(t *testing.T) {
	t.Setenv("CALLHOME_TRUST_PROXY_HEADERS", "")
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if cfg.TrustProxyHeaders {
		t.Fatalf("expected CALLHOME_TRUST_PROXY_HEADERS to default to false")
	}

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	svc := api.NewService(st, policy.AnonymousPolicy(), "cbrecv.net", logger)
	bridge := api.NewMCPBridge(svc, logger)
	t.Cleanup(bridge.Close)
	srv := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	t.Cleanup(srv.Close)

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = resp.Body.Close()

	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "connect-src 'self' https://*.cbrecv.net") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("unexpected landing CSP: %q", csp)
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected Strict-Transport-Security on HTTPS landing page")
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing clickjacking/referrer headers: xfo=%q ref=%q", resp.Header.Get("X-Frame-Options"), resp.Header.Get("Referrer-Policy"))
	}
}

func TestSkillMDEndpointAndSync(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	svc := api.NewService(st, policy.AnonymousPolicy(), "cbrecv.net", logger)
	bridge := api.NewMCPBridge(svc, logger)
	t.Cleanup(bridge.Close)
	srv := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	t.Cleanup(srv.Close)

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/skill.md", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /skill.md: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /skill.md status=%d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/markdown; charset=utf-8" {
		t.Fatalf("GET /skill.md content-type=%q, want text/markdown; charset=utf-8", ct)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing security headers on /skill.md: nosniff=%q ref=%q", resp.Header.Get("X-Content-Type-Options"), resp.Header.Get("Referrer-Policy"))
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected HSTS header on HTTPS /skill.md")
	}

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /skill.md body: %v", err)
	}
	rootSkill, err := os.ReadFile("../../SKILL.md")
	if err != nil {
		t.Fatalf("read root SKILL.md: %v", err)
	}
	if string(got) != string(rootSkill) {
		t.Fatalf("embedded site/skill.md drifted from root SKILL.md")
	}
}
