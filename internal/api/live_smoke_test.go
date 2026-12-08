package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/casco-hq/callhome/internal/api"
)

// TestLiveDeployment verifies a deployed Callhome stack end-to-end over the public internet.
// Run with: CALLHOME_LIVE_MCP_URL=https://mcp.callhome.dev go test -v -run TestLiveDeployment ./internal/api
func TestLiveDeployment(t *testing.T) {
	mcpURL := strings.TrimSpace(os.Getenv("CALLHOME_LIVE_MCP_URL"))
	if mcpURL == "" {
		t.Skip("set CALLHOME_LIVE_MCP_URL to run live deployment verification")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	baseURL := strings.TrimRight(strings.TrimSuffix(strings.TrimRight(mcpURL, "/"), "/mcp"), "/")

	// 1. Connect official MCP client over Streamable HTTP (unauthenticated).
	client := mcp.NewClient(&mcp.Implementation{Name: "callhome-live-smoke", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpURL}, nil)
	if err != nil {
		t.Fatalf("MCP Connect(%s): %v", mcpURL, err)
	}
	defer func() { _ = session.Close() }()

	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 9 {
		t.Fatalf("ListTools: got %d, err=%v", len(tools.Tools), err)
	}
	t.Logf("Connected to %s (%d MCP tools advertised)", mcpURL, len(tools.Tools))

	// 2. Create an ephemeral inbox with header redaction enabled.
	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{
		"label":                    "live-sandbox-smoke",
		"ttl_seconds":              600,
		"redact_sensitive_headers": true,
	}, &created)
	t.Logf("Created inbox %s (HTTPS=%s, DNS=%s)", created.InboxID, created.HTTPSURL, created.DNSHost)

	defer func() {
		var del api.DeleteInboxOutput
		callToolJSON(t, context.Background(), session, "delete_inbox", map[string]any{
			"inbox_id":     created.InboxID,
			"secret_token": created.SecretToken,
		}, &del)
		t.Logf("Deleted inbox %s (deleted=%v)", created.InboxID, del.Deleted)
	}()

	// 3. Mint a labeled probe (auto-bound to MCP session).
	var probe api.MintProbeOutput
	callToolJSON(t, ctx, session, "mint_probe", map[string]any{
		"label": "live-probe",
		"note":  "public internet end-to-end verification",
	}, &probe)
	t.Logf("Minted probe HTTPS=%s HTTP=%s DNS=%s", probe.HTTPSURL, probe.HTTPURL, probe.DNSHost)

	// 4. Verify abuse guardrail: IMDS redirect must be rejected.
	badRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "set_response_rule",
		Arguments: map[string]any{
			"match": map[string]any{"label": "live-probe"},
			"response": map[string]any{
				"status":  302,
				"headers": map[string]any{"Location": "http://169.254.169.254/latest/meta-data/"},
			},
		},
	})
	if err != nil || !badRes.IsError {
		t.Fatalf("expected IMDS redirect to be rejected: err=%v res=%+v", err, badRes)
	}
	t.Logf("Verified abuse guardrail: IMDS redirect rejected")

	// 5. Set a valid mock JSON response rule.
	var ruleOut api.SetResponseRuleOutput
	callToolJSON(t, ctx, session, "set_response_rule", map[string]any{
		"match": map[string]any{"label": "live-probe", "method": "POST"},
		"response": map[string]any{
			"status":  201,
			"headers": map[string]any{"Content-Type": "application/json", "Set-Cookie": "blocked=1"},
			"body":    `{"live":"ok"}`,
		},
	}, &ruleOut)

	// 6. Start wait_for_callback concurrently and fire a real public HTTPS POST with STRICT TLS verification!
	waitCh := make(chan api.WaitForCallbackOutput, 1)
	go func() {
		var out api.WaitForCallbackOutput
		callToolJSON(t, ctx, session, "wait_for_callback", map[string]any{
			"match":      map[string]any{"label": "live-probe", "protocol": "https"},
			"timeout_ms": 20000,
		}, &out)
		waitCh <- out
	}()

	time.Sleep(500 * time.Millisecond)

	// Strict TLS http.Client (verifies real Let's Encrypt wildcard cert!).
	strictClient := &http.Client{Timeout: 15 * time.Second}
	postURL := probe.HTTPSURL + "webhook?source=live-smoke"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, strings.NewReader(`{"probe":"live"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer super-secret-live-token")
	resp, err := strictClient.Do(req)
	if err != nil {
		t.Fatalf("strict HTTPS POST %s failed: %v", postURL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != 201 || string(body) != `{"live":"ok"}` {
		t.Fatalf("unexpected HTTPS mock response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Content-Security-Policy") != "sandbox; default-src 'none'" {
		t.Fatalf("missing forced CSP: %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie was not stripped")
	}
	t.Logf("Verified real wildcard HTTPS (status=%d, CSP=%q)", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))

	waitOut := <-waitCh
	if !waitOut.Matched || len(waitOut.Interactions) != 1 {
		t.Fatalf("wait_for_callback did not match HTTPS hit: %+v", waitOut)
	}
	hit := waitOut.Interactions[0]
	if hit.TLS == nil || hit.TLS.JA4 == "" {
		t.Fatalf("missing JA4 on live HTTPS hit: %+v", hit.TLS)
	}
	t.Logf("wait_for_callback woke up: seq=%d protocol=%s ip=%s ja4=%s note=%q",
		hit.Seq, hit.Protocol, hit.Source.IP, hit.TLS.JA4, hit.ProbeNote)

	// 7. Verify get_interaction returns parsed JSON and redacted Authorization header.
	var detail api.GetInteractionOutput
	callToolJSON(t, ctx, session, "get_interaction", map[string]any{
		"interaction_id":   hit.ID,
		"include_raw_wire": true,
	}, &detail)
	if detail.ParsedJSON == nil {
		t.Fatalf("expected parsed_json on live hit")
	}
	if strings.Contains(detail.RawWire, "super-secret-live-token") {
		t.Fatalf("plaintext secret leaked in raw_wire")
	}

	// 8. Verify real plain HTTP works too (non-HSTS capture domain).
	httpResp, err := strictClient.Get(probe.HTTPURL + "plain-http")
	if err != nil {
		t.Fatalf("plain HTTP GET %s failed: %v", probe.HTTPURL, err)
	}
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != 200 {
		t.Fatalf("expected 200 on plain HTTP, got %d", httpResp.StatusCode)
	}
	t.Logf("Verified plain HTTP callback (status=%d)", httpResp.StatusCode)

	// 9. Verify real public authoritative DNS resolution + custom TXT rule + capture!
	badDNSRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "set_dns_rule",
		Arguments: map[string]any{
			"match":    map[string]any{"label": "dns-check"},
			"response": map[string]any{"type": "A", "values": []string{"169.254.169.254"}},
		},
	})
	if err != nil || !badDNSRes.IsError {
		t.Fatalf("expected IMDS DNS rule to be rejected: err=%v res=%+v", err, badDNSRes)
	}
	var txtRuleOut api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "verify"},
		"response": map[string]any{"type": "TXT", "values": []string{"callhome-live-smoke=ok"}, "ttl_seconds": 5},
	}, &txtRuleOut)
	txtHost := "verify." + created.DNSHost
	txts, err := net.DefaultResolver.LookupTXT(ctx, txtHost)
	if err != nil || len(txts) == 0 || txts[0] != "callhome-live-smoke=ok" {
		t.Fatalf("public DNS LookupTXT(%s) failed: err=%v txts=%v", txtHost, err, txts)
	}
	t.Logf("Public DNS TXT rule resolved %s -> %v", txtHost, txts)

	dnsHost := "dns-check." + created.DNSHost
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", dnsHost)
	if err != nil || len(ips) == 0 {
		t.Fatalf("public DNS LookupIP(%s) failed: err=%v ips=%v", dnsHost, err, ips)
	}
	t.Logf("Public DNS resolved %s -> %v", dnsHost, ips)

	var dnsWait api.WaitForCallbackOutput
	callToolJSON(t, ctx, session, "wait_for_callback", map[string]any{
		"match":      map[string]any{"protocol": "dns", "label": "dns-check"},
		"timeout_ms": 10000,
	}, &dnsWait)
	if !dnsWait.Matched || len(dnsWait.Interactions) < 1 || dnsWait.Interactions[0].DNS == nil {
		t.Fatalf("expected captured DNS interaction for %s, got %+v", dnsHost, dnsWait)
	}
	t.Logf("Captured live DNS callback: qname=%s qtype=%s resolver_ip=%s cloud=%s",
		dnsWait.Interactions[0].DNS.QName, dnsWait.Interactions[0].DNS.QType,
		dnsWait.Interactions[0].Source.IP, dnsWait.Interactions[0].Source.Cloud)

	// 10. Verify REST cross-session capability-token isolation.
	noAuthResp, err := strictClient.Get(baseURL + "/v1/inboxes/" + created.InboxID + "/interactions")
	if err != nil {
		t.Fatalf("unauth REST GET: %v", err)
	}
	_ = noAuthResp.Body.Close()
	if noAuthResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 without secret_token, got %d", noAuthResp.StatusCode)
	}

	authReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/inboxes/"+created.InboxID+"/interactions", nil)
	authReq.Header.Set("Authorization", "Bearer "+created.SecretToken)
	authResp, err := strictClient.Do(authReq)
	if err != nil {
		t.Fatalf("auth REST GET: %v", err)
	}
	var restList api.ListInteractionsOutput
	_ = json.NewDecoder(authResp.Body).Decode(&restList)
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK || len(restList.Interactions) < 3 {
		t.Fatalf("expected >=3 interactions via REST (HTTPS, HTTP, DNS), status=%d count=%d", authResp.StatusCode, len(restList.Interactions))
	}
	t.Logf("Verified REST capability-token auth (%d interactions returned)", len(restList.Interactions))
}
