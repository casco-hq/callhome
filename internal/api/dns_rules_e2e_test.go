package api_test

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestSetDNSRule_PublicTierEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	auditLogs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(auditLogs, &slog.HandlerOptions{Level: slog.LevelInfo}))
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
		HTTPAddr:             "127.0.0.1:0",
		HTTPSAddr:            "127.0.0.1:0",
		DNSAddr:              "127.0.0.1:0",
		HealthAddr:           "off",
		TLSMode:              "selfsigned",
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

	client := mcp.NewClient(&mcp.Implementation{Name: "dns-test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{"label": "dns-rules-test"}, &created)

	// 1. Public tier rejects private/IMDS A, IPv4-mapped private AAAA, internal CNAME, and rebinding sequences.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{
			name: "imds-a",
			args: map[string]any{
				"match":    map[string]any{"label": "bad-a"},
				"response": map[string]any{"type": "A", "values": []string{"169.254.169.254"}},
			},
		},
		{
			name: "mapped-v6",
			args: map[string]any{
				"match":    map[string]any{"label": "bad-v6"},
				"response": map[string]any{"type": "AAAA", "values": []string{"::ffff:127.0.0.1"}},
			},
		},
		{
			name: "internal-cname",
			args: map[string]any{
				"match":    map[string]any{"label": "bad-cname"},
				"response": map[string]any{"type": "CNAME", "values": []string{"metadata.google.internal"}},
			},
		},
		{
			name: "rebinding-sequence",
			args: map[string]any{
				"match": map[string]any{"label": "bad-rebind"},
				"response": map[string]any{
					"ttl_seconds": 1,
					"sequence": [][]map[string]any{
						{{"type": "A", "value": "93.184.216.34"}},
						{{"type": "A", "value": "93.184.216.35"}},
					},
				},
			},
		},
	} {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "set_dns_rule", Arguments: tc.args})
		if err != nil {
			t.Fatalf("%s protocol error: %v", tc.name, err)
		}
		if !res.IsError {
			t.Fatalf("expected %s to fail on public anonymous tier", tc.name)
		}
	}

	dnsClient := new(dns.Client)
	queryDNS := func(qname string, qtype uint16) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(qname), qtype)
		ans, _, err := dnsClient.Exchange(m, capSrv.DNSAddr())
		if err != nil {
			t.Fatalf("DNS exchange(%s %s): %v", qname, dns.TypeToString[qtype], err)
		}
		return ans
	}

	// 2. TXT rule on _dmarc (including long >255B TXT chunking) leaves A untouched.
	longTXT := "v=DMARC1; p=reject; rua=mailto:sec@example.com; " + strings.Repeat("a", 260)
	var txtRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match": map[string]any{"label": "_dmarc"},
		"response": map[string]any{
			"type":        "TXT",
			"values":      []string{longTXT},
			"ttl_seconds": 60,
		},
	}, &txtRule)

	txtAns := queryDNS("_dmarc."+created.DNSHost, dns.TypeTXT)
	if txtAns.Rcode != dns.RcodeSuccess || len(txtAns.Answer) != 1 {
		t.Fatalf("expected 1 TXT answer, got %v", txtAns)
	}
	txtRR := txtAns.Answer[0].(*dns.TXT)
	if txtRR.Hdr.Ttl != 60 || strings.Join(txtRR.Txt, "") != longTXT || len(txtRR.Txt) != 2 {
		t.Fatalf("unexpected TXT RR: ttl=%d chunks=%d val=%q", txtRR.Hdr.Ttl, len(txtRR.Txt), strings.Join(txtRR.Txt, ""))
	}
	// A query on _dmarc still resolves to default CaptureEdge IP.
	dmarcA := queryDNS("_dmarc."+created.DNSHost, dns.TypeA)
	if dmarcA.Rcode != dns.RcodeSuccess || len(dmarcA.Answer) != 1 || dmarcA.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
		t.Fatalf("expected default CaptureEdge A record alongside TXT rule, got %v", dmarcA)
	}

	// 3. Multi-IP public A rule.
	var multiRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match": map[string]any{"label": "multi"},
		"response": map[string]any{
			"type":        "A",
			"values":      []string{"93.184.216.34", "93.184.216.35"},
			"ttl_seconds": 45,
		},
	}, &multiRule)

	multiAns := queryDNS("multi."+created.DNSHost, dns.TypeA)
	if multiAns.Rcode != dns.RcodeSuccess || len(multiAns.Answer) != 2 {
		t.Fatalf("expected 2 A answers, got %v", multiAns)
	}
	if multiAns.Answer[0].(*dns.A).A.String() != "93.184.216.34" || multiAns.Answer[1].(*dns.A).A.String() != "93.184.216.35" || multiAns.Answer[0].Header().Ttl != 45 {
		t.Fatalf("unexpected multi-IP A answers: %v", multiAns.Answer)
	}

	// 4. IPv6-only AAAA rule: AAAA returns IPv6, A returns NODATA (NOERROR + SOA).
	var v6Rule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match": map[string]any{"label": "v6only"},
		"response": map[string]any{
			"type":        "AAAA",
			"values":      []string{"2606:2800:220:1:248:1893:25c8:1946"},
			"ttl_seconds": 120,
		},
	}, &v6Rule)

	v6Ans := queryDNS("v6only."+created.DNSHost, dns.TypeAAAA)
	if v6Ans.Rcode != dns.RcodeSuccess || len(v6Ans.Answer) != 1 || v6Ans.Answer[0].(*dns.AAAA).AAAA.String() != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("unexpected AAAA answer: %v", v6Ans)
	}
	v6OnlyA := queryDNS("v6only."+created.DNSHost, dns.TypeA)
	if v6OnlyA.Rcode != dns.RcodeSuccess || len(v6OnlyA.Answer) != 0 || len(v6OnlyA.Ns) == 0 {
		t.Fatalf("expected NODATA (NOERROR + SOA) for A query on IPv6-only label, got %v", v6OnlyA)
	}

	// 5. CNAME rule answers A and CNAME queries with the CNAME RR.
	var cnameRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "alias"},
		"response": map[string]any{"type": "CNAME", "values": []string{"target.example.com"}, "ttl_seconds": 90},
	}, &cnameRule)

	cnameAns := queryDNS("alias."+created.DNSHost, dns.TypeA)
	if cnameAns.Rcode != dns.RcodeSuccess || len(cnameAns.Answer) != 1 {
		t.Fatalf("expected 1 CNAME answer for A query, got %v", cnameAns)
	}
	if rr, ok := cnameAns.Answer[0].(*dns.CNAME); !ok || rr.Target != "target.example.com." || rr.Hdr.Ttl != 90 {
		t.Fatalf("unexpected CNAME answer: %v", cnameAns.Answer[0])
	}

	// 6. MX rule.
	var mxRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "mail"},
		"response": map[string]any{"type": "MX", "values": []string{"10 mx1.example.com", "20 mx2.example.com"}},
	}, &mxRule)

	mxAns := queryDNS("mail."+created.DNSHost, dns.TypeMX)
	if mxAns.Rcode != dns.RcodeSuccess || len(mxAns.Answer) != 2 {
		t.Fatalf("expected 2 MX answers, got %v", mxAns)
	}
	if mxAns.Answer[0].(*dns.MX).Preference != 10 || mxAns.Answer[0].(*dns.MX).Mx != "mx1.example.com." ||
		mxAns.Answer[1].(*dns.MX).Preference != 20 || mxAns.Answer[1].(*dns.MX).Mx != "mx2.example.com." {
		t.Fatalf("unexpected MX answers: %v", mxAns.Answer)
	}

	// 7. Explicit NXDOMAIN rule + verify captured interaction records rcode & matched_rule.
	var nxRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "missing"},
		"response": map[string]any{"type": "NXDOMAIN"},
	}, &nxRule)

	nxAns := queryDNS("missing."+created.DNSHost, dns.TypeA)
	if nxAns.Rcode != dns.RcodeNameError || len(nxAns.Ns) == 0 {
		t.Fatalf("expected NXDOMAIN + SOA, got %v", nxAns)
	}

	var waitOut api.WaitForCallbackOutput
	callToolJSON(t, ctx, session, "wait_for_callback", map[string]any{
		"match":      map[string]any{"protocol": "dns", "label": "missing"},
		"timeout_ms": 3000,
	}, &waitOut)
	if !waitOut.Matched || len(waitOut.Interactions) != 1 || waitOut.Interactions[0].DNS == nil {
		t.Fatalf("expected captured NXDOMAIN DNS interaction, got %+v", waitOut)
	}
	if waitOut.Interactions[0].DNS.RCode != "NXDOMAIN" || waitOut.Interactions[0].DNS.MatchedRule != nxRule.Rule.ID {
		t.Fatalf("unexpected captured DNS summary: %+v", waitOut.Interactions[0].DNS)
	}

	// 8. ACME challenge and RFC 8482 ANY remain protected from user inbox rules.
	if err := st.AddACMETXT(ctx, "_acme-challenge."+captureDomain, "acme-token-xyz", time.Minute); err != nil {
		t.Fatalf("AddACMETXT: %v", err)
	}
	acmeAns := queryDNS("_acme-challenge."+captureDomain, dns.TypeTXT)
	if acmeAns.Rcode != dns.RcodeSuccess || len(acmeAns.Answer) != 1 || acmeAns.Answer[0].(*dns.TXT).Txt[0] != "acme-token-xyz" {
		t.Fatalf("ACME TXT challenge was not preserved: %v", acmeAns)
	}
	anyAns := queryDNS("multi."+created.DNSHost, dns.TypeANY)
	if len(anyAns.Answer) != 1 || anyAns.Answer[0].Header().Rrtype != dns.TypeHINFO {
		t.Fatalf("expected RFC 8482 HINFO for ANY query even with active rules, got %v", anyAns)
	}

	// 9. REST parity: POST, GET, DELETE /v1/inboxes/{id}/dns-rules.
	restPayload := `{"match":{"label":"rest-txt"},"response":{"type":"TXT","values":["from-rest"],"ttl_seconds":30}}`
	postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, mcpHTTP.URL+"/v1/inboxes/"+created.InboxID+"/dns-rules", bytes.NewBufferString(restPayload))
	postReq.Header.Set("Authorization", "Bearer "+created.SecretToken)
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil || postResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /dns-rules failed: err=%v resp=%v", err, postResp)
	}
	var restCreated api.SetDNSRuleOutput
	_ = json.NewDecoder(postResp.Body).Decode(&restCreated)
	_ = postResp.Body.Close()

	restTXTAns := queryDNS("rest-txt."+created.DNSHost, dns.TypeTXT)
	if len(restTXTAns.Answer) != 1 || restTXTAns.Answer[0].(*dns.TXT).Txt[0] != "from-rest" {
		t.Fatalf("REST DNS rule did not take effect: %v", restTXTAns)
	}

	getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, mcpHTTP.URL+"/v1/inboxes/"+created.InboxID+"/dns-rules", nil)
	getReq.Header.Set("Authorization", "Bearer "+created.SecretToken)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /dns-rules failed: err=%v resp=%v", err, getResp)
	}
	var listed api.ListDNSRulesOutput
	_ = json.NewDecoder(getResp.Body).Decode(&listed)
	_ = getResp.Body.Close()
	if len(listed.Rules) < 7 {
		t.Fatalf("expected >=7 active DNS rules, got %d", len(listed.Rules))
	}

	delReq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, mcpHTTP.URL+"/v1/inboxes/"+created.InboxID+"/dns-rules/"+restCreated.Rule.ID, nil)
	delReq.Header.Set("Authorization", "Bearer "+created.SecretToken)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /dns-rules failed: err=%v resp=%v", err, delResp)
	}
	_ = delResp.Body.Close()

	afterDelTXT := queryDNS("rest-txt."+created.DNSHost, dns.TypeTXT)
	if len(afterDelTXT.Answer) != 1 || afterDelTXT.Answer[0].(*dns.TXT).Txt[0] != "ok" {
		t.Fatalf("expected default TXT 'ok' after deleting DNS rule, got %v", afterDelTXT)
	}

	// 10. Verify structured audit logs for set, rejected, deleted, and capture with matched_rule.
	logText := auditLogs.String()
	for _, want := range []string{
		`"event_type":"audit.dns_rule_rejected"`,
		`"event_type":"audit.dns_rule_set"`,
		`"event_type":"audit.dns_rule_deleted"`,
		`"event_type":"audit.capture_dns"`,
		`"matched_rule":"` + nxRule.Rule.ID + `"`,
	} {
		if !strings.Contains(logText, want) {
			t.Fatalf("expected audit log to contain %s", want)
		}
	}
	if strings.Contains(logText, created.SecretToken) {
		t.Fatalf("audit logs must never contain inbox secret_token")
	}
}

func TestSetDNSRule_AuthenticatedTierRebindingAndMaxHits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(&syncBuffer{}, &slog.HandlerOptions{Level: slog.LevelInfo}))
	pol := policy.AnonymousPolicy()
	pol.Name = "authenticated"
	pol.AllowPrivateDNSAnswers = true
	pol.AllowDNSRebinding = true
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
		HTTPSAddr:            "127.0.0.1:0",
		DNSAddr:              "127.0.0.1:0",
		HealthAddr:           "off",
		TLSMode:              "selfsigned",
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

	client := mcp.NewClient(&mcp.Implementation{Name: "auth-dns-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{"label": "rebind-test"}, &created)

	// 1. Alternating rebinding sequence: public IP -> IMDS IP -> public IP.
	var rebindRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match": map[string]any{"label": "rebind", "qtype": "A"},
		"response": map[string]any{
			"ttl_seconds": 1,
			"sequence": [][]map[string]any{
				{{"type": "A", "value": "93.184.216.34"}},
				{{"type": "A", "value": "169.254.169.254"}},
			},
		},
	}, &rebindRule)

	dnsClient := new(dns.Client)
	queryA := func(label string) string {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(label+"."+created.DNSHost), dns.TypeA)
		ans, _, err := dnsClient.Exchange(m, capSrv.DNSAddr())
		if err != nil || len(ans.Answer) != 1 {
			t.Fatalf("DNS A query(%s) failed: err=%v ans=%v", label, err, ans)
		}
		return ans.Answer[0].(*dns.A).A.String()
	}

	// Non-matching TXT query must NOT burn a hit on the A rebinding rule.
	txtMsg := new(dns.Msg)
	txtMsg.SetQuestion(dns.Fqdn("rebind."+created.DNSHost), dns.TypeTXT)
	if _, _, err := dnsClient.Exchange(txtMsg, capSrv.DNSAddr()); err != nil {
		t.Fatalf("TXT query failed: %v", err)
	}

	if got := queryA("rebind"); got != "93.184.216.34" {
		t.Fatalf("hit 1 = %s, want 93.184.216.34", got)
	}
	if got := queryA("rebind"); got != "169.254.169.254" {
		t.Fatalf("hit 2 = %s, want 169.254.169.254", got)
	}
	if got := queryA("rebind"); got != "93.184.216.34" {
		t.Fatalf("hit 3 = %s, want 93.184.216.34", got)
	}

	// 2. max_hits=1 rule returning private IP, then falling back to CaptureEdge default IP.
	var oneshotRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match": map[string]any{"label": "oneshot"},
		"response": map[string]any{
			"type":        "A",
			"values":      []string{"10.0.0.42"},
			"ttl_seconds": 1,
			"max_hits":    1,
		},
	}, &oneshotRule)

	if got := queryA("oneshot"); got != "10.0.0.42" {
		t.Fatalf("oneshot hit 1 = %s, want 10.0.0.42", got)
	}
	if got := queryA("oneshot"); got != "127.0.0.1" {
		t.Fatalf("oneshot hit 2 = %s, want fallback 127.0.0.1", got)
	}
}
