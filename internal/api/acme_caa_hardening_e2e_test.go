package api_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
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

func TestACMEAndCAAHardening(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	pol := policy.AnonymousPolicy()
	captureDomain := "cbrecv.localtest"

	caaRecords, err := config.ParseCAARecords(
		`0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/99999; validationmethods=dns-01"|` +
			`0 issuewild "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/99999; validationmethods=dns-01"`,
	)
	if err != nil {
		t.Fatalf("ParseCAARecords: %v", err)
	}

	enr, err := enrich.New("")
	if err != nil {
		t.Fatalf("enrich.New: %v", err)
	}
	capSrv := capture.NewServer(config.Config{
		CaptureDomains:       []string{captureDomain},
		DefaultCaptureDomain: captureDomain,
		CapturePublicIPs:     []string{"127.0.0.1"},
		DNSCAA:               caaRecords,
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

	client := mcp.NewClient(&mcp.Implementation{Name: "acme-hardening-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{"label": "acme-check"}, &created)

	// 1. Direct _acme-challenge DNS labels must be rejected by set_dns_rule.
	for _, lbl := range []string{"_acme-challenge", "_acme-challenge.sub"} {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "set_dns_rule",
			Arguments: map[string]any{
				"match":    map[string]any{"label": lbl},
				"response": map[string]any{"type": "TXT", "values": []string{"attacker-acme-token"}},
			},
		})
		if err != nil || !res.IsError {
			t.Fatalf("expected set_dns_rule label=%q to be rejected, err=%v res=%+v", lbl, err, res)
		}
	}

	// 2. Even an inbox-wide TXT rule and CNAME rule must NOT answer _acme-challenge.<inbox> or CAA queries.
	var wideTXT api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"qtype": "TXT"},
		"response": map[string]any{"type": "TXT", "values": []string{"wide-txt-value"}},
	}, &wideTXT)

	var cnameRule api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "alias"},
		"response": map[string]any{"type": "CNAME", "values": []string{"attacker.example.com"}},
	}, &cnameRule)

	dnsClient := new(dns.Client)
	query := func(qname string, qtype uint16) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(qname), qtype)
		ans, _, err := dnsClient.Exchange(m, capSrv.DNSAddr())
		if err != nil {
			t.Fatalf("DNS exchange(%s %s): %v", qname, dns.TypeToString[qtype], err)
		}
		return ans
	}

	// _acme-challenge.<inbox> must return NODATA (empty answer + SOA), never wide-txt-value or "ok".
	acmeSub := query("_acme-challenge."+created.DNSHost, dns.TypeTXT)
	if acmeSub.Rcode != dns.RcodeSuccess || len(acmeSub.Answer) != 0 || len(acmeSub.Ns) == 0 {
		t.Fatalf("expected NODATA for _acme-challenge.%s, got %v", created.DNSHost, acmeSub)
	}
	// Normal inbox TXT still receives wide-txt-value.
	normalTXT := query("ok."+created.DNSHost, dns.TypeTXT)
	if len(normalTXT.Answer) != 1 || normalTXT.Answer[0].(*dns.TXT).Txt[0] != "wide-txt-value" {
		t.Fatalf("expected wide-txt-value on normal label, got %v", normalTXT)
	}

	// Zone apex serves configured CAA records; subdomains return NODATA (even when a CNAME rule exists).
	apexCAA := query(captureDomain, dns.TypeCAA)
	if apexCAA.Rcode != dns.RcodeSuccess || len(apexCAA.Answer) != 2 {
		t.Fatalf("expected 2 apex CAA records, got %v", apexCAA)
	}
	if apexCAA.Answer[0].(*dns.CAA).Tag != "issue" || apexCAA.Answer[1].(*dns.CAA).Tag != "issuewild" {
		t.Fatalf("unexpected apex CAA records: %v", apexCAA.Answer)
	}
	subCAA := query("alias."+created.DNSHost, dns.TypeCAA)
	if subCAA.Rcode != dns.RcodeSuccess || len(subCAA.Answer) != 0 || len(subCAA.Ns) == 0 {
		t.Fatalf("expected NODATA for subdomain CAA even with CNAME rule, got %v", subCAA)
	}

	// 3. Direct /.well-known/acme-challenge/ HTTP rule must be rejected, and inbox-wide HTTP rules must not answer it.
	badHTTP, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "set_response_rule",
		Arguments: map[string]any{
			"match":    map[string]any{"path_prefix": "/.well-known/acme-challenge/"},
			"response": map[string]any{"status": 200, "body": "attacker-http01-token"},
		},
	})
	if err != nil || !badHTTP.IsError {
		t.Fatalf("expected /.well-known/acme-challenge/ rule to be rejected, err=%v res=%+v", err, badHTTP)
	}

	var wideHTTP api.SetResponseRuleOutput
	callToolJSON(t, ctx, session, "set_response_rule", map[string]any{
		"match":    map[string]any{"path_prefix": "/"},
		"response": map[string]any{"status": 200, "body": "wide-http-body", "headers": map[string]any{"Refresh": "0; url=http://169.254.169.254/"}},
	}, &wideHTTP)

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, capSrv.HTTPAddr())
			},
		},
	}

	// HTTP-01 challenge path returns 404 with empty body despite inbox-wide 200 rule.
	acmeResp, err := httpClient.Get("http://" + created.DNSHost + "/.well-known/acme-challenge/token-abc")
	if err != nil {
		t.Fatalf("GET /.well-known/acme-challenge/: %v", err)
	}
	acmeBody, _ := io.ReadAll(acmeResp.Body)
	_ = acmeResp.Body.Close()
	if acmeResp.StatusCode != http.StatusNotFound || len(acmeBody) != 0 {
		t.Fatalf("expected 404 empty body for ACME HTTP-01 path, got status=%d body=%q", acmeResp.StatusCode, string(acmeBody))
	}

	// Normal path still gets the wide HTTP rule, with Refresh stripped.
	normalResp, err := httpClient.Get("http://" + created.DNSHost + "/hello")
	if err != nil {
		t.Fatalf("GET /hello: %v", err)
	}
	normalBody, _ := io.ReadAll(normalResp.Body)
	_ = normalResp.Body.Close()
	if normalResp.StatusCode != http.StatusOK || string(normalBody) != "wide-http-body" || normalResp.Header.Get("Refresh") != "" {
		t.Fatalf("unexpected normal response: status=%d body=%q refresh=%q", normalResp.StatusCode, string(normalBody), normalResp.Header.Get("Refresh"))
	}
}

func TestInternalPolicy_InboxACMEAndCAAAndCaptureDomain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	pol := policy.AnonymousPolicy()
	pol.Name = "internal"
	pol.AllowInboxACMEChallenge = true
	pol.AllowInboxCAA = true

	primaryDomain := "cbrecv.localtest"
	secondaryDomain := "customdns.localtest"
	caaRecords, err := config.ParseCAARecords(`0 issue "letsencrypt.org; validationmethods=dns-01"`)
	if err != nil {
		t.Fatalf("ParseCAARecords: %v", err)
	}

	enr, err := enrich.New("")
	if err != nil {
		t.Fatalf("enrich.New: %v", err)
	}
	capSrv := capture.NewServer(config.Config{
		CaptureDomains:       []string{primaryDomain, secondaryDomain},
		DefaultCaptureDomain: primaryDomain,
		CapturePublicIPs:     []string{"127.0.0.1"},
		DNSCAA:               caaRecords,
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

	svc := api.NewService(st, pol, primaryDomain, logger, api.WithCaptureDomains([]string{primaryDomain, secondaryDomain}))
	bridge := api.NewMCPBridge(svc, logger)
	t.Cleanup(bridge.Close)
	mcpHTTP := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	t.Cleanup(mcpHTTP.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "internal-dns-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	// Reject unknown capture domain.
	badDomRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "create_inbox",
		Arguments: map[string]any{"domain": "unconfigured.example"},
	})
	if err != nil || !badDomRes.IsError {
		t.Fatalf("expected unknown domain to be rejected, err=%v res=%+v", err, badDomRes)
	}

	// Select secondary capture domain on create_inbox.
	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{
		"label":  "custom-domain-flow",
		"domain": secondaryDomain,
	}, &created)
	if created.DNSHost != created.InboxID+"."+secondaryDomain {
		t.Fatalf("expected dns_host on secondary domain, got %q", created.DNSHost)
	}

	// Configure SaaS custom-domain records: _acme-challenge TXT, _cf-custom-hostname TXT, CNAME, and CAA.
	var acmeOut api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "_acme-challenge.docs"},
		"response": map[string]any{"type": "TXT", "values": []string{"le-dcv-token-123"}, "ttl_seconds": 5},
	}, &acmeOut)

	var cfOut api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "_cf-custom-hostname.docs"},
		"response": map[string]any{"type": "TXT", "values": []string{"cf-owner-uuid-456"}, "ttl_seconds": 5},
	}, &cfOut)

	var cnameOut api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "docs"},
		"response": map[string]any{"type": "CNAME", "values": []string{"cname.saas-provider.example"}, "ttl_seconds": 5},
	}, &cnameOut)

	var caaOut api.SetDNSRuleOutput
	callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
		"match":    map[string]any{"label": "caa-only", "qtype": "CAA"},
		"response": map[string]any{"type": "CAA", "values": []string{`0 issue "letsencrypt.org"`, `0 issue ";"`}, "ttl_seconds": 30},
	}, &caaOut)

	// Also seed real zone-apex ACME TXT to prove inbox rules cannot hijack zone-apex validation.
	if err := st.AddACMETXT(ctx, "_acme-challenge."+secondaryDomain, "real-apex-acme-token", time.Minute); err != nil {
		t.Fatalf("AddACMETXT: %v", err)
	}

	dnsClient := new(dns.Client)
	query := func(qname string, qtype uint16) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(qname), qtype)
		ans, _, err := dnsClient.Exchange(m, capSrv.DNSAddr())
		if err != nil {
			t.Fatalf("DNS exchange(%s %s): %v", qname, dns.TypeToString[qtype], err)
		}
		return ans
	}

	// 1. Inbox-scoped _acme-challenge.docs returns configured TXT token.
	inboxACME := query("_acme-challenge.docs."+created.DNSHost, dns.TypeTXT)
	if len(inboxACME.Answer) != 1 || inboxACME.Answer[0].(*dns.TXT).Txt[0] != "le-dcv-token-123" {
		t.Fatalf("expected le-dcv-token-123 for inbox _acme-challenge.docs, got %v", inboxACME)
	}
	// 2. Unmatched inbox _acme-challenge returns NODATA (never default "ok").
	unmatchedACME := query("_acme-challenge.other."+created.DNSHost, dns.TypeTXT)
	if unmatchedACME.Rcode != dns.RcodeSuccess || len(unmatchedACME.Answer) != 0 || len(unmatchedACME.Ns) == 0 {
		t.Fatalf("expected NODATA for unmatched _acme-challenge, got %v", unmatchedACME)
	}
	// 3. Zone-apex _acme-challenge still serves real ACME TXT.
	apexACME := query("_acme-challenge."+secondaryDomain, dns.TypeTXT)
	if len(apexACME.Answer) != 1 || apexACME.Answer[0].(*dns.TXT).Txt[0] != "real-apex-acme-token" {
		t.Fatalf("zone-apex ACME TXT was not preserved: %v", apexACME)
	}
	// 4. _cf-custom-hostname TXT and docs CNAME both resolve.
	cfAns := query("_cf-custom-hostname.docs."+created.DNSHost, dns.TypeTXT)
	if len(cfAns.Answer) != 1 || cfAns.Answer[0].(*dns.TXT).Txt[0] != "cf-owner-uuid-456" {
		t.Fatalf("expected cf-owner-uuid-456, got %v", cfAns)
	}
	cnameAns := query("docs."+created.DNSHost, dns.TypeA)
	if len(cnameAns.Answer) != 1 || cnameAns.Answer[0].(*dns.CNAME).Target != "cname.saas-provider.example." {
		t.Fatalf("expected CNAME cname.saas-provider.example., got %v", cnameAns)
	}
	// 5. Inbox CAA returns configured CAA records while zone-apex CAA remains untouched.
	subCAA := query("caa-only."+created.DNSHost, dns.TypeCAA)
	if len(subCAA.Answer) != 2 || subCAA.Answer[0].(*dns.CAA).Value != "letsencrypt.org" || subCAA.Answer[1].(*dns.CAA).Value != ";" {
		t.Fatalf("unexpected inbox CAA answers: %v", subCAA)
	}
	apexCAA := query(secondaryDomain, dns.TypeCAA)
	if len(apexCAA.Answer) != 1 || apexCAA.Answer[0].(*dns.CAA).Value != "letsencrypt.org; validationmethods=dns-01" {
		t.Fatalf("zone-apex CAA was not preserved: %v", apexCAA)
	}
}
