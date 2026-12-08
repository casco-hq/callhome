package api_test

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/miekg/dns"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/casco-hq/callhome/internal/api"
	"github.com/casco-hq/callhome/internal/audit"
	"github.com/casco-hq/callhome/internal/capture"
	"github.com/casco-hq/callhome/internal/config"
	"github.com/casco-hq/callhome/internal/enrich"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

func TestAuditLogMode_MetadataAndOff(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode audit.Mode
	}{
		{name: "metadata", mode: audit.ModeMetadata},
		{name: "off", mode: audit.ModeOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			mr := miniredis.RunT(t)
			rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
			t.Cleanup(func() { _ = rdb.Close() })
			st := store.NewValkeyStore(rdb)

			logs := &syncBuffer{}
			base := slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo})
			logger := slog.New(audit.WrapHandler(base, tc.mode))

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

			client := mcp.NewClient(&mcp.Implementation{Name: "audit-mode-test", Version: "1.0.0"}, nil)
			session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL}, nil)
			if err != nil {
				t.Fatalf("MCP Connect: %v", err)
			}
			t.Cleanup(func() { _ = session.Close() })

			var created api.CreateInboxOutput
			callToolJSON(t, ctx, session, "create_inbox", map[string]any{"label": "audit-check"}, &created)

			var probe api.MintProbeOutput
			callToolJSON(t, ctx, session, "mint_probe", map[string]any{"label": "hook", "note": "sensitive-probe-note"}, &probe)

			var dnsRule api.SetDNSRuleOutput
			callToolJSON(t, ctx, session, "set_dns_rule", map[string]any{
				"match":    map[string]any{"label": "verify"},
				"response": map[string]any{"type": "TXT", "values": []string{"secret-verification-token"}},
			}, &dnsRule)

			httpClient := &http.Client{
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						var d net.Dialer
						return d.DialContext(ctx, network, capSrv.HTTPAddr())
					},
				},
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
				"http://hook--"+created.InboxID+"."+captureDomain+"/cb?token=secret-query-val",
				strings.NewReader(`{"secret":"top-secret-body"}`))
			req.Header.Set("Authorization", "Bearer super-secret-header")
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("HTTP callback failed: %v", err)
			}
			_ = resp.Body.Close()

			dnsClient := new(dns.Client)
			q := new(dns.Msg)
			q.SetQuestion("verify."+created.DNSHost+".", dns.TypeTXT)
			if _, _, err := dnsClient.Exchange(q, capSrv.DNSAddr()); err != nil {
				t.Fatalf("DNS query failed: %v", err)
			}

			var waitOut api.WaitForCallbackOutput
			callToolJSON(t, ctx, session, "wait_for_callback", map[string]any{
				"match":      map[string]any{"protocol": "dns", "label": "verify"},
				"timeout_ms": 3000,
			}, &waitOut)
			if !waitOut.Matched {
				t.Fatalf("expected DNS interaction to be captured")
			}

			logText := logs.String()
			// Operational logs always remain present.
			if !strings.Contains(logText, `"http capture listener started"`) {
				t.Fatalf("expected operational log in %s mode:\n%s", tc.mode, logText)
			}

			switch tc.mode {
			case audit.ModeMetadata:
				for _, want := range []string{
					`"event_type":"audit.inbox_created"`,
					`"event_type":"audit.capture_http"`,
					`"event_type":"audit.capture_dns"`,
					`"event_type":"audit.dns_rule_set"`,
					`"body_sha256":`,
					`"matched_rule":"` + dnsRule.Rule.ID + `"`,
				} {
					if !strings.Contains(logText, want) {
						t.Fatalf("metadata mode missing %s:\n%s", want, logText)
					}
				}
				for _, leaked := range []string{
					"super-secret-header",
					"secret-query-val",
					"top-secret-body",
					"sensitive-probe-note",
					"secret-verification-token",
					`"body_base64":`,
					`"raw_dns_query":`,
				} {
					if strings.Contains(logText, leaked) {
						t.Fatalf("metadata mode leaked payload %q:\n%s", leaked, logText)
					}
				}
			case audit.ModeOff:
				if strings.Contains(logText, `"audit":true`) || strings.Contains(logText, `"audit_event"`) {
					t.Fatalf("off mode emitted audit log:\n%s", logText)
				}
			}
		})
	}
}
