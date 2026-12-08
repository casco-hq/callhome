package api_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/casco-hq/callhome/internal/api"
	"github.com/casco-hq/callhome/internal/capture"
	"github.com/casco-hq/callhome/internal/config"
	"github.com/casco-hq/callhome/internal/enrich"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

func TestPathFallback_WaitAndListMatchPathPrefix(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	defer func() { _ = rdb.Close() }()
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
		HTTPAddr:             "127.0.0.1:0",
		HTTPSAddr:            "off",
		DNSAddr:              "off",
		HealthAddr:           "off",
		TLSMode:              "off",
	}, st, enr, pol, logger)
	if err := capSrv.Start(ctx); err != nil {
		t.Fatalf("capSrv.Start: %v", err)
	}
	defer func() { _ = capSrv.Shutdown(context.Background()) }()

	svc := api.NewService(st, pol, captureDomain, logger)
	bridge := api.NewMCPBridge(svc, logger)
	defer bridge.Close()
	mcpHTTP := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	defer mcpHTTP.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "path-fallback-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpHTTP.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{}, &created)

	var probe api.MintProbeOutput
	callToolJSON(t, ctx, session, "mint_probe", map[string]any{
		"label": "t1",
		"note":  "path fallback test",
	}, &probe)
	wantPathURL := fmt.Sprintf("https://%s/i/%s/t1/", captureDomain, created.InboxID)
	if probe.PathURL != wantPathURL {
		t.Fatalf("mint_probe path_url = %q, want %q", probe.PathURL, wantPathURL)
	}

	var ruleOut api.SetResponseRuleOutput
	callToolJSON(t, ctx, session, "set_response_rule", map[string]any{
		"match":    map[string]any{"label": "t1", "path_prefix": "/viapath"},
		"response": map[string]any{"status": 202, "body": "ok-via-path"},
	}, &ruleOut)

	// Start wait_for_callback filtering on the logical path_prefix ("/viapath").
	type toolCallResult struct {
		res *mcp.CallToolResult
		err error
	}
	waitCh := make(chan toolCallResult, 1)
	go func() {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "wait_for_callback",
			Arguments: map[string]any{
				"match":      map[string]any{"label": "t1", "path_prefix": "/viapath"},
				"timeout_ms": 5000,
			},
		})
		waitCh <- toolCallResult{res: res, err: err}
	}()
	time.Sleep(100 * time.Millisecond)

	rawPath := fmt.Sprintf("/i/%s/t1/viapath", created.InboxID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+capSrv.HTTPAddr()+rawPath, strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = captureDomain
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP path-fallback request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("path-fallback status = %d, want 202", resp.StatusCode)
	}

	waitRes := <-waitCh
	var waited api.WaitForCallbackOutput
	decodeToolResult(t, "wait_for_callback", waitRes.res, waitRes.err, &waited)
	if waited.TimedOut || !waited.Matched || len(waited.Interactions) != 1 {
		t.Fatalf("wait_for_callback(path_prefix=/viapath) failed on path-fallback hit: %+v", waited)
	}
	got := waited.Interactions[0]
	if got.Label != "t1" {
		t.Fatalf("label = %q, want t1", got.Label)
	}
	if got.HTTP == nil || got.HTTP.Path != rawPath || got.HTTP.EffectivePath != "/viapath" {
		t.Fatalf("unexpected HTTP summary: %+v", got.HTTP)
	}

	// Verify list_interactions matches both logical path_prefix and raw wire path_prefix.
	for _, prefix := range []string{"/viapath", rawPath} {
		var listed api.ListInteractionsOutput
		callToolJSON(t, ctx, session, "list_interactions", map[string]any{
			"filter": map[string]any{"path_prefix": prefix},
		}, &listed)
		if len(listed.Interactions) != 1 || listed.Interactions[0].ID != got.ID {
			t.Fatalf("list_interactions(path_prefix=%q) = %+v, want 1 match (%s)", prefix, listed.Interactions, got.ID)
		}
	}

	// Also verify subdomain underscore-path labeling (/<inbox>.domain/_/t2/hook) matches path_prefix="/hook".
	waitCh2 := make(chan toolCallResult, 1)
	go func() {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "wait_for_callback",
			Arguments: map[string]any{
				"match":      map[string]any{"label": "t2", "path_prefix": "/hook"},
				"timeout_ms": 5000,
			},
		})
		waitCh2 <- toolCallResult{res: res, err: err}
	}()
	time.Sleep(100 * time.Millisecond)

	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+capSrv.HTTPAddr()+"/_/t2/hook", nil)
	if err != nil {
		t.Fatalf("NewRequest underscore: %v", err)
	}
	req2.Host = created.InboxID + "." + captureDomain
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("HTTP underscore-path request failed: %v", err)
	}
	_ = resp2.Body.Close()

	waitRes2 := <-waitCh2
	var waited2 api.WaitForCallbackOutput
	decodeToolResult(t, "wait_for_callback", waitRes2.res, waitRes2.err, &waited2)
	if waited2.TimedOut || !waited2.Matched || len(waited2.Interactions) != 1 {
		t.Fatalf("wait_for_callback(path_prefix=/hook) failed on /_/t2/hook hit: %+v", waited2)
	}
	got2 := waited2.Interactions[0]
	if got2.HTTP == nil || got2.HTTP.Path != "/_/t2/hook" || got2.HTTP.EffectivePath != "/hook" {
		t.Fatalf("unexpected underscore-path HTTP summary: %+v", got2.HTTP)
	}
}

func TestSkillDocs_PathFallbackMatchesCode(t *testing.T) {
	rootSkill, err := os.ReadFile(filepath.Join("..", "..", "SKILL.md"))
	if err != nil {
		t.Fatalf("read SKILL.md: %v", err)
	}
	siteSkill, err := os.ReadFile(filepath.Join("..", "..", "site", "skill.md"))
	if err != nil {
		t.Fatalf("read site/skill.md: %v", err)
	}
	if string(rootSkill) != string(siteSkill) {
		t.Fatalf("SKILL.md and site/skill.md have drifted out of sync")
	}
	doc := string(rootSkill)
	if strings.Contains(doc, "/__p/") {
		t.Fatalf("SKILL.md still references unsupported /__p/ path fallback")
	}
	if !strings.Contains(doc, "https://cbrecv.net/i/<inbox_id>/<label>/<path>") {
		t.Fatalf("SKILL.md missing canonical /i/<inbox_id>/<label>/<path> path fallback")
	}
}
