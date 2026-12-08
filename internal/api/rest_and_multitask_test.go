package api_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/casco-hq/callhome/internal/api"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

func TestMultiTaskMCP_CookieLessRoundRobin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	defer func() { _ = rdb.Close() }()
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	pol := policy.AnonymousPolicy()

	// Spin up two completely independent control-plane tasks sharing only Valkey.
	svcA := api.NewService(st, pol, "cbrecv.localtest", logger)
	bridgeA := api.NewMCPBridge(svcA, logger)
	defer bridgeA.Close()
	taskA := httptest.NewServer(api.NewHTTPHandler(svcA, st, bridgeA, false, 1, logger))
	defer taskA.Close()

	svcB := api.NewService(st, pol, "cbrecv.localtest", logger)
	bridgeB := api.NewMCPBridge(svcB, logger)
	defer bridgeB.Close()
	taskB := httptest.NewServer(api.NewHTTPHandler(svcB, st, bridgeB, false, 1, logger))
	defer taskB.Close()

	urlA, _ := url.Parse(taskA.URL)
	urlB, _ := url.Parse(taskB.URL)
	proxyA := httputil.NewSingleHostReverseProxy(urlA)
	proxyB := httputil.NewSingleHostReverseProxy(urlB)

	var hitsA, hitsB atomic.Int64
	var counter atomic.Int64
	lb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Strip any cookies to prove zero reliance on ALB cookie stickiness.
		r.Header.Del("Cookie")
		if counter.Add(1)%2 == 1 {
			hitsA.Add(1)
			proxyA.ServeHTTP(w, r)
			return
		}
		hitsB.Add(1)
		proxyB.ServeHTTP(w, r)
	}))
	defer lb.Close()

	// Cookie-less HTTP client (Jar == nil).
	client := mcp.NewClient(&mcp.Implementation{Name: "cookie-less-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   lb.URL + "/mcp",
		HTTPClient: &http.Client{Jar: nil},
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect across round-robin tasks: %v", err)
	}
	defer func() { _ = session.Close() }()

	var created api.CreateInboxOutput
	callToolJSON(t, ctx, session, "create_inbox", map[string]any{"label": "multi-task"}, &created)

	// Repeated calls omit inbox_id and secret_token, hitting both tasks alternately without cookies.
	var probe1, probe2 api.MintProbeOutput
	callToolJSON(t, ctx, session, "mint_probe", map[string]any{"label": "probe-one"}, &probe1)
	callToolJSON(t, ctx, session, "mint_probe", map[string]any{"label": "probe-two"}, &probe2)
	if probe1.InboxID != created.InboxID || probe2.InboxID != created.InboxID {
		t.Fatalf("expected session-bound inbox %s across tasks, got %s and %s", created.InboxID, probe1.InboxID, probe2.InboxID)
	}

	summaryURI := "callback://inboxes/" + created.InboxID + "/summary"
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: summaryURI}); err != nil {
		t.Fatalf("Subscribe across tasks failed: %v", err)
	}
	if err := session.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: summaryURI}); err != nil {
		t.Fatalf("Unsubscribe across tasks failed: %v", err)
	}

	var delOut api.DeleteInboxOutput
	callToolJSON(t, ctx, session, "delete_inbox", map[string]any{}, &delOut)
	if !delOut.Deleted {
		t.Fatalf("expected deleted=true across tasks")
	}

	if hitsA.Load() < 2 || hitsB.Load() < 2 {
		t.Fatalf("expected traffic across both tasks, got taskA=%d taskB=%d", hitsA.Load(), hitsB.Load())
	}
}

func TestRESTValidationAndStreamLimits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	defer func() { _ = rdb.Close() }()
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	pol := policy.AnonymousPolicy()
	pol.MaxConcurrentStreamsPerInbox = 1
	pol.MaxConcurrentStreamsPerIP = 2
	pol.MaxStreamDuration = 350 * time.Millisecond

	svc := api.NewService(st, pol, "cbrecv.localtest", logger)
	bridge := api.NewMCPBridge(svc, logger)
	defer bridge.Close()
	srv := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	defer srv.Close()

	// 1. Chunked request (ContentLength == -1) must still decode JSON body.
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte(`{"label":"chunked","redact_sensitive_headers":true}`))
		_ = pw.Close()
	}()
	chunkedReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/inboxes", pr)
	chunkedReq.ContentLength = -1
	chunkedResp, err := http.DefaultClient.Do(chunkedReq)
	if err != nil || chunkedResp.StatusCode != http.StatusCreated {
		t.Fatalf("chunked POST /v1/inboxes failed: err=%v resp=%v", err, chunkedResp)
	}
	var created api.CreateInboxOutput
	_ = json.NewDecoder(chunkedResp.Body).Decode(&created)
	_ = chunkedResp.Body.Close()

	meta, err := st.GetInbox(ctx, created.InboxID)
	if err != nil || !meta.RedactSensitiveHeaders || meta.Label != "chunked" {
		t.Fatalf("chunked body was not decoded: err=%v meta=%+v", err, meta)
	}

	// 2. Trailing JSON garbage must be rejected with 400.
	trailReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/inboxes", strings.NewReader(`{"label":"a"}{"label":"b"}`))
	trailResp, err := http.DefaultClient.Do(trailReq)
	if err != nil || trailResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON, got err=%v resp=%v", err, trailResp)
	}
	_ = trailResp.Body.Close()

	// 3. Oversized body (>128 KB) must return 413 Request Entity Too Large.
	bigBody := bytes.Repeat([]byte("a"), 130*1024)
	bigReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/inboxes", bytes.NewReader(append([]byte(`{"label":"`), append(bigBody, []byte(`"}`)...)...)))
	bigResp, err := http.DefaultClient.Do(bigReq)
	if err != nil || bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized JSON body, got err=%v resp=%v", err, bigResp)
	}
	_ = bigResp.Body.Close()

	// 4. Invalid query parameters must return 400 instead of silently falling back.
	for _, path := range []string{
		"/v1/inboxes/" + created.InboxID + "/interactions?after_seq=abc",
		"/v1/inboxes/" + created.InboxID + "/interactions?after_seq=99999999999999999999",
		"/v1/inboxes/" + created.InboxID + "/interactions?limit=-5",
		"/v1/inboxes/" + created.InboxID + "/interactions?exclude_noise=maybe",
		"/v1/inboxes/" + created.InboxID + "/interactions/int_1?body_offset=-1",
		"/v1/inboxes/" + created.InboxID + "/interactions/int_1?include_raw_wire=nope",
	} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+created.SecretToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got err=%v resp=%v", path, err, resp)
		}
		_ = resp.Body.Close()
	}

	// 5. Concurrent SSE stream limit (MaxConcurrentStreamsPerInbox=1) + max stream duration.
	streamReq1, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/inboxes/"+created.InboxID+"/stream", nil)
	streamReq1.Header.Set("Authorization", "Bearer "+created.SecretToken)
	streamResp1, err := http.DefaultClient.Do(streamReq1)
	if err != nil || streamResp1.StatusCode != http.StatusOK {
		t.Fatalf("first SSE stream failed: err=%v resp=%v", err, streamResp1)
	}
	reader1 := bufio.NewReader(streamResp1.Body)
	line, err := reader1.ReadString('\n')
	if err != nil || !strings.Contains(line, ": connected") {
		t.Fatalf("expected SSE connected comment, got line=%q err=%v", line, err)
	}

	// Second concurrent stream on same inbox must be rejected with 429.
	streamReq2, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/inboxes/"+created.InboxID+"/stream", nil)
	streamReq2.Header.Set("Authorization", "Bearer "+created.SecretToken)
	streamResp2, err := http.DefaultClient.Do(streamReq2)
	if err != nil || streamResp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for second concurrent SSE stream, got err=%v resp=%v", err, streamResp2)
	}
	_ = streamResp2.Body.Close()

	// Wait for streamResp1 to end automatically at MaxStreamDuration (350ms).
	rest, err := io.ReadAll(reader1)
	_ = streamResp1.Body.Close()
	if err != nil || !strings.Contains(string(rest), "max stream duration reached") {
		t.Fatalf("expected SSE stream to terminate at MaxStreamDuration, got err=%v body=%q", err, string(rest))
	}

	// Once closed, a new stream can immediately acquire the released slot.
	streamReq3, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/inboxes/"+created.InboxID+"/stream", nil)
	streamReq3.Header.Set("Authorization", "Bearer "+created.SecretToken)
	streamResp3, err := http.DefaultClient.Do(streamReq3)
	if err != nil || streamResp3.StatusCode != http.StatusOK {
		t.Fatalf("expected SSE slot to be released after close, got err=%v resp=%v", err, streamResp3)
	}
	_ = streamResp3.Body.Close()
}

func TestRootMCPEndpointAndHostRouting(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	svc := api.NewService(st, policy.AnonymousPolicy(), "cbrecv.localtest", logger)
	bridge := api.NewMCPBridge(svc, logger)
	t.Cleanup(bridge.Close)

	srv := httptest.NewServer(api.NewHTTPHandler(
		svc,
		st,
		bridge,
		false,
		1,
		logger,
		api.WithHostRouting("mcp.callhome.dev", "https://callhome.dev"),
	))
	t.Cleanup(srv.Close)

	// 1. Streamable HTTP MCP connects directly at "/" (without "/mcp").
	client := mcp.NewClient(&mcp.Implementation{Name: "root-mcp-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, nil)
	if err != nil {
		t.Fatalf("MCP connect at root / failed: %v", err)
	}
	defer func() { _ = session.Close() }()

	tools, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil || len(tools.Tools) != 9 {
		t.Fatalf("expected 9 MCP tools at root /, got count=%d err=%v", len(tools.Tools), err)
	}

	// 2. Browser GET / on mcp.callhome.dev redirects 301 to https://callhome.dev/.
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	mcpBrowserReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/", nil)
	mcpBrowserReq.Host = "mcp.callhome.dev"
	mcpBrowserReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	mcpBrowserResp, err := noRedirect.Do(mcpBrowserReq)
	if err != nil {
		t.Fatalf("browser GET on mcp host: %v", err)
	}
	_ = mcpBrowserResp.Body.Close()
	if mcpBrowserResp.StatusCode != http.StatusMovedPermanently || mcpBrowserResp.Header.Get("Location") != "https://callhome.dev/" {
		t.Fatalf("expected 301 -> https://callhome.dev/, got %d %q", mcpBrowserResp.StatusCode, mcpBrowserResp.Header.Get("Location"))
	}

	// 3. Social crawlers sending Accept: */* on callhome.dev receive HTML with OpenGraph tags,
	//    while mcp.callhome.dev redirects crawlers to callhome.dev and returns JSON for Accept: application/json.
	webReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/", nil)
	webReq.Host = "callhome.dev"
	webReq.Header.Set("Accept", "*/*")
	webResp, err := noRedirect.Do(webReq)
	if err != nil {
		t.Fatalf("crawler GET on web host: %v", err)
	}
	webBody, _ := io.ReadAll(webResp.Body)
	_ = webResp.Body.Close()
	if webResp.StatusCode != http.StatusOK || !strings.Contains(webResp.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(webBody), "https://callhome.dev/og-image.png") {
		t.Fatalf("expected landing HTML with og:image on callhome.dev, got status=%d ct=%q", webResp.StatusCode, webResp.Header.Get("Content-Type"))
	}

	mcpCrawlerReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/", nil)
	mcpCrawlerReq.Host = "mcp.callhome.dev"
	mcpCrawlerReq.Header.Set("Accept", "*/*")
	mcpCrawlerResp, err := noRedirect.Do(mcpCrawlerReq)
	if err != nil {
		t.Fatalf("crawler GET on mcp host: %v", err)
	}
	_ = mcpCrawlerResp.Body.Close()
	if mcpCrawlerResp.StatusCode != http.StatusMovedPermanently || mcpCrawlerResp.Header.Get("Location") != "https://callhome.dev/" {
		t.Fatalf("expected crawler redirect on mcp host, got %d %q", mcpCrawlerResp.StatusCode, mcpCrawlerResp.Header.Get("Location"))
	}

	mcpJSONReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/", nil)
	mcpJSONReq.Host = "mcp.callhome.dev"
	mcpJSONReq.Header.Set("Accept", "application/json")
	mcpJSONResp, err := noRedirect.Do(mcpJSONReq)
	if err != nil {
		t.Fatalf("JSON GET on mcp host: %v", err)
	}
	_ = mcpJSONResp.Body.Close()
	if mcpJSONResp.StatusCode != http.StatusOK || !strings.Contains(mcpJSONResp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON discovery on mcp host with Accept: application/json, got status=%d ct=%q", mcpJSONResp.StatusCode, mcpJSONResp.Header.Get("Content-Type"))
	}

	// 4. OpenGraph preview image is embedded and served with image/png.
	ogReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/og-image.png", nil)
	ogResp, err := noRedirect.Do(ogReq)
	if err != nil {
		t.Fatalf("GET /og-image.png: %v", err)
	}
	ogBytes, _ := io.ReadAll(ogResp.Body)
	_ = ogResp.Body.Close()
	if ogResp.StatusCode != http.StatusOK || ogResp.Header.Get("Content-Type") != "image/png" || len(ogBytes) < 1000 || string(ogBytes[:4]) != "\x89PNG" {
		t.Fatalf("expected valid PNG at /og-image.png, got status=%d ct=%q len=%d", ogResp.StatusCode, ogResp.Header.Get("Content-Type"), len(ogBytes))
	}
}
