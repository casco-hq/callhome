package api_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/miekg/dns"

	"github.com/casco-hq/callhome/internal/api"
	"github.com/casco-hq/callhome/internal/capture"
	"github.com/casco-hq/callhome/internal/config"
	"github.com/casco-hq/callhome/internal/enrich"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

func TestWave4_StreamingSyntheticBodyDNSDefaultAndWebSocketCapture(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	ov, err := policy.ParseOverrideJSON([]byte(`{
		"name": "internal",
		"allow_private_dns_answers": true,
		"allow_dns_rebinding": true,
		"max_response_body_bytes": 524288,
		"max_synthetic_response_bytes": 26214400,
		"allow_websocket_capture": true,
		"force_security_headers": {}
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
	restSrv := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 0, logger))
	t.Cleanup(restSrv.Close)

	// 1. Create inbox via REST.
	inboxRes, err := http.Post(restSrv.URL+"/v1/inboxes", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("create inbox: %v", err)
	}
	defer inboxRes.Body.Close()
	var created api.CreateInboxOutput
	if err := json.NewDecoder(inboxRes.Body).Decode(&created); err != nil {
		t.Fatalf("decode create inbox: %v", err)
	}
	if created.Limits.MaxSyntheticResponseBytes != 26214400 {
		t.Fatalf("expected max_synthetic_response_bytes=26214400, got %+v", created.Limits)
	}

	postRule := func(path string, body string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, restSrv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+created.SecretToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 2. Verify REST decodeJSON accepts >128 KiB rule body (Wave 3 512 KiB regression fix).
	bigBody := strings.Repeat("X", 200*1024)
	bigResp := postRule("/v1/inboxes/"+created.InboxID+"/rules", fmt.Sprintf(
		`{"match":{"label":"big"},"response":{"status":200,"body":%q}}`, bigBody,
	))
	defer bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusCreated && bigResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(bigResp.Body)
		t.Fatalf("expected 200 KiB rule body to succeed over REST, got %d: %s", bigResp.StatusCode, string(b))
	}

	// 3. Configure streaming 2 MiB synthetic response rule (zero body stored in Valkey).
	const twoMiB = 2 * 1024 * 1024
	synthResp := postRule("/v1/inboxes/"+created.InboxID+"/rules", fmt.Sprintf(
		`{"match":{"label":"large"},"response":{"status":200,"size_bytes":%d}}`, twoMiB,
	))
	defer synthResp.Body.Close()
	if synthResp.StatusCode != http.StatusCreated && synthResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(synthResp.Body)
		t.Fatalf("set synthetic rule failed (%d): %s", synthResp.StatusCode, string(b))
	}

	httpReq, _ := http.NewRequest(http.MethodGet, "http://"+capSrv.HTTPAddr()+"/payload", nil)
	httpReq.Host = fmt.Sprintf("large--%s.%s", created.InboxID, captureDomain)
	gotLarge, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("fetch synthetic 2 MiB: %v", err)
	}
	nBytes, err := io.Copy(io.Discard, gotLarge.Body)
	_ = gotLarge.Body.Close()
	if err != nil || gotLarge.StatusCode != http.StatusOK || nBytes != twoMiB || gotLarge.ContentLength != twoMiB {
		t.Fatalf("expected 2 MiB streamed response, got status=%d len=%d cl=%d err=%v", gotLarge.StatusCode, nBytes, gotLarge.ContentLength, err)
	}

	// 3b. Reject size_bytes on 204 No Content.
	badStatusResp := postRule("/v1/inboxes/"+created.InboxID+"/rules", `{"match":{"path_exact":"/nocontent"},"response":{"status":204,"size_bytes":1024}}`)
	_ = badStatusResp.Body.Close()
	if badStatusResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for 204 + size_bytes, got %d", badStatusResp.StatusCode)
	}

	// 4. DNS DEFAULT + private IP rebinding on single-label <label>--<inbox>.<domain>,
	// verifying interleaved dual-stack AAAA queries do not burn or corrupt A hit progression.
	dnsResp := postRule("/v1/inboxes/"+created.InboxID+"/dns-rules", `{
		"match": {"label": "rebind"},
		"response": {
			"ttl_seconds": 1,
			"sequence": [[{"type": "DEFAULT"}], [{"type": "A", "value": "127.0.0.2"}]]
		}
	}`)
	defer dnsResp.Body.Close()
	if dnsResp.StatusCode != http.StatusCreated && dnsResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(dnsResp.Body)
		t.Fatalf("set DNS DEFAULT rule failed (%d): %s", dnsResp.StatusCode, string(b))
	}

	rebindHost := fmt.Sprintf("rebind--%s.%s.", created.InboxID, captureDomain)
	dnsClient := new(dns.Client)
	qAAAA := new(dns.Msg)
	qAAAA.SetQuestion(rebindHost, dns.TypeAAAA)
	ansAAAA1, _, err := dnsClient.Exchange(qAAAA, capSrv.DNSAddr())
	if err != nil || len(ansAAAA1.Answer) != 0 {
		t.Fatalf("expected AAAA NODATA on IPv4-only edge, got err=%v ans=%v", err, ansAAAA1)
	}
	q := new(dns.Msg)
	q.SetQuestion(rebindHost, dns.TypeA)
	ans1, _, err := dnsClient.Exchange(q, capSrv.DNSAddr())
	if err != nil || len(ans1.Answer) != 1 {
		t.Fatalf("hit 1 DNS query failed: err=%v ans=%v", err, ans1)
	}
	a1 := ans1.Answer[0].(*dns.A)
	if a1.A.String() != "127.0.0.1" || a1.Hdr.Ttl != 1 {
		t.Fatalf("expected hit 1 DEFAULT -> 127.0.0.1 ttl=1, got %s ttl=%d", a1.A.String(), a1.Hdr.Ttl)
	}
	_, _, _ = dnsClient.Exchange(qAAAA, capSrv.DNSAddr())
	ans2, _, err := dnsClient.Exchange(q, capSrv.DNSAddr())
	if err != nil || len(ans2.Answer) != 1 {
		t.Fatalf("hit 2 DNS query failed: err=%v ans=%v", err, ans2)
	}
	a2 := ans2.Answer[0].(*dns.A)
	if a2.A.String() != "127.0.0.2" {
		t.Fatalf("expected hit 2 rebind -> 127.0.0.2, got %s", a2.A.String())
	}

	// Same single-label hostname still logs inbound HTTP callback cleanly.
	rebindHTTPReq, _ := http.NewRequest(http.MethodGet, "http://"+capSrv.HTTPAddr()+"/lure", nil)
	rebindHTTPReq.Host = fmt.Sprintf("rebind--%s.%s", created.InboxID, captureDomain)
	rebindHTTPRes, err := http.DefaultClient.Do(rebindHTTPReq)
	if err != nil || rebindHTTPRes.StatusCode != http.StatusOK {
		t.Fatalf("rebind HTTP fetch failed: err=%v status=%v", err, rebindHTTPRes)
	}
	_ = rebindHTTPRes.Body.Close()

	// 5. WebSocket handshake capture + fragmented masked text frame (even with an active HTTP 200 rule on the same label)
	// + coalesced frame write in the same packet as HTTP upgrade headers (tests bufio.Reader handoff).
	lureResp := postRule("/v1/inboxes/"+created.InboxID+"/rules", `{"match":{"label":"wsprobe"},"response":{"status":200,"body":"<html>lure</html>"}}`)
	_ = lureResp.Body.Close()

	wsConn, err := net.DialTimeout("tcp", capSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	wsHost := fmt.Sprintf("wsprobe--%s.%s", created.InboxID, captureDomain)
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	var upgradeAndFrames bytes.Buffer
	fmt.Fprintf(&upgradeAndFrames,
		"GET /ws/exfil HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: , graphql-transport-ws\r\nOrigin: https://victim.example\r\n\r\n",
		wsHost, wsKey,
	)
	// Fragment 1 (FIN=0, opcode=0x1 "hello-") + Fragment 2 (FIN=1, opcode=0x0 "ws") + Close frame, pipelined with upgrade.
	frag1 := []byte("hello-")
	upgradeAndFrames.Write([]byte{0x01, byte(0x80 | len(frag1))})
	upgradeAndFrames.Write(mask[:])
	for i, b := range frag1 {
		upgradeAndFrames.WriteByte(b ^ mask[i%4])
	}
	frag2 := []byte("ws")
	upgradeAndFrames.Write([]byte{0x80, byte(0x80 | len(frag2))})
	upgradeAndFrames.Write(mask[:])
	for i, b := range frag2 {
		upgradeAndFrames.WriteByte(b ^ mask[i%4])
	}
	upgradeAndFrames.Write([]byte{0x88, 0x80, 0x00, 0x00, 0x00, 0x00})
	if _, err := wsConn.Write(upgradeAndFrames.Bytes()); err != nil {
		t.Fatalf("write ws upgrade+frames: %v", err)
	}
	reader := bufio.NewReader(wsConn)
	statusLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("expected 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	expectedAcceptSum := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	expectedAccept := base64.StdEncoding.EncodeToString(expectedAcceptSum[:])
	sawAccept := false
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatalf("read ws header: %v", readErr)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
		if strings.Contains(line, expectedAccept) {
			sawAccept = true
		}
	}
	if !sawAccept {
		t.Fatalf("missing valid Sec-WebSocket-Accept header")
	}
	_ = wsConn.Close()

	// Verify recorded WebSocket interaction with protocol="ws" and captured frame body.
	deadline := time.Now().Add(3 * time.Second)
	var wsEntry *store.InteractionSummary
	for time.Now().Before(deadline) {
		list, err := svc.ListInteractions(ctx, api.AuthContext{SecretToken: created.SecretToken}, api.ListInteractionsInput{
			InboxID: created.InboxID,
			Filter:  &store.InteractionFilter{Protocol: "ws", Label: "wsprobe"},
		})
		if err == nil && len(list.Interactions) > 0 {
			wsEntry = &list.Interactions[0]
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if wsEntry == nil {
		t.Fatalf("expected recorded ws interaction for wsprobe")
	}
	if wsEntry.WebSocket == nil || !wsEntry.WebSocket.Upgraded || wsEntry.WebSocket.FramesCaptured != 2 {
		t.Fatalf("unexpected WebSocket summary: %+v", wsEntry.WebSocket)
	}
	if wsEntry.HTTP == nil || wsEntry.HTTP.BodyPreview != "hello-ws" || wsEntry.HTTP.BodyBytes != len("hello-ws") {
		t.Fatalf("expected captured WS frame payload 'hello-ws', got %+v", wsEntry.HTTP)
	}
}
