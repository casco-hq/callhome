package api_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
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

func TestStreamingSyntheticBodyDNSDefaultAndWebSocketCapture(t *testing.T) {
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
		CapturePublicIPs:     []string{"127.0.0.1", "::1"},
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

	doAPI := func(method, path, body string) *http.Response {
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, restSrv.URL+path, bodyReader)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+created.SecretToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 2. Verify REST decodeJSON accepts >128 KiB rule body when tier max_response_body_bytes allows it.
	bigBody := strings.Repeat("X", 200*1024)
	bigResp := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/rules", fmt.Sprintf(
		`{"match":{"label":"big"},"response":{"status":200,"body":%q}}`, bigBody,
	))
	defer bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusCreated && bigResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(bigResp.Body)
		t.Fatalf("expected 200 KiB rule body to succeed over REST, got %d: %s", bigResp.StatusCode, string(b))
	}

	// 3. Configure streaming 2 MiB synthetic response rule (zero body stored in Valkey).
	const twoMiB = 2 * 1024 * 1024
	synthResp := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/rules", fmt.Sprintf(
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

	// 3b. Reject size_bytes on 204 No Content and 205 Reset Content.
	for _, status := range []int{204, 205} {
		badStatusResp := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/rules", fmt.Sprintf(
			`{"match":{"path_exact":"/nobody-%d"},"response":{"status":%d,"size_bytes":1024}}`, status, status,
		))
		_ = badStatusResp.Body.Close()
		if badStatusResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %d + size_bytes, got %d", status, badStatusResp.StatusCode)
		}
	}

	// 4. Dual-stack DNS DEFAULT + private IP rebinding on single-label <label>--<inbox>.<domain>:
	// both IPv4 and IPv6 are configured, so A and AAAA must advance independently without corrupting each other.
	dnsResp := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/dns-rules", `{
		"rule_id": "rebind-rule",
		"match": {"label": "rebind"},
		"response": {
			"ttl_seconds": 1,
			"sequence": [
				[{"type": "DEFAULT"}],
				[{"type": "A", "value": "127.0.0.2"}, {"type": "AAAA", "value": "::2"}]
			]
		}
	}`)
	defer dnsResp.Body.Close()
	if dnsResp.StatusCode != http.StatusCreated && dnsResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(dnsResp.Body)
		t.Fatalf("set DNS DEFAULT rule failed (%d): %s", dnsResp.StatusCode, string(b))
	}

	rebindHost := fmt.Sprintf("rebind--%s.%s.", created.InboxID, captureDomain)
	dnsClient := new(dns.Client)
	qA := new(dns.Msg)
	qA.SetQuestion(rebindHost, dns.TypeA)
	qAAAA := new(dns.Msg)
	qAAAA.SetQuestion(rebindHost, dns.TypeAAAA)

	// Hit 1 AAAA -> ::1 (DEFAULT), Hit 1 A -> 127.0.0.1 (DEFAULT).
	ansAAAA1, _, err := dnsClient.Exchange(qAAAA, capSrv.DNSAddr())
	if err != nil || len(ansAAAA1.Answer) != 1 || ansAAAA1.Answer[0].(*dns.AAAA).AAAA.String() != "::1" {
		t.Fatalf("expected hit 1 AAAA DEFAULT -> ::1, got err=%v ans=%v", err, ansAAAA1)
	}
	ansA1, _, err := dnsClient.Exchange(qA, capSrv.DNSAddr())
	if err != nil || len(ansA1.Answer) != 1 || ansA1.Answer[0].(*dns.A).A.String() != "127.0.0.1" || ansA1.Answer[0].(*dns.A).Hdr.Ttl != 1 {
		t.Fatalf("expected hit 1 A DEFAULT -> 127.0.0.1 ttl=1, got err=%v ans=%v", err, ansA1)
	}
	// Hit 2 AAAA -> ::2, Hit 2 A -> 127.0.0.2.
	ansAAAA2, _, err := dnsClient.Exchange(qAAAA, capSrv.DNSAddr())
	if err != nil || len(ansAAAA2.Answer) != 1 || ansAAAA2.Answer[0].(*dns.AAAA).AAAA.String() != "::2" {
		t.Fatalf("expected hit 2 AAAA rebind -> ::2, got err=%v ans=%v", err, ansAAAA2)
	}
	ansA2, _, err := dnsClient.Exchange(qA, capSrv.DNSAddr())
	if err != nil || len(ansA2.Answer) != 1 || ansA2.Answer[0].(*dns.A).A.String() != "127.0.0.2" {
		t.Fatalf("expected hit 2 A rebind -> 127.0.0.2, got err=%v ans=%v", err, ansA2)
	}

	// 4b. Overwriting the DNS rule with the same rule_id MUST reset per-family hit counters back to step 0.
	overwriteResp := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/dns-rules", `{
		"rule_id": "rebind-rule",
		"match": {"label": "rebind"},
		"response": {
			"ttl_seconds": 1,
			"max_hits": 1,
			"sequence": [[{"type": "DEFAULT"}], [{"type": "A", "value": "127.0.0.2"}]]
		}
	}`)
	_ = overwriteResp.Body.Close()
	if overwriteResp.StatusCode != http.StatusCreated && overwriteResp.StatusCode != http.StatusOK {
		t.Fatalf("overwrite DNS rule failed: %d", overwriteResp.StatusCode)
	}
	ansAfterOverwriteA, _, err := dnsClient.Exchange(qA, capSrv.DNSAddr())
	if err != nil || len(ansAfterOverwriteA.Answer) != 1 || ansAfterOverwriteA.Answer[0].(*dns.A).A.String() != "127.0.0.1" || ansAfterOverwriteA.Answer[0].(*dns.A).Hdr.Ttl != 1 {
		t.Fatalf("expected overwritten rule to match A step 0 (127.0.0.1 ttl=1), got err=%v ans=%v", err, ansAfterOverwriteA)
	}
	ansAfterOverwriteAAAA, _, err := dnsClient.Exchange(qAAAA, capSrv.DNSAddr())
	if err != nil || len(ansAfterOverwriteAAAA.Answer) != 1 || ansAfterOverwriteAAAA.Answer[0].(*dns.AAAA).AAAA.String() != "::1" || ansAfterOverwriteAAAA.Answer[0].(*dns.AAAA).Hdr.Ttl != 1 {
		t.Fatalf("expected overwritten rule to match AAAA step 0 (::1 ttl=1), got err=%v ans=%v", err, ansAfterOverwriteAAAA)
	}
	// Verify both per-family counters exist before DELETE, then verify DELETE clears them in Valkey.
	hitHashKey := fmt.Sprintf("inbox:%s:dns_rule_hits", created.InboxID)
	beforeKeys, err := mr.HKeys(hitHashKey)
	if err != nil {
		t.Fatalf("expected dns_rule_hits hash %q to exist before DELETE: %v", hitHashKey, err)
	}
	sawA, sawAAAA := false, false
	for _, k := range beforeKeys {
		if k == store.DNSRuleHitKey("rebind-rule", "A") {
			sawA = true
		}
		if k == store.DNSRuleHitKey("rebind-rule", "AAAA") {
			sawAAAA = true
		}
	}
	if !sawA || !sawAAAA {
		t.Fatalf("expected both A and AAAA counters before DELETE, got %v", beforeKeys)
	}
	delResp := doAPI(http.MethodDelete, "/v1/inboxes/"+created.InboxID+"/dns-rules/rebind-rule", "")
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK && delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete DNS rule failed: %d", delResp.StatusCode)
	}
	if mr.Exists(hitHashKey) {
		afterKeys, err := mr.HKeys(hitHashKey)
		if err != nil {
			t.Fatalf("HKeys after DELETE: %v", err)
		}
		for _, k := range afterKeys {
			if strings.Contains(k, "rebind-rule") {
				t.Fatalf("expected DeleteDNSRule to clear all counter keys for rebind-rule, found %v", afterKeys)
			}
		}
	}
	recreateResp := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/dns-rules", `{
		"rule_id": "rebind-rule",
		"match": {"label": "rebind"},
		"response": {
			"ttl_seconds": 1,
			"max_hits": 1,
			"sequence": [[{"type": "DEFAULT"}]]
		}
	}`)
	_ = recreateResp.Body.Close()
	if recreateResp.StatusCode != http.StatusCreated && recreateResp.StatusCode != http.StatusOK {
		t.Fatalf("recreate DNS rule failed: %d", recreateResp.StatusCode)
	}
	ansAfterRecreate, _, err := dnsClient.Exchange(qA, capSrv.DNSAddr())
	if err != nil || len(ansAfterRecreate.Answer) != 1 || ansAfterRecreate.Answer[0].(*dns.A).Hdr.Ttl != 1 {
		t.Fatalf("expected recreated rule with max_hits=1 to match hit 1 (ttl=1), got err=%v ans=%v", err, ansAfterRecreate)
	}

	// 4d. Rule IDs containing colons ("probe", "probe:A", "f:A:probe") must never collide in hit counters.
	p1 := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/dns-rules", `{
		"rule_id": "probe",
		"match": {"label": "col1"},
		"response": {"ttl_seconds": 1, "max_hits": 1, "sequence": [[{"type": "DEFAULT"}]]}
	}`)
	_ = p1.Body.Close()
	p2 := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/dns-rules", `{
		"rule_id": "probe:A",
		"match": {"label": "col2"},
		"response": {"ttl_seconds": 1, "type": "CNAME", "values": ["isolated.example.com"], "max_hits": 1}
	}`)
	_ = p2.Body.Close()
	qCol1 := new(dns.Msg)
	qCol1.SetQuestion(fmt.Sprintf("col1--%s.%s.", created.InboxID, captureDomain), dns.TypeA)
	_, _, _ = dnsClient.Exchange(qCol1, capSrv.DNSAddr())
	// Creating and deleting a rule named "f:A:probe" must not clear "probe"'s exhausted counter.
	p3 := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/dns-rules", `{
		"rule_id": "f:A:probe",
		"match": {"label": "col3"},
		"response": {"ttl_seconds": 1, "type": "TXT", "values": ["x"]}
	}`)
	_ = p3.Body.Close()
	p3Del := doAPI(http.MethodDelete, "/v1/inboxes/"+created.InboxID+"/dns-rules/f:A:probe", "")
	_ = p3Del.Body.Close()
	col1Second, _, err := dnsClient.Exchange(qCol1, capSrv.DNSAddr())
	if err != nil || len(col1Second.Answer) != 1 || col1Second.Answer[0].(*dns.A).Hdr.Ttl != 5 {
		t.Fatalf("expected 'probe' max_hits=1 to remain exhausted (fallback ttl=5) after f:A:probe delete, got err=%v ans=%v", err, col1Second)
	}
	qCol2 := new(dns.Msg)
	qCol2.SetQuestion(fmt.Sprintf("col2--%s.%s.", created.InboxID, captureDomain), dns.TypeA)
	col2Ans, _, err := dnsClient.Exchange(qCol2, capSrv.DNSAddr())
	if err != nil || len(col2Ans.Answer) != 1 || col2Ans.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("expected rule 'probe:A' counter isolated from 'probe', got err=%v ans=%v", err, col2Ans)
	}

	// 4c. Non-DEFAULT CNAME rule with max_hits=1 keeps rule-wide counter (hit 1 A exhausts it for subsequent AAAA).
	cnameResp := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/dns-rules", `{
		"rule_id": "cname-once",
		"match": {"label": "once"},
		"response": {"type": "CNAME", "values": ["target.example.com"], "max_hits": 1}
	}`)
	_ = cnameResp.Body.Close()
	if cnameResp.StatusCode != http.StatusCreated && cnameResp.StatusCode != http.StatusOK {
		t.Fatalf("set CNAME rule failed: %d", cnameResp.StatusCode)
	}
	onceHost := fmt.Sprintf("once--%s.%s.", created.InboxID, captureDomain)
	qOnceA := new(dns.Msg)
	qOnceA.SetQuestion(onceHost, dns.TypeA)
	onceA, _, err := dnsClient.Exchange(qOnceA, capSrv.DNSAddr())
	if err != nil || len(onceA.Answer) != 1 || onceA.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("expected CNAME on hit 1, got err=%v ans=%v", err, onceA)
	}
	qOnceAAAA := new(dns.Msg)
	qOnceAAAA.SetQuestion(onceHost, dns.TypeAAAA)
	onceAAAA, _, err := dnsClient.Exchange(qOnceAAAA, capSrv.DNSAddr())
	if err != nil || len(onceAAAA.Answer) != 1 || onceAAAA.Answer[0].Header().Rrtype != dns.TypeAAAA {
		t.Fatalf("expected CNAME max_hits=1 to be exhausted on subsequent AAAA (falling back to edge AAAA), got err=%v ans=%v", err, onceAAAA)
	}

	// Same single-label hostname still logs inbound HTTP callback cleanly (verify persisted interaction!).
	rebindHTTPReq, _ := http.NewRequest(http.MethodGet, "http://"+capSrv.HTTPAddr()+"/lure", nil)
	rebindHTTPReq.Host = fmt.Sprintf("rebind--%s.%s", created.InboxID, captureDomain)
	rebindHTTPRes, err := http.DefaultClient.Do(rebindHTTPReq)
	if err != nil || rebindHTTPRes.StatusCode != http.StatusOK {
		t.Fatalf("rebind HTTP fetch failed: err=%v status=%v", err, rebindHTTPRes)
	}
	_ = rebindHTTPRes.Body.Close()
	rebindHTTPList, err := svc.ListInteractions(ctx, api.AuthContext{SecretToken: created.SecretToken}, api.ListInteractionsInput{
		InboxID: created.InboxID,
		Filter:  &store.InteractionFilter{Protocol: "http", Label: "rebind"},
	})
	if err != nil || len(rebindHTTPList.Interactions) == 0 || rebindHTTPList.Interactions[0].HTTP.Path != "/lure" {
		t.Fatalf("expected persisted HTTP interaction for single-label rebind host, got err=%v list=%+v", err, rebindHTTPList)
	}

	// 5. WebSocket handshake capture + fragmented masked text frame (even with an active HTTP 200 rule on the same label)
	// + coalesced frame write in the same packet as HTTP upgrade headers (tests bufio.Reader handoff).
	lureResp := doAPI(http.MethodPost, "/v1/inboxes/"+created.InboxID+"/rules", `{"match":{"label":"wsprobe"},"response":{"status":200,"body":"<html>lure</html>"}}`)
	_ = lureResp.Body.Close()
	if lureResp.StatusCode != http.StatusCreated && lureResp.StatusCode != http.StatusOK {
		t.Fatalf("set ws lure rule failed: %d", lureResp.StatusCode)
	}

	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	wsHost := fmt.Sprintf("wsprobe--%s.%s", created.InboxID, captureDomain)
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	maskFrame := func(firstByte byte, payload []byte) []byte {
		var out bytes.Buffer
		out.WriteByte(firstByte)
		if len(payload) < 126 {
			out.WriteByte(byte(0x80 | len(payload)))
		} else {
			out.WriteByte(0x80 | 126)
			var ext [2]byte
			binary.BigEndian.PutUint16(ext[:], uint16(len(payload)))
			out.Write(ext[:])
		}
		out.Write(mask[:])
		for i, b := range payload {
			out.WriteByte(b ^ mask[i%4])
		}
		return out.Bytes()
	}

	wsConn, err := net.DialTimeout("tcp", capSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	var upgradeAndFrames bytes.Buffer
	fmt.Fprintf(&upgradeAndFrames,
		"GET /ws/exfil HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: , graphql-transport-ws\r\nOrigin: https://victim.example\r\n\r\n",
		wsHost, wsKey,
	)
	// Fragment 1 (FIN=0, opcode=0x1 "hello-") + Fragment 2 (FIN=1, opcode=0x0 "ws") + Close frame, pipelined with upgrade.
	upgradeAndFrames.Write(maskFrame(0x01, []byte("hello-")))
	upgradeAndFrames.Write(maskFrame(0x80, []byte("ws")))
	upgradeAndFrames.Write(maskFrame(0x88, nil))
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

	// 5b. Unmasked client frame is rejected with RFC 6455 close code 1002 and captures 0 frames.
	unmaskedConn, err := net.DialTimeout("tcp", capSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial ws unmasked: %v", err)
	}
	var badReq bytes.Buffer
	fmt.Fprintf(&badReq,
		"GET /ws/unmasked HTTP/1.1\r\nHost: wsunmasked--%s.%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		created.InboxID, captureDomain, wsKey,
	)
	badReq.Write([]byte{0x81, 0x04, 't', 'e', 's', 't'}) // unmasked Text frame
	_, _ = unmaskedConn.Write(badReq.Bytes())
	uReader := bufio.NewReader(unmaskedConn)
	for {
		line, rErr := uReader.ReadString('\n')
		if rErr != nil || strings.TrimSpace(line) == "" {
			break
		}
	}
	var closeFrame [4]byte
	if _, err := io.ReadFull(uReader, closeFrame[:]); err != nil {
		t.Fatalf("expected 1002 close frame on unmasked client frame, got err=%v", err)
	}
	if closeFrame[0] != 0x88 || closeFrame[1] != 0x02 || binary.BigEndian.Uint16(closeFrame[2:]) != 1002 {
		t.Fatalf("expected close frame 1002, got %x", closeFrame)
	}
	_ = unmaskedConn.Close()

	// 5c. Oversized first WebSocket frame preserves Truncated=true on persisted summary.
	bigWSConn, err := net.DialTimeout("tcp", capSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial ws oversized: %v", err)
	}
	var bigWSReq bytes.Buffer
	fmt.Fprintf(&bigWSReq,
		"GET /ws/big HTTP/1.1\r\nHost: wsbig--%s.%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		created.InboxID, captureDomain, wsKey,
	)
	// Masked Text frame claiming 512 KiB (> wsMaxSingleFrameLen 256 KiB).
	bigWSReq.Write([]byte{0x81, 0x80 | 127})
	var len8 [8]byte
	binary.BigEndian.PutUint64(len8[:], 512*1024)
	bigWSReq.Write(len8[:])
	bigWSReq.Write(mask[:])
	_, _ = bigWSConn.Write(bigWSReq.Bytes())
	_, _ = io.Copy(io.Discard, bigWSConn)
	_ = bigWSConn.Close()

	deadline = time.Now().Add(3 * time.Second)
	var bigEntry *store.InteractionSummary
	for time.Now().Before(deadline) {
		list, err := svc.ListInteractions(ctx, api.AuthContext{SecretToken: created.SecretToken}, api.ListInteractionsInput{
			InboxID: created.InboxID,
			Filter:  &store.InteractionFilter{Protocol: "ws", Label: "wsbig"},
		})
		if err == nil && len(list.Interactions) > 0 {
			bigEntry = &list.Interactions[0]
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if bigEntry == nil || bigEntry.HTTP == nil || !bigEntry.HTTP.Truncated {
		t.Fatalf("expected oversized first WS frame to persist Truncated=true, got %+v", bigEntry)
	}

	// 5d. Malformed HTTP version and non-minimal WS length encoding are rejected.
	badVerConn, err := net.DialTimeout("tcp", capSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial bad ws ver: %v", err)
	}
	fmt.Fprintf(badVerConn,
		"GET /ws/badver HTTP/1.1garbage\r\nHost: wsbadver--%s.%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		created.InboxID, captureDomain, wsKey,
	)
	badVerLine, _ := bufio.NewReader(badVerConn).ReadString('\n')
	_ = badVerConn.Close()
	if strings.Contains(badVerLine, "101") {
		t.Fatalf("expected malformed HTTP/1.1garbage NOT to upgrade to 101, got %q", badVerLine)
	}

	nonMinConn, err := net.DialTimeout("tcp", capSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial non-minimal ws: %v", err)
	}
	var nonMinReq bytes.Buffer
	fmt.Fprintf(&nonMinReq,
		"GET /ws/nonmin HTTP/1.1\r\nHost: wsnonmin--%s.%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		created.InboxID, captureDomain, wsKey,
	)
	// Non-minimal 16-bit extended length encoding for payload length 10 (< 126).
	nonMinReq.Write([]byte{0x81, 0x80 | 126, 0x00, 0x0a})
	nonMinReq.Write(mask[:])
	_, _ = nonMinConn.Write(nonMinReq.Bytes())
	nmReader := bufio.NewReader(nonMinConn)
	for {
		line, rErr := nmReader.ReadString('\n')
		if rErr != nil || strings.TrimSpace(line) == "" {
			break
		}
	}
	var nmClose [4]byte
	if _, err := io.ReadFull(nmReader, nmClose[:]); err != nil {
		t.Fatalf("expected 1002 close frame on non-minimal length encoding, got err=%v", err)
	}
	if binary.BigEndian.Uint16(nmClose[2:]) != 1002 {
		t.Fatalf("expected close code 1002, got %d", binary.BigEndian.Uint16(nmClose[2:]))
	}
	_ = nonMinConn.Close()

	// 5e. Interrupted/partial WS data frame preserves received bytes and sets Truncated=true.
	partConn, err := net.DialTimeout("tcp", capSrv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial partial ws: %v", err)
	}
	var partReq bytes.Buffer
	fmt.Fprintf(&partReq,
		"GET /ws/part HTTP/1.1\r\nHost: wspart--%s.%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		created.InboxID, captureDomain, wsKey,
	)
	// Claim 10-byte masked Text frame but only send 4 payload bytes ("part") before closing write side.
	partReq.Write([]byte{0x81, 0x80 | 10})
	partReq.Write(mask[:])
	for i, b := range []byte("part") {
		partReq.WriteByte(b ^ mask[i%4])
	}
	_, _ = partConn.Write(partReq.Bytes())
	if tc, ok := partConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, partConn)
	_ = partConn.Close()

	deadline = time.Now().Add(3 * time.Second)
	var partEntry *store.InteractionSummary
	for time.Now().Before(deadline) {
		list, err := svc.ListInteractions(ctx, api.AuthContext{SecretToken: created.SecretToken}, api.ListInteractionsInput{
			InboxID: created.InboxID,
			Filter:  &store.InteractionFilter{Protocol: "ws", Label: "wspart"},
		})
		if err == nil && len(list.Interactions) > 0 {
			partEntry = &list.Interactions[0]
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if partEntry == nil || partEntry.HTTP == nil || partEntry.HTTP.BodyPreview != "part" || !partEntry.HTTP.Truncated {
		t.Fatalf("expected partial WS frame to preserve 'part' with Truncated=true, got %+v", partEntry)
	}
}
