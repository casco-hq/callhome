package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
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

func TestAnonymousPolicyRejectsPersistentAndCustomInboxID(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	pol := policy.AnonymousPolicy()
	svc := api.NewService(st, pol, "cbrecv.localtest", logger)
	bridge := api.NewMCPBridge(svc, logger)
	t.Cleanup(bridge.Close)
	srv := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "persistent", body: `{"persistent":true}`},
		{name: "custom_id", body: `{"inbox_id":"0123456789abcdefghjk"}`},
		{name: "initial_seq", body: `{"inbox_id":"0123456789abcdefghjk","initial_seq":5}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := http.Post(srv.URL+"/v1/inboxes", "application/json", bytes.NewBufferString(tc.body))
			if err != nil {
				t.Fatalf("POST /v1/inboxes: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 Forbidden", resp.StatusCode)
			}
		})
	}
}

func TestPersistentInboxCustomIDRecreateAndWebhookSinkE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const webhookSecret = "whsec_e2e_secret"
	var mu sync.Mutex
	var webhooks []capture.WebhookEvent
	webhookCh := make(chan capture.WebhookEvent, 16)

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Callhome-Timestamp")
		sig := r.Header.Get("X-Callhome-Signature")
		if sig != capture.SignWebhookPayload(webhookSecret, ts, body) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		var ev capture.WebhookEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		webhooks = append(webhooks, ev)
		mu.Unlock()
		webhookCh <- ev
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(webhookSrv.Close)

	mr := miniredis.RunT(t)
	rdb := store.NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	st := store.NewValkeyStore(rdb)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	pol := policy.AnonymousPolicy()
	pol.AllowPersistentInboxes = true
	pol.AllowCustomInboxID = true
	pol.PersistentEventTTL = 2 * time.Hour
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
		WebhookURL:           webhookSrv.URL,
		WebhookSecret:        webhookSecret,
		WebhookFilter:        "persistent",
		WebhookTimeout:       2 * time.Second,
	}, st, enr, pol, logger)
	if err := capSrv.Start(ctx); err != nil {
		t.Fatalf("capSrv.Start: %v", err)
	}
	t.Cleanup(func() { _ = capSrv.Shutdown(context.Background()) })

	svc := api.NewService(st, pol, captureDomain, logger)
	bridge := api.NewMCPBridge(svc, logger)
	t.Cleanup(bridge.Close)
	apiSrv := httptest.NewServer(api.NewHTTPHandler(svc, st, bridge, false, 1, logger))
	t.Cleanup(apiSrv.Close)

	customID := "0123456789abcdefghjk"

	// 1. Create a persistent inbox with a deterministic custom ID.
	resp, err := http.Post(apiSrv.URL+"/v1/inboxes", "application/json",
		bytes.NewBufferString(`{"inbox_id":"`+customID+`","persistent":true,"label":"static-hook"}`))
	if err != nil {
		t.Fatalf("create persistent inbox: %v", err)
	}
	var created api.CreateInboxOutput
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	if created.InboxID != customID || !created.Persistent || created.ExpiresAt != "" {
		t.Fatalf("unexpected create output: %+v", created)
	}

	// 2. Creating the same active ID again must return 409 Conflict.
	dupResp, err := http.Post(apiSrv.URL+"/v1/inboxes", "application/json",
		bytes.NewBufferString(`{"inbox_id":"`+customID+`","persistent":true}`))
	if err != nil {
		t.Fatalf("duplicate create: %v", err)
	}
	_ = dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want 409 Conflict", dupResp.StatusCode)
	}

	// 3. Extending a persistent inbox must return 400 Bad Request.
	extReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/v1/inboxes/"+customID+"/extend", bytes.NewBufferString(`{"ttl_seconds":3600}`))
	extReq.Header.Set("Authorization", "Bearer "+created.SecretToken)
	extReq.Header.Set("Content-Type", "application/json")
	extResp, err := http.DefaultClient.Do(extReq)
	if err != nil {
		t.Fatalf("extend persistent inbox: %v", err)
	}
	_ = extResp.Body.Close()
	if extResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("extend status = %d, want 400 Bad Request", extResp.StatusCode)
	}

	// 4. Send HTTP + DNS callbacks to the persistent inbox and verify signed webhook delivery.
	httpReq, _ := http.NewRequest(http.MethodPost, "http://"+capSrv.HTTPAddr()+"/notify", bytes.NewBufferString("hello-persistent"))
	httpReq.Host = customID + "." + captureDomain
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP capture request: %v", err)
	}
	_ = httpResp.Body.Close()

	dnsMsg := new(dns.Msg)
	dnsMsg.SetQuestion(dns.Fqdn("probe."+customID+"."+captureDomain), dns.TypeA)
	if _, _, err := new(dns.Client).Exchange(dnsMsg, capSrv.DNSAddr()); err != nil {
		t.Fatalf("DNS capture request: %v", err)
	}

	gotProtocols := map[string]bool{}
	for len(gotProtocols) < 2 {
		select {
		case ev := <-webhookCh:
			if ev.InboxID != customID || !ev.Persistent {
				t.Fatalf("unexpected webhook event: %+v", ev)
			}
			gotProtocols[ev.Interaction.Protocol] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for HTTP + DNS webhooks; got %v", gotProtocols)
		}
	}

	// 5. Delete and recreate the same inbox ID with initial_seq=20; next hit must get seq=21.
	delReq, _ := http.NewRequest(http.MethodDelete, apiSrv.URL+"/v1/inboxes/"+customID, nil)
	delReq.Header.Set("Authorization", "Bearer "+created.SecretToken)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("delete persistent inbox: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d, want 200", delResp.StatusCode)
	}

	recreateResp, err := http.Post(apiSrv.URL+"/v1/inboxes", "application/json",
		bytes.NewBufferString(`{"inbox_id":"`+customID+`","persistent":true,"initial_seq":20}`))
	if err != nil {
		t.Fatalf("recreate persistent inbox: %v", err)
	}
	_ = recreateResp.Body.Close()
	if recreateResp.StatusCode != http.StatusCreated {
		t.Fatalf("recreate status = %d, want 201", recreateResp.StatusCode)
	}

	httpReq2, _ := http.NewRequest(http.MethodGet, "http://"+capSrv.HTTPAddr()+"/after-recreate", nil)
	httpReq2.Host = customID + "." + captureDomain
	httpResp2, err := http.DefaultClient.Do(httpReq2)
	if err != nil {
		t.Fatalf("HTTP capture after recreate: %v", err)
	}
	_ = httpResp2.Body.Close()

	select {
	case ev := <-webhookCh:
		if ev.Seq != 21 || ev.Interaction.Seq != 21 {
			t.Fatalf("expected seq=21 after recreate with initial_seq=20, got seq=%d", ev.Seq)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for post-recreate webhook")
	}
}
