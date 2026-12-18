package capture

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

func TestWebhookSink_SignFilterRetryAndDrain(t *testing.T) {
	const secret = "whsec_test_signing_key"
	var attempts atomic.Int32
	var mu sync.Mutex
	var received []WebhookEvent
	var verifiedSig bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get(webhookHeaderEvent) != webhookEventType {
			t.Errorf("unexpected event header %q", r.Header.Get(webhookHeaderEvent))
		}
		ts := r.Header.Get(webhookHeaderTime)
		wantSig := SignWebhookPayload(secret, ts, body)
		if r.Header.Get(webhookHeaderSig) != wantSig {
			t.Errorf("signature mismatch: got %q want %q", r.Header.Get(webhookHeaderSig), wantSig)
		} else {
			verifiedSig = true
		}

		var ev WebhookEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Errorf("unmarshal webhook body: %v", err)
		}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	sink := NewWebhookSink(srv.URL, secret, "persistent", 2*time.Second, logger)
	sink.backoff = 10 * time.Millisecond
	sink.Start(context.Background())

	// Ephemeral inbox event must be skipped when filter == "persistent".
	ephemeralMeta := store.InboxMeta{ID: "00000000000000000001", Domain: "cbrecv.net", Persistent: false}
	sink.Enqueue(ephemeralMeta, store.InteractionSummary{Seq: 1, ID: "int_ephemeral", InboxID: ephemeralMeta.ID}, store.InteractionBlob{})

	// Persistent inbox event must be retried after 503 and delivered with HMAC signature.
	persistentMeta := store.InboxMeta{ID: "0123456789abcdefghjk", Domain: "cbrecv.net", Label: "app-hooks", Persistent: true}
	sum := store.InteractionSummary{
		Seq:        7,
		ID:         "int_persistent_1",
		InboxID:    persistentMeta.ID,
		ReceivedAt: time.Now().UTC(),
		Protocol:   "https",
		HTTP:       &store.HTTPSummary{Method: "POST", Host: "0123456789abcdefghjk.cbrecv.net", Path: "/hook", BodyBytes: 11},
	}
	blob := store.InteractionBlob{
		Summary: sum,
		Headers: []policy.HeaderPair{{Name: "X-Test", Value: "1"}},
		Body:    []byte(`{"ok":true}`),
	}
	sink.Enqueue(persistentMeta, sum, blob)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2 (1 transient 503 + 1 retry)", attempts.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 || !verifiedSig {
		t.Fatalf("expected 1 verified delivery, got count=%d verifiedSig=%v", len(received), verifiedSig)
	}
	got := received[0]
	if got.InboxID != persistentMeta.ID || got.Seq != 7 || !got.Persistent || got.Detail.BodyEncoding != "utf8" || got.Detail.BodySlice != `{"ok":true}` {
		t.Fatalf("unexpected webhook payload: %+v", got)
	}
}

func TestWebhookSink_DoesNotRetry4xxOrFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "http://127.0.0.1:1/never-follow", http.StatusFound)
	}))
	defer srv.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	sink := NewWebhookSink(srv.URL, "secret", "all", 2*time.Second, logger)
	sink.backoff = 10 * time.Millisecond
	sink.Start(context.Background())

	meta := store.InboxMeta{ID: "0123456789abcdefghjk", Domain: "cbrecv.net"}
	sink.Enqueue(meta, store.InteractionSummary{Seq: 1, ID: "int_1", InboxID: meta.ID}, store.InteractionBlob{})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected single attempt without redirect or retry on 302, got %d", hits.Load())
	}
}
