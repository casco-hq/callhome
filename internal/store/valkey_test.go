package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/protocol"
)

func newTestStore(t *testing.T) (*ValkeyStore, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := NewValkeyClient(mr.Addr(), "", false, 0)
	t.Cleanup(func() { _ = rdb.Close() })
	return NewValkeyStore(rdb), mr
}

func TestValkeyStore_AtomicAppendRingBufferAndPubSub(t *testing.T) {
	st, _ := newTestStore(t)
	ctx := context.Background()
	pol := policy.AnonymousPolicy()

	id, _ := protocol.GenerateInboxID()
	meta := InboxMeta{
		ID:         id,
		SecretHash: protocol.HashSecret("secret"),
		Domain:     "cbrecv.net",
		Tier:       pol.Name,
		CreatedAt:  time.Now().UTC(),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	if err := st.CreateInbox(ctx, meta, time.Hour, "203.0.113.1", pol); err != nil {
		t.Fatalf("CreateInbox: %v", err)
	}

	sub, err := st.SubscribeInbox(ctx, id)
	if err != nil {
		t.Fatalf("SubscribeInbox: %v", err)
	}
	defer func() { _ = sub.Close() }()

	// Append 4 interactions with maxEvents = 2 to verify ring buffer trim + monotonic seq.
	for i := 1; i <= 4; i++ {
		intID, _ := protocol.GenerateInteractionID(time.Now())
		sum := InteractionSummary{
			ID:         intID,
			InboxID:    id,
			ReceivedAt: time.Now().UTC(),
			Protocol:   "https",
			Label:      "probe",
			Source:     SourceInfo{IP: "198.51.100.1"},
		}
		seq, err := st.AppendInteraction(ctx, id, sum, InteractionBlob{Summary: sum, Body: []byte("hello")}, 2)
		if err != nil {
			t.Fatalf("AppendInteraction #%d: %v", i, err)
		}
		if seq != int64(i) {
			t.Fatalf("seq = %d, want %d", seq, i)
		}
		select {
		case got := <-sub.Events():
			if got.Seq != int64(i) {
				t.Fatalf("pubsub seq = %d, want %d", got.Seq, i)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for pubsub event #%d", i)
		}
	}

	list, err := st.ListInteractions(ctx, id, 0)
	if err != nil {
		t.Fatalf("ListInteractions: %v", err)
	}
	if len(list) != 2 || list[0].Seq != 3 || list[1].Seq != 4 {
		t.Fatalf("ring buffer list mismatch: %+v", list)
	}

	// Unknown inbox append returns ErrNotFound without creating keys.
	if _, err := st.AppendInteraction(ctx, "00000000000000000000", InteractionSummary{ID: "int_x"}, InteractionBlob{}, 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown inbox, got %v", err)
	}
}

func TestValkeyStore_QuotasACMEAndCertStorage(t *testing.T) {
	st, _ := newTestStore(t)
	ctx := context.Background()
	pol := policy.AnonymousPolicy()
	pol.MaxActiveInboxesPerIP = 2

	for i := 0; i < 2; i++ {
		id, _ := protocol.GenerateInboxID()
		err := st.CreateInbox(ctx, InboxMeta{
			ID:         id,
			SecretHash: "h",
			Domain:     "cbrecv.net",
			CreatedAt:  time.Now().UTC(),
			ExpiresAt:  time.Now().UTC().Add(time.Hour),
		}, time.Hour, "203.0.113.9", pol)
		if err != nil {
			t.Fatalf("CreateInbox #%d: %v", i, err)
		}
	}
	id3, _ := protocol.GenerateInboxID()
	if err := st.CreateInbox(ctx, InboxMeta{ID: id3, SecretHash: "h", Domain: "cbrecv.net", CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour)}, time.Hour, "203.0.113.9", pol); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on 3rd inbox, got %v", err)
	}

	// Multi-value ACME TXT records (apex + wildcard simultaneous challenges).
	if err := st.AddACMETXT(ctx, "_acme-challenge.cbrecv.net.", "tok-1", time.Minute); err != nil {
		t.Fatalf("AddACMETXT: %v", err)
	}
	if err := st.AddACMETXT(ctx, "_acme-challenge.cbrecv.net", "tok-2", time.Minute); err != nil {
		t.Fatalf("AddACMETXT: %v", err)
	}
	txts, err := st.GetACMETXTs(ctx, "_acme-challenge.cbrecv.net.")
	if err != nil || len(txts) != 2 {
		t.Fatalf("GetACMETXTs = %v, err=%v", txts, err)
	}
	_ = st.RemoveACMETXT(ctx, "_acme-challenge.cbrecv.net", "tok-1")
	txts, _ = st.GetACMETXTs(ctx, "_acme-challenge.cbrecv.net.")
	if len(txts) != 1 || txts[0] != "tok-2" {
		t.Fatalf("after remove txts = %v", txts)
	}

	// CertMagic storage round-trip.
	cm := NewValkeyCertStorage(st.Client())
	if err := cm.Store(ctx, "certificates/acme/cbrecv.net/cert.pem", []byte("CERTDATA")); err != nil {
		t.Fatalf("cm.Store: %v", err)
	}
	if !cm.Exists(ctx, "certificates/acme") {
		t.Fatalf("expected parent directory prefix to exist")
	}
	got, err := cm.Load(ctx, "certificates/acme/cbrecv.net/cert.pem")
	if err != nil || string(got) != "CERTDATA" {
		t.Fatalf("cm.Load = %q, err=%v", string(got), err)
	}
	listed, err := cm.List(ctx, "certificates/acme", false)
	if err != nil || len(listed) != 1 || listed[0] != "certificates/acme/cbrecv.net" {
		t.Fatalf("cm.List = %v, err=%v", listed, err)
	}
	if err := cm.Delete(ctx, "certificates/acme"); err != nil {
		t.Fatalf("cm.Delete: %v", err)
	}
	if cm.Exists(ctx, "certificates/acme/cbrecv.net/cert.pem") {
		t.Fatalf("expected deleted prefix to be gone")
	}
}
