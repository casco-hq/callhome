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
		seq, err := st.AppendInteraction(ctx, id, sum, InteractionBlob{Summary: sum, Body: []byte("hello")}, 2, 24*time.Hour)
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
	if _, err := st.AppendInteraction(ctx, "00000000000000000000", InteractionSummary{ID: "int_x"}, InteractionBlob{}, 10, 24*time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown inbox, got %v", err)
	}
}

func TestValkeyStore_PersistentInboxCustomIDConflictAndEventTTL(t *testing.T) {
	st, mr := newTestStore(t)
	ctx := context.Background()
	pol := policy.AnonymousPolicy()
	pol.AllowPersistentInboxes = true
	pol.AllowCustomInboxID = true
	pol.PersistentEventTTL = 2 * time.Hour

	customID := "0123456789abcdefghjk"
	meta := InboxMeta{
		ID:         customID,
		SecretHash: protocol.HashSecret("secret-1"),
		Domain:     "cbrecv.net",
		Tier:       pol.Name,
		Persistent: true,
		CreatedAt:  time.Now().UTC(),
		Seq:        10,
	}
	if err := st.CreateInbox(ctx, meta, 0, "", pol); err != nil {
		t.Fatalf("CreateInbox persistent: %v", err)
	}

	// Duplicate active inbox ID must fail atomically with ErrConflict.
	if err := st.CreateInbox(ctx, meta, 0, "", pol); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate inbox ID, got %v", err)
	}

	// Persistent inbox metadata has no TTL.
	if gotTTL := mr.TTL(metaKey(customID)); gotTTL != 0 {
		t.Fatalf("expected persistent meta key to have no TTL (0 in miniredis), got %v", gotTTL)
	}
	loaded, err := st.GetInbox(ctx, customID)
	if err != nil {
		t.Fatalf("GetInbox: %v", err)
	}
	if !loaded.Persistent || !loaded.ExpiresAt.IsZero() || loaded.Seq != 10 {
		t.Fatalf("unexpected persistent meta: %+v", loaded)
	}

	// Probes, HTTP rules, DNS rules, and hit counters work on persistent inboxes without setting TTL.
	if err := st.SaveProbe(ctx, customID, ProbeMeta{Label: "p1", CreatedAt: time.Now().UTC()}, 10); err != nil {
		t.Fatalf("SaveProbe: %v", err)
	}
	if err := st.SaveRule(ctx, customID, policy.NormalizedRule{ID: "rul_1", Status: 200}, 10); err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	if hits, err := st.IncrementRuleHit(ctx, customID, "rul_1"); err != nil || hits != 1 {
		t.Fatalf("IncrementRuleHit = %d, err=%v", hits, err)
	}
	if err := st.SaveDNSRule(ctx, customID, policy.NormalizedDNSRule{ID: "drul_1", TTLSeconds: 5}, 10); err != nil {
		t.Fatalf("SaveDNSRule: %v", err)
	}
	if hits, err := st.IncrementDNSRuleHit(ctx, customID, "drul_1"); err != nil || hits != 1 {
		t.Fatalf("IncrementDNSRuleHit = %d, err=%v", hits, err)
	}
	if mr.TTL(rulesKey(customID)) != 0 || mr.TTL(dnsRulesKey(customID)) != 0 || mr.TTL(probesKey(customID)) != 0 {
		t.Fatalf("expected persistent inbox subkeys to have no TTL")
	}

	// Interactions continue from initial seq=10 and receive bounded sliding TTL.
	intID, _ := protocol.GenerateInteractionID(time.Now())
	sum := InteractionSummary{
		ID:         intID,
		InboxID:    customID,
		ReceivedAt: time.Now().UTC(),
		Protocol:   "http",
		Source:     SourceInfo{IP: "198.51.100.2"},
	}
	seq, err := st.AppendInteraction(ctx, customID, sum, InteractionBlob{Summary: sum, Body: []byte("payload")}, 50, pol.PersistentEventTTL)
	if err != nil {
		t.Fatalf("AppendInteraction persistent: %v", err)
	}
	if seq != 11 {
		t.Fatalf("seq = %d, want 11", seq)
	}
	eventsTTL := mr.TTL(eventsKey(customID))
	blobTTL := mr.TTL(blobKey(customID, intID))
	if eventsTTL <= 0 || eventsTTL > pol.PersistentEventTTL || blobTTL <= 0 || blobTTL > pol.PersistentEventTTL {
		t.Fatalf("expected bounded event/blob TTL <= %v, got events=%v blob=%v", pol.PersistentEventTTL, eventsTTL, blobTTL)
	}

	// Deleting frees the custom ID for deterministic recreation.
	if err := st.DeleteInbox(ctx, customID); err != nil {
		t.Fatalf("DeleteInbox: %v", err)
	}
	meta.Seq = 11
	if err := st.CreateInbox(ctx, meta, 0, "", pol); err != nil {
		t.Fatalf("recreate custom inbox after delete: %v", err)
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
