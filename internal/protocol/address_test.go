package protocol

import "testing"

func TestTokensAndVerification(t *testing.T) {
	id, err := GenerateInboxID()
	if err != nil {
		t.Fatalf("GenerateInboxID: %v", err)
	}
	if !IsValidInboxID(id) {
		t.Fatalf("generated inbox id %q failed validation", id)
	}
	if IsValidInboxID("short") || IsValidInboxID("invalid-char-1234567") || IsValidInboxID("0123456789abcdefghij") {
		t.Fatalf("invalid inbox IDs unexpectedly passed validation")
	}

	sec, err := GenerateSecretToken()
	if err != nil {
		t.Fatalf("GenerateSecretToken: %v", err)
	}
	hash := HashSecret(sec)
	if !VerifySecret(sec, hash) {
		t.Fatalf("VerifySecret failed for valid secret")
	}
	if VerifySecret(sec+"x", hash) || VerifySecret("", hash) {
		t.Fatalf("VerifySecret accepted invalid secret")
	}
}

func TestParseHTTPHostAndPath(t *testing.T) {
	id, err := GenerateInboxID()
	if err != nil {
		t.Fatalf("GenerateInboxID: %v", err)
	}
	domains := []string{"cbrecv.net", "cb.staging.example.com"}

	tests := []struct {
		name      string
		host      string
		path      string
		wantOK    bool
		wantInbox string
		wantLabel string
		wantPath  string
	}{
		{
			name:      "base subdomain",
			host:      id + ".cbrecv.net:443",
			path:      "/webhook",
			wantOK:    true,
			wantInbox: id,
			wantLabel: "",
			wantPath:  "/webhook",
		},
		{
			name:      "single-label dash probe for wildcard TLS",
			host:      "avatar-fetch--" + id + ".cbrecv.net",
			path:      "/img.png",
			wantOK:    true,
			wantInbox: id,
			wantLabel: "avatar-fetch",
			wantPath:  "/img.png",
		},
		{
			name:      "multi-level dotted subdomain",
			host:      "step1.probe." + id + ".cb.staging.example.com",
			path:      "/",
			wantOK:    true,
			wantInbox: id,
			wantLabel: "step1.probe",
			wantPath:  "/",
		},
		{
			name:      "underscore path label on inbox host",
			host:      id + ".cbrecv.net",
			path:      "/_/ssrf-test/callback",
			wantOK:    true,
			wantInbox: id,
			wantLabel: "ssrf-test",
			wantPath:  "/callback",
		},
		{
			name:      "path fallback on apex domain with label",
			host:      "cbrecv.net",
			path:      "/i/" + id + "/pdf-render/ping",
			wantOK:    true,
			wantInbox: id,
			wantLabel: "pdf-render",
			wantPath:  "/ping",
		},
		{
			name:   "unrelated host rejected",
			host:   id + ".evil.com",
			path:   "/",
			wantOK: false,
		},
		{
			name:   "invalid inbox id rejected",
			host:   "notanid.cbrecv.net",
			path:   "/",
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseHTTPHostAndPath(tc.host, tc.path, domains)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (got %+v)", ok, tc.wantOK, got)
			}
			if !tc.wantOK {
				return
			}
			if got.InboxID != tc.wantInbox || got.Label != tc.wantLabel || got.EffectivePath != tc.wantPath {
				t.Fatalf("got (%q, %q, %q), want (%q, %q, %q)",
					got.InboxID, got.Label, got.EffectivePath,
					tc.wantInbox, tc.wantLabel, tc.wantPath)
			}
		})
	}
}

func TestParseDNSQName(t *testing.T) {
	id, err := GenerateInboxID()
	if err != nil {
		t.Fatalf("GenerateInboxID: %v", err)
	}
	domains := []string{"cbrecv.net"}

	if p, ok := ParseDNSQName("_acme-challenge.cbrecv.net.", domains); !ok || !p.IsACMEChallenge {
		t.Fatalf("expected ACME challenge, got ok=%v %+v", ok, p)
	}
	if p, ok := ParseDNSQName("exfil.sub."+id+".cbrecv.net.", domains); !ok || p.InboxID != id || p.Label != "exfil.sub" {
		t.Fatalf("unexpected multi-label DNS parse: ok=%v %+v", ok, p)
	}
	if p, ok := ParseDNSQName("probe1--"+id+".cbrecv.net.", domains); !ok || p.InboxID != id || p.Label != "probe1" {
		t.Fatalf("unexpected dash DNS parse: ok=%v %+v", ok, p)
	}
	if _, ok := ParseDNSQName("google.com.", domains); ok {
		t.Fatalf("out-of-zone domain should not match")
	}
}
