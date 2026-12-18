package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApplyOverrideEmptyPreservesAnonymousDefaults(t *testing.T) {
	base := AnonymousPolicy()
	ov, err := ParseOverrideJSON([]byte(`{}`))
	if err != nil {
		t.Fatalf("ParseOverrideJSON: %v", err)
	}
	got, err := ApplyOverride(base, ov)
	if err != nil {
		t.Fatalf("ApplyOverride: %v", err)
	}
	if got.Name != base.Name ||
		got.DefaultTTL != base.DefaultTTL ||
		got.MaxTTL != base.MaxTTL ||
		got.MaxTotalLifetime != base.MaxTotalLifetime ||
		got.MaxActiveInboxesPerIP != base.MaxActiveInboxesPerIP ||
		got.BlockHTMLAndSVG != base.BlockHTMLAndSVG ||
		got.DisallowPrivateRedirects != base.DisallowPrivateRedirects ||
		len(got.AllowedResponseContentTypes) != len(base.AllowedResponseContentTypes) ||
		len(got.ForceSecurityHeaders) != len(base.ForceSecurityHeaders) {
		t.Fatalf("empty override changed base policy: got=%+v want=%+v", got, base)
	}
}

func TestApplyOverrideSelfHostedRelaxedPolicyAndRuleValidation(t *testing.T) {
	raw := `{
		"name": "self-hosted",
		"default_ttl_seconds": 3600,
		"max_ttl_seconds": 14400,
		"max_total_lifetime_seconds": 28800,
		"max_extensions": 4,
		"max_active_inboxes_per_ip": 0,
		"max_inboxes_per_hour_per_ip": 0,
		"max_mcp_sessions_per_hour_per_ip": 0,
		"max_interactions_per_inbox": 1000,
		"max_capture_body_bytes": 262144,
		"max_probes_per_inbox": 500,
		"max_rules_per_inbox": 100,
		"max_dns_rules_per_inbox": 100,
		"min_dns_ttl_seconds": 1,
		"max_dns_ttl_seconds": 600,
		"allow_private_dns_answers": true,
		"allow_dns_rebinding": true,
		"allow_inbox_acme_challenge": true,
		"allow_inbox_caa": true,
		"allow_persistent_inboxes": true,
		"allow_custom_inbox_id": true,
		"persistent_event_ttl_seconds": 3600,
		"max_response_body_bytes": 65536,
		"max_response_delay_ms": 15000,
		"default_wait_timeout_ms": 10000,
		"max_wait_timeout_ms": 30000,
		"max_concurrent_waiters_per_ip": 50,
		"max_concurrent_waiters_per_inbox": 10,
		"max_concurrent_streams_per_ip": 50,
		"max_concurrent_streams_per_inbox": 10,
		"max_stream_duration_seconds": 3600,
		"inbox_burst_rps": 100,
		"source_ip_burst_rps": 500,
		"allowed_response_content_types": [],
		"block_html_and_svg": false,
		"force_security_headers": {},
		"disallow_private_redirects": false
	}`

	base := AnonymousPolicy()
	ov, err := ParseOverrideJSON([]byte(raw))
	if err != nil {
		t.Fatalf("ParseOverrideJSON: %v", err)
	}
	got, err := ApplyOverride(base, ov)
	if err != nil {
		t.Fatalf("ApplyOverride: %v", err)
	}

	if got.Name != "self-hosted" {
		t.Fatalf("Name=%q, want self-hosted", got.Name)
	}
	if got.DefaultTTL != time.Hour || got.MaxTTL != 4*time.Hour || got.MaxTotalLifetime != 8*time.Hour {
		t.Fatalf("unexpected TTLs: default=%v max=%v total=%v", got.DefaultTTL, got.MaxTTL, got.MaxTotalLifetime)
	}
	if got.MaxActiveInboxesPerIP != 0 || got.MaxInboxesPerHourPerIP != 0 || got.MaxMCPSessionsPerHourPerIP != 0 {
		t.Fatalf("expected 0 (unlimited) per-IP quotas, got active=%d hourly=%d mcp=%d",
			got.MaxActiveInboxesPerIP, got.MaxInboxesPerHourPerIP, got.MaxMCPSessionsPerHourPerIP)
	}
	if !got.AllowPrivateDNSAnswers || !got.AllowDNSRebinding || !got.AllowInboxACMEChallenge || !got.AllowInboxCAA {
		t.Fatalf("expected DNS overrides enabled")
	}
	if !got.AllowPersistentInboxes || !got.AllowCustomInboxID || got.PersistentEventTTL != time.Hour {
		t.Fatalf("expected persistent/custom inbox overrides applied: persistent=%v custom=%v ttl=%v",
			got.AllowPersistentInboxes, got.AllowCustomInboxID, got.PersistentEventTTL)
	}
	if got.BlockHTMLAndSVG || got.DisallowPrivateRedirects {
		t.Fatalf("expected HTML/SVG and private redirect overrides disabled")
	}
	if len(got.ForceSecurityHeaders) != 0 || len(got.AllowedResponseContentTypes) != 0 {
		t.Fatalf("expected empty ForcedSecurityHeaders and AllowedResponseContentTypes")
	}
	// Ensure base policy maps were not mutated.
	if len(base.ForceSecurityHeaders) == 0 || len(base.AllowedResponseContentTypes) == 0 {
		t.Fatalf("ApplyOverride mutated base policy")
	}

	// Verify ValidateAndNormalizeRule honors HTML, empty forced headers, and private redirects.
	htmlRule, _, err := ValidateAndNormalizeRule("r-html", RuleMatch{}, RuleResponse{
		Status:  200,
		Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
		Body:    "<html><body>ok</body></html>",
	}, got)
	if err != nil {
		t.Fatalf("expected text/html rule to succeed with relaxed policy: %v", err)
	}
	if _, hasCSP := htmlRule.Headers["Content-Security-Policy"]; hasCSP {
		t.Fatalf("expected no forced Content-Security-Policy when force_security_headers is empty")
	}

	if _, _, err := ValidateAndNormalizeRule("r-imds", RuleMatch{}, RuleResponse{
		Status:  302,
		Headers: map[string]string{"Location": "http://169.254.169.254/latest/meta-data/"},
	}, got); err != nil {
		t.Fatalf("expected private redirect rule to succeed when disallow_private_redirects=false: %v", err)
	}
}

func TestParseOverrideJSONRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: "   "},
		{name: "unknown_field", raw: `{"not_a_real_policy_field": 123}`},
		{name: "trailing_json", raw: `{}{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseOverrideJSON([]byte(tc.raw)); err == nil {
				t.Fatalf("expected ParseOverrideJSON(%q) to fail", tc.raw)
			}
		})
	}
}

func TestApplyOverrideValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{
			name:    "empty_name",
			raw:     `{"name": "   "}`,
			wantErr: "policy name",
		},
		{
			name:    "ttl_below_min",
			raw:     `{"default_ttl_seconds": 30}`,
			wantErr: "default_ttl_seconds",
		},
		{
			name:    "max_ttl_below_default",
			raw:     `{"default_ttl_seconds": 3600, "max_ttl_seconds": 1800}`,
			wantErr: "max_ttl_seconds",
		},
		{
			name:    "total_lifetime_below_max_ttl",
			raw:     `{"max_ttl_seconds": 7200, "max_total_lifetime_seconds": 3600}`,
			wantErr: "max_total_lifetime_seconds",
		},
		{
			name:    "negative_per_ip_quota",
			raw:     `{"max_active_inboxes_per_ip": -1}`,
			wantErr: "max_active_inboxes_per_ip",
		},
		{
			name:    "zero_waiters",
			raw:     `{"max_concurrent_waiters_per_ip": 0}`,
			wantErr: "max_concurrent_waiters_per_ip",
		},
		{
			name:    "zero_burst_rps",
			raw:     `{"inbox_burst_rps": 0}`,
			wantErr: "inbox_burst_rps",
		},
		{
			name:    "invalid_content_type",
			raw:     `{"allowed_response_content_types": ["not a valid/type/here"]}`,
			wantErr: "allowed_response_content_types",
		},
		{
			name:    "header_crlf_injection",
			raw:     `{"force_security_headers": {"X-Test": "ok\r\nEvil: 1"}}`,
			wantErr: "force_security_headers",
		},
		{
			name:    "persistent_event_ttl_below_min",
			raw:     `{"persistent_event_ttl_seconds": 30}`,
			wantErr: "persistent_event_ttl_seconds",
		},
	}

	base := AnonymousPolicy()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ov, err := ParseOverrideJSON([]byte(tc.raw))
			if err != nil {
				t.Fatalf("ParseOverrideJSON: %v", err)
			}
			_, err = ApplyOverride(base, ov)
			if err == nil {
				t.Fatalf("expected ApplyOverride error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q did not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestLoadOverrideFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte(`{"name":"custom","max_active_inboxes_per_ip":50}`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	ov, err := LoadOverrideFile(path)
	if err != nil {
		t.Fatalf("LoadOverrideFile: %v", err)
	}
	pol, err := ApplyOverride(AnonymousPolicy(), ov)
	if err != nil {
		t.Fatalf("ApplyOverride: %v", err)
	}
	if pol.Name != "custom" || pol.MaxActiveInboxesPerIP != 50 {
		t.Fatalf("unexpected policy from file: name=%q active=%d", pol.Name, pol.MaxActiveInboxesPerIP)
	}
}
