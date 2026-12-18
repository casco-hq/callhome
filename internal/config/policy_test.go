package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPolicyFileAndEnvPrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	raw := `{
		"name": "private",
		"max_active_inboxes_per_ip": 0,
		"allow_private_dns_answers": true,
		"allow_dns_rebinding": true,
		"disallow_private_redirects": false,
		"block_html_and_svg": false
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("CALLHOME_POLICY_FILE", path)
	t.Setenv("CALLHOME_POLICY_JSON", "")
	t.Setenv("CALLHOME_ALLOW_PRIVATE_DNS_ANSWERS", "")
	t.Setenv("CALLHOME_ALLOW_DNS_REBINDING", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	pol, err := cfg.LoadPolicy()
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if pol.Name != "private" || pol.MaxActiveInboxesPerIP != 0 || !pol.AllowPrivateDNSAnswers || !pol.AllowDNSRebinding || pol.DisallowPrivateRedirects || pol.BlockHTMLAndSVG {
		t.Fatalf("unexpected resolved policy: %+v", pol)
	}

	// Explicit env flag overrides policy file in either direction.
	t.Setenv("CALLHOME_ALLOW_PRIVATE_DNS_ANSWERS", "false")
	cfg2, err := Load()
	if err != nil {
		t.Fatalf("Load with explicit env override: %v", err)
	}
	pol2, err := cfg2.LoadPolicy()
	if err != nil {
		t.Fatalf("LoadPolicy with explicit env override: %v", err)
	}
	if pol2.AllowPrivateDNSAnswers {
		t.Fatalf("expected explicit CALLHOME_ALLOW_PRIVATE_DNS_ANSWERS=false to override policy file")
	}
	if !pol2.AllowDNSRebinding {
		t.Fatalf("expected unset CALLHOME_ALLOW_DNS_REBINDING to keep policy file value true")
	}
}

func TestLoadPolicyInlineJSON(t *testing.T) {
	t.Setenv("CALLHOME_POLICY_FILE", "")
	t.Setenv("CALLHOME_POLICY_JSON", `{"name":"private","max_inboxes_per_hour_per_ip":500,"disallow_private_redirects":false}`)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	pol, err := cfg.LoadPolicy()
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if pol.Name != "private" || pol.MaxInboxesPerHourPerIP != 500 || pol.DisallowPrivateRedirects {
		t.Fatalf("unexpected inline policy: %+v", pol)
	}
}

func TestLoadRejectsBothPolicyFileAndPolicyJSON(t *testing.T) {
	t.Setenv("CALLHOME_POLICY_FILE", "/tmp/policy.json")
	t.Setenv("CALLHOME_POLICY_JSON", `{"name":"private"}`)

	if _, err := Load(); err == nil {
		t.Fatalf("expected error when both CALLHOME_POLICY_FILE and CALLHOME_POLICY_JSON are set")
	}
}

func TestLoadWebhookConfigValidation(t *testing.T) {
	t.Setenv("CALLHOME_WEBHOOK_URL", "https://hooks.example.com/ingest")
	t.Setenv("CALLHOME_WEBHOOK_SECRET", "s3cr3t")
	t.Setenv("CALLHOME_WEBHOOK_FILTER", "persistent")
	t.Setenv("CALLHOME_WEBHOOK_TIMEOUT_MS", "2500")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load valid webhook config: %v", err)
	}
	if cfg.WebhookURL != "https://hooks.example.com/ingest" || cfg.WebhookSecret != "s3cr3t" || cfg.WebhookFilter != "persistent" || cfg.WebhookTimeout.Milliseconds() != 2500 {
		t.Fatalf("unexpected webhook config: %+v", cfg)
	}

	t.Setenv("CALLHOME_WEBHOOK_URL", "ftp://hooks.example.com/bad")
	if _, err := Load(); err == nil {
		t.Fatalf("expected error for non-http webhook URL")
	}

	t.Setenv("CALLHOME_WEBHOOK_URL", "https://hooks.example.com/ingest")
	t.Setenv("CALLHOME_WEBHOOK_FILTER", "invalid")
	if _, err := Load(); err == nil {
		t.Fatalf("expected error for invalid CALLHOME_WEBHOOK_FILTER")
	}

	t.Setenv("CALLHOME_WEBHOOK_FILTER", "all")
	t.Setenv("CALLHOME_WEBHOOK_TIMEOUT_MS", "50")
	if _, err := Load(); err == nil {
		t.Fatalf("expected error for out-of-range CALLHOME_WEBHOOK_TIMEOUT_MS")
	}
}
