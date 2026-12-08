package policy

import (
	"strings"
	"testing"
)

func TestValidateAndNormalizeRule_SecurityGuardrails(t *testing.T) {
	pol := AnonymousPolicy()

	// Valid JSON rule gets forced security headers and strips Set-Cookie.
	rule, enforced, err := ValidateAndNormalizeRule("rul_1", RuleMatch{Label: "webhook"}, RuleResponse{
		Status: 201,
		Headers: map[string]string{
			"Content-Type":            "application/json",
			"Set-Cookie":              "session=evil",
			"Refresh":                 "0; url=http://169.254.169.254/",
			"Content-Security-Policy": "default-src *",
			"X-Custom":                "ok",
		},
		Body:    `{"ok":true}`,
		DelayMs: 50,
	}, pol)
	if err != nil {
		t.Fatalf("expected valid rule, got error: %v", err)
	}
	if rule.Headers["Content-Security-Policy"] != "sandbox; default-src 'none'" {
		t.Fatalf("CSP was not forced: %q", rule.Headers["Content-Security-Policy"])
	}
	if rule.Headers["X-Content-Type-Options"] != "nosniff" {
		t.Fatalf("nosniff missing")
	}
	if _, hasCookie := rule.Headers["Set-Cookie"]; hasCookie {
		t.Fatalf("Set-Cookie should have been stripped")
	}
	if _, hasRefresh := rule.Headers["Refresh"]; hasRefresh {
		t.Fatalf("Refresh should have been stripped")
	}
	if len(enforced) == 0 {
		t.Fatalf("expected enforced header annotations")
	}

	// ACME HTTP-01 challenge paths are reserved and cannot be targeted by mock rules.
	for _, p := range []string{
		"/.well-known/acme-challenge",
		"/.well-known/acme-challenge/",
		"/.well-known/acme-challenge/token123",
		"//.well-known/acme-challenge/token123",
		"/foo/../.well-known/acme-challenge/token123",
	} {
		if _, _, err := ValidateAndNormalizeRule("rul_acme", RuleMatch{PathPrefix: p}, RuleResponse{
			Status: 200,
			Body:   "challenge-token",
		}, pol); err == nil {
			t.Fatalf("expected ACME path_prefix %q to be rejected", p)
		}
	}

	// HTML and SVG blocked on anonymous tier.
	for _, ct := range []string{"text/html", "text/html; charset=utf-8", "image/svg+xml", "application/javascript"} {
		_, _, err := ValidateAndNormalizeRule("rul_bad_ct", RuleMatch{}, RuleResponse{
			Status:  200,
			Headers: map[string]string{"Content-Type": ct},
			Body:    "<script>alert(1)</script>",
		}, pol)
		if err == nil {
			t.Fatalf("expected content type %q to be rejected", ct)
		}
	}

	// Body size and delay caps enforced.
	if _, _, err := ValidateAndNormalizeRule("rul_big", RuleMatch{}, RuleResponse{
		Status: 200,
		Body:   strings.Repeat("a", pol.MaxResponseBodyBytes+1),
	}, pol); err == nil {
		t.Fatalf("expected oversized response body to be rejected")
	}
	if _, _, err := ValidateAndNormalizeRule("rul_slow", RuleMatch{}, RuleResponse{
		Status:  200,
		DelayMs: pol.MaxResponseDelayMs + 1,
	}, pol); err == nil {
		t.Fatalf("expected oversized delay_ms to be rejected")
	}
}

func TestValidateRedirectLocation_BlocksPrivateAndAlternateEncodings(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1/admin",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]/",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://10.0.0.1/",
		"http://172.16.0.5/",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		"http://0.0.0.0/",
		"http://2130706433/",
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://127.1/",
		"http://localhost:8080/",
		"http://metadata.google.internal/",
		"http://service.local/",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"javascript:alert(1)",
		"//169.254.169.254/latest/meta-data/",
		"/\\evil.com",
	}
	for _, loc := range blocked {
		if err := ValidateRedirectLocation(loc); err == nil {
			t.Fatalf("expected redirect %q to be blocked", loc)
		}
	}

	allowed := []string{
		"/next-step",
		"https://example.com/callback",
		"http://93.184.216.34/ok",
	}
	for _, loc := range allowed {
		if err := ValidateRedirectLocation(loc); err != nil {
			t.Fatalf("expected redirect %q to be allowed, got: %v", loc, err)
		}
	}
}

func TestIPBucketAndRedaction(t *testing.T) {
	if got := IPBucket("203.0.113.42"); got != "203.0.113.42" {
		t.Fatalf("ipv4 bucket = %q", got)
	}
	b1 := IPBucket("2001:db8:abcd:12::1")
	b2 := IPBucket("2001:db8:abcd:12::dead:beef")
	if b1 != b2 || b1 != "2001:db8:abcd:12::/64" {
		t.Fatalf("ipv6 /64 bucketing mismatch: %q vs %q", b1, b2)
	}

	hdrs := RedactHeaders([]HeaderPair{
		{Name: "Authorization", Value: "Bearer super-secret"},
		{Name: "Cookie", Value: "sid=123"},
		{Name: "X-Trace-Id", Value: "abc"},
	}, true)
	if !strings.HasPrefix(hdrs[0].Value, "redacted:sha256:") || strings.Contains(hdrs[0].Value, "super-secret") {
		t.Fatalf("Authorization not redacted: %q", hdrs[0].Value)
	}
	if !strings.HasPrefix(hdrs[1].Value, "redacted:sha256:") {
		t.Fatalf("Cookie not redacted: %q", hdrs[1].Value)
	}
	if hdrs[2].Value != "abc" {
		t.Fatalf("non-sensitive header altered: %q", hdrs[2].Value)
	}
}
