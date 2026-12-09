package policy

import (
	"testing"
)

func TestValidateAndNormalizeRule_DisallowedHeadersAndOctetStreamPolicy(t *testing.T) {
	// AnonymousPolicy strips policy-disallowed headers and forces Content-Disposition on octet-stream.
	anon := AnonymousPolicy()
	rule, enforced, err := ValidateAndNormalizeRule(
		"r_anon",
		RuleMatch{},
		RuleResponse{
			Status: 200,
			Headers: map[string]string{
				"Content-Type":        "application/octet-stream",
				"Set-Cookie":          "sid=1",
				"Refresh":             "0; url=https://example.com",
				"Content-Disposition": "inline",
				"Transfer-Encoding":   "chunked",
				"X-Custom":            "kept",
			},
			Body: "raw",
		},
		anon,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := rule.Headers["Set-Cookie"]; ok {
		t.Fatalf("expected Set-Cookie stripped on anonymous policy")
	}
	if _, ok := rule.Headers["Refresh"]; ok {
		t.Fatalf("expected Refresh stripped on anonymous policy")
	}
	if _, ok := rule.Headers["Transfer-Encoding"]; ok {
		t.Fatalf("expected hop-by-hop Transfer-Encoding stripped")
	}
	if got := rule.Headers["Content-Disposition"]; got != "attachment" {
		t.Fatalf("expected forced attachment disposition on anonymous policy, got %q", got)
	}
	if got := rule.Headers["X-Custom"]; got != "kept" {
		t.Fatalf("expected X-Custom preserved, got %q", got)
	}
	if len(enforced) == 0 {
		t.Fatalf("expected enforced headers recorded")
	}

	// Custom self-hosted policy override can allow Set-Cookie/Refresh/Content-Disposition while
	// hop-by-hop headers remain unconditionally stripped.
	ov, err := ParseOverrideJSON([]byte(`{
		"name": "self-hosted",
		"disallowed_response_headers": [],
		"force_attachment_on_octet_stream": false,
		"force_security_headers": {}
	}`))
	if err != nil {
		t.Fatalf("ParseOverrideJSON: %v", err)
	}
	customPol, err := ApplyOverride(anon, ov)
	if err != nil {
		t.Fatalf("ApplyOverride: %v", err)
	}
	rule2, _, err := ValidateAndNormalizeRule(
		"r_custom",
		RuleMatch{},
		RuleResponse{
			Status: 200,
			Headers: map[string]string{
				"Content-Type":        "application/octet-stream",
				"Set-Cookie":          "sid=1; Path=/",
				"Refresh":             "0; url=https://example.com",
				"Content-Disposition": "inline; filename=test.bin",
				"Connection":          "keep-alive",
				"Content-Length":      "999",
			},
			Body: "raw",
		},
		customPol,
	)
	if err != nil {
		t.Fatalf("unexpected error on custom policy: %v", err)
	}
	if got := rule2.Headers["Set-Cookie"]; got != "sid=1; Path=/" {
		t.Fatalf("expected Set-Cookie allowed on custom policy, got %q", got)
	}
	if got := rule2.Headers["Refresh"]; got != "0; url=https://example.com" {
		t.Fatalf("expected Refresh allowed on custom policy, got %q", got)
	}
	if got := rule2.Headers["Content-Disposition"]; got != "inline; filename=test.bin" {
		t.Fatalf("expected inline Content-Disposition preserved, got %q", got)
	}
	if _, ok := rule2.Headers["Connection"]; ok {
		t.Fatalf("expected hop-by-hop Connection always stripped")
	}
	if _, ok := rule2.Headers["Content-Length"]; ok {
		t.Fatalf("expected hop-by-hop Content-Length always stripped")
	}

	// Relaxing disallowed_response_headers while keeping forced headers must replace caller headers
	// case-insensitively instead of emitting duplicate keys.
	ovForced, err := ParseOverrideJSON([]byte(`{
		"name": "partial-override",
		"disallowed_response_headers": []
	}`))
	if err != nil {
		t.Fatalf("ParseOverrideJSON(partial): %v", err)
	}
	partialPol, err := ApplyOverride(anon, ovForced)
	if err != nil {
		t.Fatalf("ApplyOverride(partial): %v", err)
	}
	rule3, _, err := ValidateAndNormalizeRule(
		"r_dedup",
		RuleMatch{},
		RuleResponse{
			Status: 200,
			Headers: map[string]string{
				"Content-Type":           "application/octet-stream",
				"content-disposition":    "inline",
				"x-content-type-options": "allow-sniff",
			},
			Body: "raw",
		},
		partialPol,
	)
	if err != nil {
		t.Fatalf("unexpected error on partial policy: %v", err)
	}
	if _, dup := rule3.Headers["content-disposition"]; dup {
		t.Fatalf("expected lowercase content-disposition replaced by forced header, got %+v", rule3.Headers)
	}
	if got := rule3.Headers["Content-Disposition"]; got != "attachment" {
		t.Fatalf("expected forced Content-Disposition=attachment, got %q", got)
	}
	if _, dup := rule3.Headers["x-content-type-options"]; dup {
		t.Fatalf("expected lowercase x-content-type-options replaced by forced header, got %+v", rule3.Headers)
	}
	if got := rule3.Headers["X-Content-Type-Options"]; got != "nosniff" {
		t.Fatalf("expected forced X-Content-Type-Options=nosniff, got %q", got)
	}
}

func TestValidateAndNormalizeRule_EchoAndPathExact(t *testing.T) {
	pol := AnonymousPolicy()

	echoRule, _, err := ValidateAndNormalizeRule(
		"r_echo",
		RuleMatch{PathExact: "/reflect"},
		RuleResponse{Status: 200, Echo: true},
		pol,
	)
	if err != nil {
		t.Fatalf("unexpected echo rule error: %v", err)
	}
	if !echoRule.Echo {
		t.Fatalf("expected Echo=true")
	}
	if echoRule.ContentType != "application/json" {
		t.Fatalf("expected application/json default content type for echo, got %q", echoRule.ContentType)
	}
	if echoRule.Match.PathExact != "/reflect" {
		t.Fatalf("expected path_exact=/reflect, got %q", echoRule.Match.PathExact)
	}

	if _, _, err := ValidateAndNormalizeRule("r_bad1", RuleMatch{}, RuleResponse{Status: 200, Echo: true, Body: "x"}, pol); err == nil {
		t.Fatalf("expected error combining echo=true and body")
	}
	if _, _, err := ValidateAndNormalizeRule("r_bad2", RuleMatch{PathPrefix: "/", PathExact: "/a"}, RuleResponse{Status: 200}, pol); err == nil {
		t.Fatalf("expected error combining path_prefix and path_exact")
	}
	if _, _, err := ValidateAndNormalizeRule("r_bad3", RuleMatch{PathExact: "no-leading-slash"}, RuleResponse{Status: 200}, pol); err == nil {
		t.Fatalf("expected error for path_exact without leading slash")
	}
	if _, _, err := ValidateAndNormalizeRule("r_bad4", RuleMatch{PathExact: "/.well-known/acme-challenge/tok"}, RuleResponse{Status: 200}, pol); err == nil {
		t.Fatalf("expected error for ACME path_exact")
	}
}

func TestValidateAndNormalizeDNSRule_LabelSuffix(t *testing.T) {
	pol := AnonymousPolicy()

	rule, err := ValidateAndNormalizeDNSRule(
		"dns_suffix",
		DNSRuleMatch{LabelSuffix: ".Rebind."},
		DNSRuleResponse{Type: "TXT", Values: []string{"ok"}},
		pol,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rule.Match.LabelSuffix != "rebind" {
		t.Fatalf("expected normalized label_suffix=rebind, got %q", rule.Match.LabelSuffix)
	}

	if _, err := ValidateAndNormalizeDNSRule("dns_both", DNSRuleMatch{Label: "a", LabelSuffix: "b"}, DNSRuleResponse{Type: "TXT", Values: []string{"ok"}}, pol); err == nil {
		t.Fatalf("expected error combining label and label_suffix")
	}
	if _, err := ValidateAndNormalizeDNSRule("dns_acme", DNSRuleMatch{LabelSuffix: "_acme-challenge"}, DNSRuleResponse{Type: "TXT", Values: []string{"ok"}}, pol); err == nil {
		t.Fatalf("expected error for reserved _acme-challenge label_suffix")
	}
	if _, err := ValidateAndNormalizeDNSRule("dns_empty_seg", DNSRuleMatch{LabelSuffix: "a..b"}, DNSRuleResponse{Type: "TXT", Values: []string{"ok"}}, pol); err == nil {
		t.Fatalf("expected error for empty segment in label_suffix")
	}
}
