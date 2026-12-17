package policy

import (
	"strings"
	"testing"
)

func TestValidateAndNormalizeDNSRule_PublicTierAllowed(t *testing.T) {
	pol := AnonymousPolicy()

	// 1. TXT shorthand with default TTL.
	rule, err := ValidateAndNormalizeDNSRule("drul_txt", DNSRuleMatch{Label: "_dmarc"}, DNSRuleResponse{
		Type:   "TXT",
		Values: []string{"v=DMARC1; p=none"},
	}, pol)
	if err != nil {
		t.Fatalf("expected valid TXT rule, got %v", err)
	}
	if rule.TTLSeconds != 5 || len(rule.Steps) != 1 || len(rule.Steps[0]) != 1 || rule.Steps[0][0].Value != "v=DMARC1; p=none" {
		t.Fatalf("unexpected normalized TXT rule: %+v", rule)
	}

	// 2. Multi-IP public A with explicit TTL.
	rule, err = ValidateAndNormalizeDNSRule("drul_a", DNSRuleMatch{Label: "multi", QType: "a"}, DNSRuleResponse{
		Type:       "A",
		Values:     []string{"93.184.216.34", "93.184.216.35"},
		TTLSeconds: 60,
	}, pol)
	if err != nil {
		t.Fatalf("expected valid public A rule, got %v", err)
	}
	if rule.Match.QType != "A" || rule.TTLSeconds != 60 || len(rule.Steps[0]) != 2 {
		t.Fatalf("unexpected normalized A rule: %+v", rule)
	}

	// 3. Public AAAA.
	rule, err = ValidateAndNormalizeDNSRule("drul_aaaa", DNSRuleMatch{Label: "v6only"}, DNSRuleResponse{
		Type:       "AAAA",
		Values:     []string{"2606:2800:220:1:248:1893:25c8:1946"},
		TTLSeconds: 300,
	}, pol)
	if err != nil {
		t.Fatalf("expected valid public AAAA rule, got %v", err)
	}
	if rule.Steps[0][0].Value != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("unexpected AAAA value: %+v", rule)
	}

	// 4. Public CNAME.
	rule, err = ValidateAndNormalizeDNSRule("drul_cname", DNSRuleMatch{Label: "alias"}, DNSRuleResponse{
		Type:   "CNAME",
		Values: []string{"Target.Example.COM"},
	}, pol)
	if err != nil {
		t.Fatalf("expected valid public CNAME rule, got %v", err)
	}
	if rule.Steps[0][0].Value != "target.example.com." {
		t.Fatalf("expected canonical FQDN, got %q", rule.Steps[0][0].Value)
	}

	// 5. Public MX shorthand (explicit and default priority).
	rule, err = ValidateAndNormalizeDNSRule("drul_mx", DNSRuleMatch{Label: "mail"}, DNSRuleResponse{
		Type:   "MX",
		Values: []string{"10 mx1.example.com", "mx2.example.com."},
	}, pol)
	if err != nil {
		t.Fatalf("expected valid public MX rule, got %v", err)
	}
	if len(rule.Steps[0]) != 2 || rule.Steps[0][0].Priority != 10 || rule.Steps[0][0].Value != "mx1.example.com." || rule.Steps[0][1].Priority != 10 || rule.Steps[0][1].Value != "mx2.example.com." {
		t.Fatalf("unexpected normalized MX rule: %+v", rule)
	}

	// 6. NXDOMAIN and NODATA.
	for _, rt := range []string{"NXDOMAIN", "NODATA"} {
		rule, err = ValidateAndNormalizeDNSRule("drul_"+strings.ToLower(rt), DNSRuleMatch{Label: "empty"}, DNSRuleResponse{
			Type:       rt,
			TTLSeconds: 1,
		}, pol)
		if err != nil {
			t.Fatalf("expected valid %s rule, got %v", rt, err)
		}
		if rule.Steps[0][0].Type != rt {
			t.Fatalf("expected %s, got %+v", rt, rule)
		}
	}
}

func TestValidateAndNormalizeDNSRule_PublicTierGuardrails(t *testing.T) {
	pol := AnonymousPolicy()

	blockedA := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"0.1.2.3",
		"192.0.0.1",
		"198.18.0.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
	}
	for _, ip := range blockedA {
		if _, err := ValidateAndNormalizeDNSRule("drul_bad_a", DNSRuleMatch{}, DNSRuleResponse{
			Type:   "A",
			Values: []string{ip},
		}, pol); err == nil {
			t.Fatalf("expected private/special A answer %q to be rejected on anonymous tier", ip)
		}
	}

	blockedAAAA := []string{
		"::1",
		"::",
		"fe80::1",
		"fc00::1",
		"fd00:ec2::254",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"::ffff:192.168.1.10",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::1",
		"::127.0.0.1",
		"::169.254.169.254",
		"100::1",
	}
	for _, ip := range blockedAAAA {
		if _, err := ValidateAndNormalizeDNSRule("drul_bad_aaaa", DNSRuleMatch{}, DNSRuleResponse{
			Type:   "AAAA",
			Values: []string{ip},
		}, pol); err == nil {
			t.Fatalf("expected private/special AAAA answer %q to be rejected on anonymous tier", ip)
		}
	}

	blockedHosts := []string{
		"localhost",
		"sub.localhost",
		"metadata.google.internal",
		"printer.local",
		"host.localdomain",
		"1.0.0.127.in-addr.arpa",
		"metadata",
		"127.0.0.1",
		"2130706433",
		"0x7f000001",
	}
	for _, host := range blockedHosts {
		if _, err := ValidateAndNormalizeDNSRule("drul_bad_cname", DNSRuleMatch{}, DNSRuleResponse{
			Type:   "CNAME",
			Values: []string{host},
		}, pol); err == nil {
			t.Fatalf("expected CNAME target %q to be rejected on anonymous tier", host)
		}
		if _, err := ValidateAndNormalizeDNSRule("drul_bad_mx", DNSRuleMatch{}, DNSRuleResponse{
			Type:   "MX",
			Values: []string{"10 " + host},
		}, pol); err == nil {
			t.Fatalf("expected MX target %q to be rejected on anonymous tier", host)
		}
	}

	// Reserved ACME DNS-01 challenge labels must always be rejected.
	for _, lbl := range []string{"_acme-challenge", "_acme-challenge.sub", "sub._acme-challenge"} {
		if _, err := ValidateAndNormalizeDNSRule("drul_acme", DNSRuleMatch{Label: lbl}, DNSRuleResponse{
			Type:   "TXT",
			Values: []string{"fake-acme-token"},
		}, pol); err == nil {
			t.Fatalf("expected reserved ACME label %q to be rejected", lbl)
		}
	}

	// CAA records must be rejected on anonymous tier.
	if _, err := ValidateAndNormalizeDNSRule("drul_caa_anon", DNSRuleMatch{Label: "docs"}, DNSRuleResponse{
		Type:   "CAA",
		Values: []string{`0 issue "letsencrypt.org"`},
	}, pol); err == nil {
		t.Fatalf("expected CAA rule to be rejected on anonymous tier")
	}

	// Rebinding primitives must all be rejected on anonymous tier.
	if _, err := ValidateAndNormalizeDNSRule("drul_seq", DNSRuleMatch{}, DNSRuleResponse{
		Sequence: [][]DNSRecord{
			{{Type: "A", Value: "93.184.216.34"}},
			{{Type: "A", Value: "93.184.216.35"}},
		},
	}, pol); err == nil {
		t.Fatalf("expected multi-step sequence to be rejected on anonymous tier")
	}
	if _, err := ValidateAndNormalizeDNSRule("drul_hit", DNSRuleMatch{HitNumber: 1}, DNSRuleResponse{
		Type:   "A",
		Values: []string{"93.184.216.34"},
	}, pol); err == nil {
		t.Fatalf("expected hit_number to be rejected on anonymous tier")
	}
	if _, err := ValidateAndNormalizeDNSRule("drul_maxhits", DNSRuleMatch{}, DNSRuleResponse{
		Type:    "A",
		Values:  []string{"93.184.216.34"},
		MaxHits: 1,
	}, pol); err == nil {
		t.Fatalf("expected max_hits to be rejected on anonymous tier")
	}

	// TTL bounds, record exclusivity, and type mismatches.
	if _, err := ValidateAndNormalizeDNSRule("drul_ttl_hi", DNSRuleMatch{}, DNSRuleResponse{
		Type:       "TXT",
		Values:     []string{"ok"},
		TTLSeconds: 301,
	}, pol); err == nil {
		t.Fatalf("expected ttl_seconds > 300 to be rejected")
	}
	if _, err := ValidateAndNormalizeDNSRule("drul_ttl_neg", DNSRuleMatch{}, DNSRuleResponse{
		Type:       "TXT",
		Values:     []string{"ok"},
		TTLSeconds: -1,
	}, pol); err == nil {
		t.Fatalf("expected negative ttl_seconds to be rejected")
	}
	if _, err := ValidateAndNormalizeDNSRule("drul_mix", DNSRuleMatch{}, DNSRuleResponse{
		Records: []DNSRecord{
			{Type: "CNAME", Value: "target.example.com"},
			{Type: "A", Value: "93.184.216.34"},
		},
	}, pol); err == nil {
		t.Fatalf("expected CNAME combined with A in same step to be rejected")
	}
	if _, err := ValidateAndNormalizeDNSRule("drul_mismatch", DNSRuleMatch{QType: "TXT"}, DNSRuleResponse{
		Type:   "A",
		Values: []string{"93.184.216.34"},
	}, pol); err == nil {
		t.Fatalf("expected match.qtype TXT with A response to be rejected")
	}
	if _, err := ValidateAndNormalizeDNSRule("drul_big_txt", DNSRuleMatch{}, DNSRuleResponse{
		Type:   "TXT",
		Values: []string{strings.Repeat("x", maxDNSTXTRecordBytes+1)},
	}, pol); err == nil {
		t.Fatalf("expected oversized TXT record to be rejected")
	}
}

func TestValidateAndNormalizeDNSRule_AuthenticatedTierAllowsPrivateAndRebinding(t *testing.T) {
	pol := AnonymousPolicy()
	pol.Name = "authenticated"
	pol.AllowPrivateDNSAnswers = true
	pol.AllowDNSRebinding = true
	pol.AllowInboxACMEChallenge = true
	pol.AllowInboxCAA = true

	// Internal/relaxed tier permits inbox-scoped _acme-challenge labels and CAA records.
	acmeRule, err := ValidateAndNormalizeDNSRule("drul_acme_ok", DNSRuleMatch{Label: "_acme-challenge.docs"}, DNSRuleResponse{
		Type:   "TXT",
		Values: []string{"acme-validation-token"},
	}, pol)
	if err != nil || acmeRule.Match.Label != "_acme-challenge.docs" {
		t.Fatalf("expected inbox _acme-challenge rule to succeed: rule=%+v err=%v", acmeRule, err)
	}
	caaRule, err := ValidateAndNormalizeDNSRule("drul_caa_ok", DNSRuleMatch{Label: "docs", QType: "CAA"}, DNSRuleResponse{
		Type:   "CAA",
		Values: []string{`0 issue "letsencrypt.org"`, `0 issue ";"`},
	}, pol)
	if err != nil || len(caaRule.Steps) != 1 || len(caaRule.Steps[0]) != 2 || caaRule.Steps[0][0].Value != `0 issue "letsencrypt.org"` {
		t.Fatalf("expected CAA rule to normalize: rule=%+v err=%v", caaRule, err)
	}
	for _, badCAA := range []string{"", "999 issue letsencrypt.org", "0 bad-tag letsencrypt.org", "0 issue"} {
		if _, err := ValidateAndNormalizeDNSRule("drul_caa_bad", DNSRuleMatch{Label: "docs"}, DNSRuleResponse{
			Type:   "CAA",
			Values: []string{badCAA},
		}, pol); err == nil {
			t.Fatalf("expected malformed CAA value %q to be rejected", badCAA)
		}
	}

	rule, err := ValidateAndNormalizeDNSRule("drul_rebind", DNSRuleMatch{Label: "rebind", QType: "A"}, DNSRuleResponse{
		TTLSeconds: 1,
		MaxHits:    4,
		Sequence: [][]DNSRecord{
			{{Type: "A", Value: "93.184.216.34"}},
			{{Type: "A", Value: "169.254.169.254"}},
		},
	}, pol)
	if err != nil {
		t.Fatalf("expected authenticated rebinding rule to succeed, got %v", err)
	}
	if len(rule.Steps) != 2 || rule.Steps[1][0].Value != "169.254.169.254" || rule.MaxHits != 4 {
		t.Fatalf("unexpected authenticated rebinding rule: %+v", rule)
	}

	if _, err := ValidateAndNormalizeDNSRule("drul_v6_imds", DNSRuleMatch{}, DNSRuleResponse{
		Type:   "AAAA",
		Values: []string{"fd00:ec2::254", "::ffff:169.254.169.254"},
	}, pol); err != nil {
		t.Fatalf("expected authenticated private/IMDS AAAA rule to succeed, got %v", err)
	}

	if _, err := ValidateAndNormalizeDNSRule("drul_cname_int", DNSRuleMatch{}, DNSRuleResponse{
		Type:   "CNAME",
		Values: []string{"metadata.google.internal"},
	}, pol); err != nil {
		t.Fatalf("expected authenticated internal CNAME rule to succeed, got %v", err)
	}
}
