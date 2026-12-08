package config

import "testing"

func TestParseCAARecords(t *testing.T) {
	raw := `0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345; validationmethods=dns-01"|0 issuewild "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345; validationmethods=dns-01"`
	got, err := ParseCAARecords(raw)
	if err != nil {
		t.Fatalf("ParseCAARecords: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 CAA records, got %d: %+v", len(got), got)
	}
	if got[0].Flag != 0 || got[0].Tag != "issue" || got[0].Value != "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345; validationmethods=dns-01" {
		t.Fatalf("unexpected CAA[0]: %+v", got[0])
	}
	if got[1].Tag != "issuewild" {
		t.Fatalf("unexpected CAA[1]: %+v", got[1])
	}

	deny, err := ParseCAARecords(`0 issue ";"`)
	if err != nil || len(deny) != 1 || deny[0].Value != ";" {
		t.Fatalf("unexpected deny-all CAA: %+v err=%v", deny, err)
	}

	for _, bad := range []string{
		`0 issue`,
		`999 issue "letsencrypt.org"`,
		`0 bad-tag "letsencrypt.org"`,
	} {
		if _, err := ParseCAARecords(bad); err == nil {
			t.Fatalf("expected ParseCAARecords(%q) to fail", bad)
		}
	}
}
