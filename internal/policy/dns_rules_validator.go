package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	defaultDNSTTLSeconds = 5
	maxDNSRuleSteps      = 10
	maxDNSRecordsPerStep = 16
	maxDNSTXTRecordBytes = 512
	maxDNSTXTStepBytes   = 1024
)

var (
	ietfProtocolPrefix   = netip.MustParsePrefix("192.0.0.0/24")
	ipv4ReservedPrefix   = netip.MustParsePrefix("240.0.0.0/4")
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	ipv4TranslatedPrefix = netip.MustParsePrefix("::ffff:0:0:0/96")
	ipv4CompatPrefix     = netip.MustParsePrefix("::/96")
	discardIPv6Prefix    = netip.MustParsePrefix("100::/64")
)

// DNSRuleMatch specifies which incoming DNS queries match a custom DNS rule.
type DNSRuleMatch struct {
	Label       string `json:"label,omitempty" jsonschema:"Optional exact probe label (e.g. 'verify', '_dmarc', or 'a.b') to match; omit to match any query for the inbox"`
	LabelSuffix string `json:"label_suffix,omitempty" jsonschema:"Optional trailing DNS label suffix to match on dot boundaries (e.g. 'rebind' matches 'rebind' and 'data.rebind'; mutually exclusive with label)"`
	QType       string `json:"qtype,omitempty" jsonschema:"Optional DNS query type to match (A, AAAA, TXT, CNAME, MX, CAA); omit to infer from response records"`
	HitNumber   int    `json:"hit_number,omitempty" jsonschema:"Optional 1-based query hit number for this rule (requires tier with DNS rebinding enabled)"`
}

// DNSRecord defines a single authoritative DNS answer record (or DEFAULT/NXDOMAIN/NODATA).
type DNSRecord struct {
	Type     string `json:"type" jsonschema:"DNS record type: A, AAAA, TXT, CNAME, MX, CAA, DEFAULT, NXDOMAIN, or NODATA"`
	Value    string `json:"value,omitempty" jsonschema:"Record value: IPv4 for A, IPv6 for AAAA, string for TXT, hostname for CNAME/MX, '<flag> <tag> \"<value>\"' for CAA; omit for DEFAULT/NXDOMAIN/NODATA"`
	Priority int    `json:"priority,omitempty" jsonschema:"MX preference/priority (1-65535, default 10 for MX records)"`
}

// DNSRuleResponse defines the authoritative DNS answer returned when a rule matches.
type DNSRuleResponse struct {
	Type       string        `json:"type,omitempty" jsonschema:"Shorthand record type (A, AAAA, TXT, CNAME, MX, CAA, DEFAULT, NXDOMAIN, NODATA) paired with values"`
	Values     []string      `json:"values,omitempty" jsonschema:"Shorthand record values for type (e.g. multiple IPs for A/AAAA, TXT strings, '10 mx.example.com' for MX, or '0 issue \"letsencrypt.org\"' for CAA)"`
	Records    []DNSRecord   `json:"records,omitempty" jsonschema:"Explicit list of DNS records to return in the answer section"`
	Sequence   [][]DNSRecord `json:"sequence,omitempty" jsonschema:"Ordered list of answer sets to cycle through across successive matching queries (requires tier with DNS rebinding enabled)"`
	TTLSeconds int           `json:"ttl_seconds,omitempty" jsonschema:"DNS record TTL in seconds (1 to 300, default 5)"`
	MaxHits    int           `json:"max_hits,omitempty" jsonschema:"Optional max matching queries before falling back to default DNS behavior (requires tier with DNS rebinding enabled)"`
}

// NormalizedDNSRule is a policy-validated DNS rule stored in Valkey.
type NormalizedDNSRule struct {
	ID         string        `json:"id"`
	Match      DNSRuleMatch  `json:"match"`
	TTLSeconds int           `json:"ttl_seconds"`
	MaxHits    int           `json:"max_hits,omitempty"`
	Steps      [][]DNSRecord `json:"steps"`
}

// ValidateAndNormalizeDNSRule validates a custom authoritative DNS rule against the active TierPolicy.
func ValidateAndNormalizeDNSRule(id string, match DNSRuleMatch, resp DNSRuleResponse, pol TierPolicy) (NormalizedDNSRule, error) {
	if strings.TrimSpace(id) == "" || len(id) > 64 || strings.ContainsAny(id, " \t\r\n") {
		return NormalizedDNSRule{}, fmt.Errorf("invalid rule_id %q", id)
	}

	match.Label = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(match.Label), "."))
	match.LabelSuffix = strings.ToLower(strings.Trim(strings.TrimSpace(match.LabelSuffix), "."))
	if match.Label != "" && match.LabelSuffix != "" {
		return NormalizedDNSRule{}, fmt.Errorf("specify either match.label or match.label_suffix, not both")
	}
	if match.Label != "" {
		for _, seg := range strings.Split(match.Label, ".") {
			if !pol.AllowInboxACMEChallenge && seg == "_acme-challenge" {
				return NormalizedDNSRule{}, fmt.Errorf("match.label %q uses reserved ACME DNS-01 label _acme-challenge", match.Label)
			}
		}
	}
	if match.LabelSuffix != "" {
		for _, seg := range strings.Split(match.LabelSuffix, ".") {
			if seg == "" {
				return NormalizedDNSRule{}, fmt.Errorf("invalid match.label_suffix %q", match.LabelSuffix)
			}
			if !pol.AllowInboxACMEChallenge && seg == "_acme-challenge" {
				return NormalizedDNSRule{}, fmt.Errorf("match.label_suffix %q uses reserved ACME DNS-01 label _acme-challenge", match.LabelSuffix)
			}
		}
	}
	if match.QType != "" {
		qt := strings.ToUpper(strings.TrimSpace(match.QType))
		switch qt {
		case "A", "AAAA", "TXT", "CNAME", "MX":
			match.QType = qt
		case "CAA":
			if !pol.AllowInboxCAA {
				return NormalizedDNSRule{}, fmt.Errorf("CAA DNS rules are disallowed on the %s tier", pol.Name)
			}
			match.QType = qt
		default:
			return NormalizedDNSRule{}, fmt.Errorf("unsupported match.qtype %q (allowed: A, AAAA, TXT, CNAME, MX, CAA)", match.QType)
		}
	}

	maxHitsLimit := pol.MaxInteractionsPerInbox
	if maxHitsLimit <= 0 {
		maxHitsLimit = 200
	}
	if match.HitNumber < 0 || match.HitNumber > maxHitsLimit {
		return NormalizedDNSRule{}, fmt.Errorf("match.hit_number must be between 0 and %d", maxHitsLimit)
	}
	if match.HitNumber > 0 && !pol.AllowDNSRebinding {
		return NormalizedDNSRule{}, fmt.Errorf("match.hit_number is disallowed on the %s tier", pol.Name)
	}
	if resp.MaxHits < 0 || resp.MaxHits > maxHitsLimit {
		return NormalizedDNSRule{}, fmt.Errorf("response.max_hits must be between 0 and %d", maxHitsLimit)
	}
	if resp.MaxHits > 0 && !pol.AllowDNSRebinding {
		return NormalizedDNSRule{}, fmt.Errorf("response.max_hits is disallowed on the %s tier", pol.Name)
	}

	minTTL := pol.MinDNSTTLSeconds
	if minTTL <= 0 {
		minTTL = 1
	}
	maxTTL := pol.MaxDNSTTLSeconds
	if maxTTL <= 0 {
		maxTTL = 300
	}
	ttl := resp.TTLSeconds
	if ttl == 0 {
		ttl = defaultDNSTTLSeconds
		if ttl < minTTL {
			ttl = minTTL
		}
		if ttl > maxTTL {
			ttl = maxTTL
		}
	}
	if ttl < minTTL || ttl > maxTTL {
		return NormalizedDNSRule{}, fmt.Errorf("ttl_seconds must be between %d and %d", minTTL, maxTTL)
	}

	rawSteps, err := extractRawDNSSteps(resp)
	if err != nil {
		return NormalizedDNSRule{}, err
	}
	if len(rawSteps) > 1 && !pol.AllowDNSRebinding {
		return NormalizedDNSRule{}, fmt.Errorf("alternating DNS rebinding sequences are disallowed on the %s tier", pol.Name)
	}
	if len(rawSteps) > maxDNSRuleSteps {
		return NormalizedDNSRule{}, fmt.Errorf("sequence may contain at most %d steps", maxDNSRuleSteps)
	}

	normSteps := make([][]DNSRecord, 0, len(rawSteps))
	canAnswerQType := match.QType == ""
	for stepIdx, rawStep := range rawSteps {
		step, err := validateDNSStep(rawStep, pol)
		if err != nil {
			if len(rawSteps) > 1 {
				return NormalizedDNSRule{}, fmt.Errorf("sequence[%d]: %w", stepIdx, err)
			}
			return NormalizedDNSRule{}, err
		}
		if !canAnswerQType && stepCanAnswer(step, match.QType) {
			canAnswerQType = true
		}
		normSteps = append(normSteps, step)
	}
	if !canAnswerQType {
		return NormalizedDNSRule{}, fmt.Errorf("response records cannot answer match.qtype %s", match.QType)
	}

	return NormalizedDNSRule{
		ID:         id,
		Match:      match,
		TTLSeconds: ttl,
		MaxHits:    resp.MaxHits,
		Steps:      normSteps,
	}, nil
}

func extractRawDNSSteps(resp DNSRuleResponse) ([][]DNSRecord, error) {
	hasShorthand := strings.TrimSpace(resp.Type) != "" || len(resp.Values) > 0
	hasRecords := len(resp.Records) > 0
	hasSequence := len(resp.Sequence) > 0

	forms := 0
	if hasShorthand {
		forms++
	}
	if hasRecords {
		forms++
	}
	if hasSequence {
		forms++
	}
	if forms == 0 {
		return nil, fmt.Errorf("specify response.type (+ values), response.records, or response.sequence")
	}
	if forms > 1 {
		return nil, fmt.Errorf("specify only one of response.type/values, response.records, or response.sequence")
	}

	if hasSequence {
		return resp.Sequence, nil
	}
	if hasRecords {
		return [][]DNSRecord{resp.Records}, nil
	}

	recType := strings.ToUpper(strings.TrimSpace(resp.Type))
	if recType == "" {
		return nil, fmt.Errorf("response.type is required when response.values is provided")
	}
	if recType == "NXDOMAIN" || recType == "NODATA" || recType == "DEFAULT" {
		if len(resp.Values) > 0 {
			return nil, fmt.Errorf("%s response must not include values", recType)
		}
		return [][]DNSRecord{{{Type: recType}}}, nil
	}
	if len(resp.Values) == 0 {
		return nil, fmt.Errorf("response.values must contain at least one value for type %s", recType)
	}
	recs := make([]DNSRecord, 0, len(resp.Values))
	for _, rawVal := range resp.Values {
		if recType == "MX" {
			pref, host, err := parseMXShorthand(rawVal)
			if err != nil {
				return nil, err
			}
			recs = append(recs, DNSRecord{Type: "MX", Priority: pref, Value: host})
			continue
		}
		recs = append(recs, DNSRecord{Type: recType, Value: rawVal})
	}
	return [][]DNSRecord{recs}, nil
}

func parseMXShorthand(raw string) (int, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, "", fmt.Errorf("MX value cannot be empty")
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 1 {
		return 10, fields[0], nil
	}
	if len(fields) == 2 {
		pref, err := strconv.Atoi(fields[0])
		if err != nil || pref < 0 || pref > 65535 {
			return 0, "", fmt.Errorf("invalid MX priority %q (expected 0-65535)", fields[0])
		}
		return pref, fields[1], nil
	}
	return 0, "", fmt.Errorf("invalid MX value %q (expected 'hostname' or '<priority> <hostname>')", raw)
}

func validateDNSStep(rawStep []DNSRecord, pol TierPolicy) ([]DNSRecord, error) {
	if len(rawStep) == 0 {
		return nil, fmt.Errorf("answer step must contain at least one record")
	}
	if len(rawStep) > maxDNSRecordsPerStep {
		return nil, fmt.Errorf("answer step exceeds maximum of %d records", maxDNSRecordsPerStep)
	}

	out := make([]DNSRecord, 0, len(rawStep))
	txtTotalBytes := 0
	hasExclusive := false
	exclusiveType := ""

	for _, rec := range rawStep {
		rt := strings.ToUpper(strings.TrimSpace(rec.Type))
		switch rt {
		case "NXDOMAIN", "NODATA", "DEFAULT":
			if strings.TrimSpace(rec.Value) != "" {
				return nil, fmt.Errorf("%s record must not include a value", rt)
			}
			if rec.Priority != 0 {
				return nil, fmt.Errorf("%s record must not include priority", rt)
			}
			hasExclusive = true
			exclusiveType = rt
			out = append(out, DNSRecord{Type: rt})

		case "CNAME":
			if rec.Priority != 0 {
				return nil, fmt.Errorf("CNAME record must not include priority")
			}
			fqdn, err := validateDNSTargetHostname(rec.Value, !pol.AllowPrivateDNSAnswers, pol.Name)
			if err != nil {
				return nil, fmt.Errorf("invalid CNAME target: %w", err)
			}
			hasExclusive = true
			exclusiveType = "CNAME"
			out = append(out, DNSRecord{Type: "CNAME", Value: fqdn})

		case "A":
			if rec.Priority != 0 {
				return nil, fmt.Errorf("A record must not include priority")
			}
			val := strings.TrimSpace(rec.Value)
			addr, err := netip.ParseAddr(val)
			if err != nil || !addr.Is4() || addr.Zone() != "" {
				return nil, fmt.Errorf("invalid IPv4 address %q for A record", rec.Value)
			}
			if !pol.AllowPrivateDNSAnswers && isBlockedDNSAddress(addr) {
				return nil, fmt.Errorf("DNS A answer IP %s is disallowed on the %s tier", addr.String(), pol.Name)
			}
			out = append(out, DNSRecord{Type: "A", Value: addr.String()})

		case "AAAA":
			if rec.Priority != 0 {
				return nil, fmt.Errorf("AAAA record must not include priority")
			}
			val := strings.TrimSpace(rec.Value)
			addr, err := netip.ParseAddr(val)
			if err != nil || !addr.Is6() || addr.Zone() != "" {
				return nil, fmt.Errorf("invalid IPv6 address %q for AAAA record", rec.Value)
			}
			if !pol.AllowPrivateDNSAnswers && isBlockedDNSAddress(addr) {
				return nil, fmt.Errorf("DNS AAAA answer IP %s is disallowed on the %s tier", addr.String(), pol.Name)
			}
			out = append(out, DNSRecord{Type: "AAAA", Value: addr.String()})

		case "TXT":
			if rec.Priority != 0 {
				return nil, fmt.Errorf("TXT record must not include priority")
			}
			if strings.ContainsAny(rec.Value, "\x00\r\n") {
				return nil, fmt.Errorf("TXT record value must not contain NUL, CR, or LF characters")
			}
			if len(rec.Value) > maxDNSTXTRecordBytes {
				return nil, fmt.Errorf("TXT record value exceeds %d byte limit", maxDNSTXTRecordBytes)
			}
			txtTotalBytes += len(rec.Value)
			if txtTotalBytes > maxDNSTXTStepBytes {
				return nil, fmt.Errorf("total TXT bytes in answer exceed %d byte limit", maxDNSTXTStepBytes)
			}
			out = append(out, DNSRecord{Type: "TXT", Value: rec.Value})

		case "MX":
			if rec.Priority < 0 || rec.Priority > 65535 {
				return nil, fmt.Errorf("MX priority must be between 0 and 65535")
			}
			pref := rec.Priority
			if pref == 0 {
				pref = 10
			}
			fqdn, err := validateDNSTargetHostname(rec.Value, !pol.AllowPrivateDNSAnswers, pol.Name)
			if err != nil {
				return nil, fmt.Errorf("invalid MX host: %w", err)
			}
			out = append(out, DNSRecord{Type: "MX", Priority: pref, Value: fqdn})

		case "CAA":
			if !pol.AllowInboxCAA {
				return nil, fmt.Errorf("CAA DNS rules are disallowed on the %s tier", pol.Name)
			}
			if rec.Priority != 0 {
				return nil, fmt.Errorf("CAA record must not include priority")
			}
			flag, tag, value, err := ParseCAARecordValue(rec.Value)
			if err != nil {
				return nil, err
			}
			out = append(out, DNSRecord{Type: "CAA", Value: fmt.Sprintf("%d %s %q", flag, tag, value)})

		default:
			return nil, fmt.Errorf("unsupported DNS record type %q (allowed: A, AAAA, TXT, CNAME, MX, CAA, DEFAULT, NXDOMAIN, NODATA)", rec.Type)
		}
	}

	if hasExclusive && len(out) > 1 {
		return nil, fmt.Errorf("%s record cannot be combined with other records in the same answer step", exclusiveType)
	}
	return out, nil
}

// ParseCAARecordValue parses a CAA record presentation value (`<flag> <tag> "<value>"` or `<flag> <tag> <value>`).
func ParseCAARecordValue(raw string) (uint8, string, string, error) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return 0, "", "", fmt.Errorf("CAA value is required (expected '<flag> <tag> \"<value>\"')")
	}
	if strings.ContainsAny(entry, "\x00\r\n") {
		return 0, "", "", fmt.Errorf("CAA value must not contain NUL, CR, or LF characters")
	}
	flagEnd := strings.IndexAny(entry, " \t")
	if flagEnd < 0 {
		return 0, "", "", fmt.Errorf("invalid CAA record %q (expected '<flag> <tag> \"<value>\"')", raw)
	}
	flagVal, err := strconv.ParseUint(entry[:flagEnd], 10, 8)
	if err != nil {
		return 0, "", "", fmt.Errorf("invalid CAA flag in %q (expected 0-255)", raw)
	}
	rest := strings.TrimLeft(entry[flagEnd:], " \t")
	tagEnd := strings.IndexAny(rest, " \t")
	if tagEnd < 0 {
		return 0, "", "", fmt.Errorf("invalid CAA record %q (expected '<flag> <tag> \"<value>\"')", raw)
	}
	tag := strings.ToLower(rest[:tagEnd])
	if len(tag) == 0 || len(tag) > 15 {
		return 0, "", "", fmt.Errorf("invalid CAA tag %q (expected 1-15 alphanumeric characters)", tag)
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return 0, "", "", fmt.Errorf("invalid CAA tag %q (expected alphanumeric characters)", tag)
		}
	}
	valRaw := strings.TrimSpace(rest[tagEnd:])
	if valRaw == "" {
		return 0, "", "", fmt.Errorf("invalid CAA record %q (missing value)", raw)
	}
	val := valRaw
	if len(valRaw) >= 2 && valRaw[0] == '"' && valRaw[len(valRaw)-1] == '"' {
		unquoted, err := strconv.Unquote(valRaw)
		if err != nil {
			return 0, "", "", fmt.Errorf("invalid quoted CAA value in %q: %w", raw, err)
		}
		val = unquoted
	}
	if len(val) > 255 {
		return 0, "", "", fmt.Errorf("CAA record value exceeds 255 byte limit")
	}
	return uint8(flagVal), tag, val, nil
}

func stepCanAnswer(step []DNSRecord, qtype string) bool {
	for _, rec := range step {
		if rec.Type == qtype || rec.Type == "CNAME" || rec.Type == "NXDOMAIN" || rec.Type == "NODATA" {
			return true
		}
		if rec.Type == "DEFAULT" && (qtype == "A" || qtype == "AAAA") {
			return true
		}
	}
	return false
}

// validateDNSTargetHostname checks that a CNAME/MX target is a syntactically valid DNS hostname,
// never an IP literal, and on restricted tiers never a local/internal/single-label host.
func validateDNSTargetHostname(raw string, disallowInternal bool, tierName string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" {
		return "", fmt.Errorf("hostname is required")
	}
	if len(host) > 253 {
		return "", fmt.Errorf("hostname exceeds 253 characters")
	}
	if _, isIP := parseAnyIPLiteral(host); isIP {
		return "", fmt.Errorf("hostname %q must not be an IP literal", raw)
	}

	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if lbl == "" || len(lbl) > 63 {
			return "", fmt.Errorf("invalid DNS label in hostname %q", raw)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("DNS label %q cannot start or end with a hyphen", lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("invalid character in DNS hostname %q", raw)
			}
		}
	}

	if disallowInternal {
		if len(labels) < 2 {
			return "", fmt.Errorf("single-label internal hostname %q is disallowed on the %s tier", host, tierName)
		}
		if host == "localhost" ||
			strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".local") ||
			strings.HasSuffix(host, ".internal") ||
			strings.HasSuffix(host, ".localdomain") ||
			strings.HasSuffix(host, ".arpa") {
			return "", fmt.Errorf("internal hostname %q is disallowed on the %s tier", host, tierName)
		}
	}

	return host + ".", nil
}

// isBlockedDNSAddress extends isBlockedAddress with DNS-specific special-purpose prefixes
// (NAT64, IPv4-compatible/translated IPv6, IPv4 192.0.0.0/24, 240.0.0.0/4) to protect public domain reputation.
func isBlockedDNSAddress(addr netip.Addr) bool {
	if addr.Is4In6() {
		// Unmap checks IPv4-mapped private/loopback/IMDS; reject any blocked IPv4-mapped address.
		if isBlockedDNSAddress(addr.Unmap()) {
			return true
		}
	}
	if isBlockedAddress(addr) {
		return true
	}
	unmapped := addr.Unmap()
	if ietfProtocolPrefix.Contains(unmapped) ||
		ipv4ReservedPrefix.Contains(unmapped) ||
		nat64WellKnownPrefix.Contains(addr) ||
		nat64LocalPrefix.Contains(addr) ||
		ipv4TranslatedPrefix.Contains(addr) ||
		ipv4CompatPrefix.Contains(addr) ||
		discardIPv6Prefix.Contains(addr) {
		return true
	}
	return false
}
