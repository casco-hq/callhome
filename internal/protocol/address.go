package protocol

import (
	"fmt"
	"net"
	"strings"
)

const MaxLabelLength = 40

// ParsedHTTPAddress holds the extracted inbox and label from an inbound HTTP/HTTPS request.
type ParsedHTTPAddress struct {
	Domain        string
	InboxID       string
	Label         string
	EffectivePath string
	ViaPath       bool
}

// ParsedDNSAddress holds the extracted inbox, label, or ACME/zone metadata from a DNS QNAME.
type ParsedDNSAddress struct {
	Domain          string
	InboxID         string
	Label           string
	IsACMEChallenge bool
	IsZoneApex      bool
	IsNSRecord      bool
	IsZoneDMARC     bool
}

// InboxEndpoints holds formatted public URLs and DNS hostnames for an inbox or probe.
type InboxEndpoints struct {
	HTTPSURL string `json:"https_url"`
	HTTPURL  string `json:"http_url"`
	PathURL  string `json:"path_url"`
	DNSHost  string `json:"dns_host"`
}

// ValidateLabel ensures a probe label is DNS-safe, lowercase, <= 40 chars, and does not contain "--".
func ValidateLabel(label string) error {
	if label == "" {
		return fmt.Errorf("label is required")
	}
	if len(label) > MaxLabelLength {
		return fmt.Errorf("label must be at most %d characters", MaxLabelLength)
	}
	if strings.Contains(label, "--") {
		return fmt.Errorf("label must not contain '--'")
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("label must start and end with a lowercase letter or digit")
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return fmt.Errorf("label must contain only lowercase letters, digits, and single hyphens")
		}
	}
	return nil
}

// HasReservedACMELabel reports whether any DNS label segment equals "_acme-challenge".
func HasReservedACMELabel(name string) bool {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if trimmed == "" {
		return false
	}
	for _, seg := range strings.Split(trimmed, ".") {
		if seg == "_acme-challenge" {
			return true
		}
	}
	return false
}

// ValidateDNSLabel ensures a DNS rule match label is a valid relative DNS name
// (single or dot-separated labels, allowing leading/internal underscores for _dmarc, _domainkey, etc.,
// while reserving _acme-challenge for ACME DNS-01 validation).
func ValidateDNSLabel(label string) error {
	return ValidateDNSLabelWithOptions(label, false)
}

// ValidateDNSLabelWithOptions validates a relative DNS rule match label.
// When allowACME is true, inbox-scoped _acme-challenge labels are permitted (zone apex remains protected).
func ValidateDNSLabelWithOptions(label string, allowACME bool) error {
	if label == "" {
		return fmt.Errorf("label is required")
	}
	if len(label) > 128 {
		return fmt.Errorf("dns label must be at most 128 characters")
	}
	parts := strings.Split(label, ".")
	for _, seg := range parts {
		if seg == "" || len(seg) > 63 {
			return fmt.Errorf("each dns label segment must be 1 to 63 characters")
		}
		if !allowACME && seg == "_acme-challenge" {
			return fmt.Errorf("dns label segment %q is reserved for ACME DNS-01 validation", seg)
		}
		if seg[0] == '-' || seg[len(seg)-1] == '-' {
			return fmt.Errorf("dns label segments must not start or end with a hyphen")
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return fmt.Errorf("dns label must contain only lowercase letters, digits, hyphens, underscores, and dots")
			}
		}
	}
	return nil
}

// FormatInboxEndpoints builds base callback URLs and DNS hostname for an inbox.
func FormatInboxEndpoints(domain, inboxID string) InboxEndpoints {
	return InboxEndpoints{
		HTTPSURL: fmt.Sprintf("https://%s.%s/", inboxID, domain),
		HTTPURL:  fmt.Sprintf("http://%s.%s/", inboxID, domain),
		PathURL:  fmt.Sprintf("https://%s/i/%s/", domain, inboxID),
		DNSHost:  fmt.Sprintf("%s.%s", inboxID, domain),
	}
}

// FormatProbeEndpoints builds labeled callback URLs (single-label HTTPS for wildcard TLS) and DNS hostname.
func FormatProbeEndpoints(domain, inboxID, label string) InboxEndpoints {
	return InboxEndpoints{
		HTTPSURL: fmt.Sprintf("https://%s--%s.%s/", label, inboxID, domain),
		HTTPURL:  fmt.Sprintf("http://%s--%s.%s/", label, inboxID, domain),
		PathURL:  fmt.Sprintf("https://%s/i/%s/%s/", domain, inboxID, label),
		DNSHost:  fmt.Sprintf("%s.%s.%s", label, inboxID, domain),
	}
}

// ParseHTTPHostAndPath extracts inbox_id and optional probe label from Host + request path.
func ParseHTTPHostAndPath(rawHost, rawPath string, captureDomains []string) (ParsedHTTPAddress, bool) {
	host := normalizeHost(rawHost)
	if host == "" {
		return ParsedHTTPAddress{}, false
	}

	domain, sub, matched := matchCaptureDomain(host, captureDomains)
	if !matched {
		return ParsedHTTPAddress{}, false
	}

	path := rawPath
	if path == "" {
		path = "/"
	}

	// Subdomain routing: "<label>--<inbox_id>.<domain>" or "<inbox_id>.<domain>".
	if sub != "" {
		// Support single-label "<label>--<inbox_id>" (valid wildcard TLS) and dotted "<label>.<inbox_id>" (HTTP).
		if strings.Contains(sub, ".") {
			parts := strings.Split(sub, ".")
			candidateInbox := parts[len(parts)-1]
			if IsValidInboxID(candidateInbox) {
				label := strings.Join(parts[:len(parts)-1], ".")
				return ParsedHTTPAddress{
					Domain:        domain,
					InboxID:       candidateInbox,
					Label:         label,
					EffectivePath: path,
				}, true
			}
			return ParsedHTTPAddress{}, false
		}

		if idx := strings.LastIndex(sub, "--"); idx > 0 {
			label := sub[:idx]
			candidateInbox := sub[idx+2:]
			if IsValidInboxID(candidateInbox) && ValidateLabel(label) == nil {
				return ParsedHTTPAddress{
					Domain:        domain,
					InboxID:       candidateInbox,
					Label:         label,
					EffectivePath: path,
				}, true
			}
			return ParsedHTTPAddress{}, false
		}

		if IsValidInboxID(sub) {
			label, effectivePath := extractUnderscoreLabel(path)
			return ParsedHTTPAddress{
				Domain:        domain,
				InboxID:       sub,
				Label:         label,
				EffectivePath: effectivePath,
			}, true
		}

		return ParsedHTTPAddress{}, false
	}

	// Path-based fallback on apex capture domain: /i/<inbox_id>[/<label>][/<rest>]
	if strings.HasPrefix(path, "/i/") {
		rest := strings.TrimPrefix(path, "/i/")
		segments := strings.SplitN(rest, "/", 3)
		candidateInbox := segments[0]
		if !IsValidInboxID(candidateInbox) {
			return ParsedHTTPAddress{}, false
		}
		res := ParsedHTTPAddress{
			Domain:        domain,
			InboxID:       candidateInbox,
			EffectivePath: "/",
			ViaPath:       true,
		}
		if len(segments) >= 2 && segments[1] != "" {
			if ValidateLabel(segments[1]) == nil {
				res.Label = segments[1]
				if len(segments) == 3 {
					res.EffectivePath = "/" + segments[2]
				}
			} else {
				res.EffectivePath = "/" + strings.Join(segments[1:], "/")
			}
		}
		return res, true
	}

	return ParsedHTTPAddress{}, false
}

// ParseDNSQName extracts inbox_id, probe label, or ACME/zone metadata from a DNS QNAME.
func ParseDNSQName(qname string, captureDomains []string) (ParsedDNSAddress, bool) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if name == "" {
		return ParsedDNSAddress{}, false
	}

	domain, sub, matched := matchCaptureDomain(name, captureDomains)
	if !matched {
		return ParsedDNSAddress{}, false
	}

	if sub == "" {
		return ParsedDNSAddress{Domain: domain, IsZoneApex: true}, true
	}
	if sub == "_acme-challenge" {
		return ParsedDNSAddress{Domain: domain, IsACMEChallenge: true}, true
	}
	if sub == "_dmarc" {
		return ParsedDNSAddress{Domain: domain, IsZoneDMARC: true}, true
	}
	if sub == "ns1" || sub == "ns2" {
		return ParsedDNSAddress{Domain: domain, IsNSRecord: true}, true
	}

	// Dotted multi-label: "<any>.<inbox_id>.<domain>"
	if strings.Contains(sub, ".") {
		parts := strings.Split(sub, ".")
		candidateInbox := parts[len(parts)-1]
		if IsValidInboxID(candidateInbox) {
			return ParsedDNSAddress{
				Domain:  domain,
				InboxID: candidateInbox,
				Label:   strings.Join(parts[:len(parts)-1], "."),
			}, true
		}
		return ParsedDNSAddress{Domain: domain}, true
	}

	// Single-label dash encoding: "<label>--<inbox_id>.<domain>"
	if idx := strings.LastIndex(sub, "--"); idx > 0 {
		label := sub[:idx]
		candidateInbox := sub[idx+2:]
		if IsValidInboxID(candidateInbox) && ValidateLabel(label) == nil {
			return ParsedDNSAddress{
				Domain:  domain,
				InboxID: candidateInbox,
				Label:   label,
			}, true
		}
	}

	if IsValidInboxID(sub) {
		return ParsedDNSAddress{
			Domain:  domain,
			InboxID: sub,
		}, true
	}

	// In-zone query that does not correspond to a valid inbox format.
	return ParsedDNSAddress{Domain: domain}, true
}

func normalizeHost(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func matchCaptureDomain(host string, domains []string) (domain string, sub string, ok bool) {
	// Prefer longest matching capture domain.
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if host == d {
			if len(d) > len(domain) {
				domain = d
				sub = ""
				ok = true
			}
			continue
		}
		suffix := "." + d
		if strings.HasSuffix(host, suffix) && len(d) > len(domain) {
			domain = d
			sub = strings.TrimSuffix(host, suffix)
			ok = true
		}
	}
	return domain, sub, ok
}

func extractUnderscoreLabel(path string) (string, string) {
	if !strings.HasPrefix(path, "/_/") {
		return "", path
	}
	rest := strings.TrimPrefix(path, "/_/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) == 0 || ValidateLabel(parts[0]) != nil {
		return "", path
	}
	if len(parts) == 1 {
		return parts[0], "/"
	}
	return parts[0], "/" + parts[1]
}
