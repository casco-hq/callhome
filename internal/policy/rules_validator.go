package policy

import (
	"encoding/base64"
	"fmt"
	"mime"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// RuleMatch specifies which incoming HTTP requests match a response rule.
type RuleMatch struct {
	Label      string `json:"label,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
	Method     string `json:"method,omitempty"`
	HitNumber  int    `json:"hit_number,omitempty"`
}

// RuleResponse defines the HTTP response returned when a rule matches.
type RuleResponse struct {
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	BodyBase64 string            `json:"body_base64,omitempty"`
	DelayMs    int               `json:"delay_ms,omitempty"`
}

// NormalizedRule is a policy-validated response rule stored in Valkey.
type NormalizedRule struct {
	ID          string            `json:"id"`
	Match       RuleMatch         `json:"match"`
	Status      int               `json:"status"`
	Headers     map[string]string `json:"headers"`
	BodyBase64  string            `json:"body_base64"`
	ContentType string            `json:"content_type"`
	DelayMs     int               `json:"delay_ms"`
}

var forbiddenResponseHeaders = map[string]struct{}{
	"set-cookie":                {},
	"content-security-policy":   {},
	"x-content-type-options":    {},
	"x-robots-tag":              {},
	"transfer-encoding":         {},
	"content-length":            {},
	"connection":                {},
	"keep-alive":                {},
	"upgrade":                   {},
	"proxy-authenticate":        {},
	"proxy-authorization":       {},
	"te":                        {},
	"trailer":                   {},
	"strict-transport-security": {},
	"content-disposition":       {},
	"refresh":                   {},
}

// IsReservedACMEHTTPPath reports whether rawPath targets the ACME HTTP-01 challenge path.
func IsReservedACMEHTTPPath(rawPath string) bool {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return false
	}
	cleaned := strings.ToLower(path.Clean("/" + trimmed))
	return cleaned == "/.well-known/acme-challenge" || strings.HasPrefix(cleaned, "/.well-known/acme-challenge/")
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	awsIPv6IMDS     = netip.MustParseAddr("fd00:ec2::254")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// ValidateAndNormalizeRule validates a mock response rule against the active TierPolicy.
func ValidateAndNormalizeRule(id string, match RuleMatch, resp RuleResponse, pol TierPolicy) (NormalizedRule, []string, error) {
	if resp.Status < 100 || resp.Status > 599 || resp.Status == 101 {
		return NormalizedRule{}, nil, fmt.Errorf("invalid HTTP status %d (allowed 100-599, excluding 101)", resp.Status)
	}
	if resp.DelayMs < 0 || resp.DelayMs > pol.MaxResponseDelayMs {
		return NormalizedRule{}, nil, fmt.Errorf("delay_ms must be between 0 and %d", pol.MaxResponseDelayMs)
	}
	if match.HitNumber < 0 || match.HitNumber > pol.MaxInteractionsPerInbox {
		return NormalizedRule{}, nil, fmt.Errorf("hit_number must be between 0 and %d", pol.MaxInteractionsPerInbox)
	}
	if match.Method != "" {
		match.Method = strings.ToUpper(strings.TrimSpace(match.Method))
	}
	if match.PathPrefix != "" {
		if !strings.HasPrefix(match.PathPrefix, "/") {
			return NormalizedRule{}, nil, fmt.Errorf("path_prefix must start with '/'")
		}
		if IsReservedACMEHTTPPath(match.PathPrefix) {
			return NormalizedRule{}, nil, fmt.Errorf("path_prefix %q is reserved for ACME HTTP-01 validation", match.PathPrefix)
		}
	}

	if resp.Body != "" && resp.BodyBase64 != "" {
		return NormalizedRule{}, nil, fmt.Errorf("specify either body or body_base64, not both")
	}
	var rawBody []byte
	if resp.BodyBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if err != nil {
			return NormalizedRule{}, nil, fmt.Errorf("invalid body_base64: %w", err)
		}
		rawBody = decoded
	} else {
		rawBody = []byte(resp.Body)
	}
	if len(rawBody) > pol.MaxResponseBodyBytes {
		return NormalizedRule{}, nil, fmt.Errorf("response body exceeds %d byte limit", pol.MaxResponseBodyBytes)
	}

	cleanHeaders := make(map[string]string, len(resp.Headers)+4)
	enforced := make([]string, 0, 4)
	contentType := "text/plain; charset=utf-8"

	for k, v := range resp.Headers {
		key := strings.TrimSpace(k)
		if key == "" || strings.ContainsAny(key, "\r\n:") || strings.ContainsAny(v, "\r\n") {
			return NormalizedRule{}, nil, fmt.Errorf("invalid response header %q", k)
		}
		lower := strings.ToLower(key)
		if _, blocked := forbiddenResponseHeaders[lower]; blocked {
			enforced = append(enforced, fmt.Sprintf("stripped:%s", lower))
			continue
		}
		if lower == "content-type" {
			contentType = strings.TrimSpace(v)
			continue
		}
		if lower == "location" && resp.Status >= 300 && resp.Status < 400 && pol.DisallowPrivateRedirects {
			if err := ValidateRedirectLocation(v); err != nil {
				return NormalizedRule{}, nil, err
			}
		}
		cleanHeaders[key] = v
	}

	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return NormalizedRule{}, nil, fmt.Errorf("invalid Content-Type %q: %w", contentType, err)
	}
	mediaType = strings.ToLower(mediaType)
	if pol.BlockHTMLAndSVG && (mediaType == "text/html" || mediaType == "application/xhtml+xml" || mediaType == "image/svg+xml") {
		return NormalizedRule{}, nil, fmt.Errorf("content type %q is disallowed on the %s tier", mediaType, pol.Name)
	}
	if len(pol.AllowedResponseContentTypes) > 0 {
		if _, ok := pol.AllowedResponseContentTypes[mediaType]; !ok {
			return NormalizedRule{}, nil, fmt.Errorf("content type %q is not allowed on the %s tier", mediaType, pol.Name)
		}
	}
	cleanHeaders["Content-Type"] = contentType
	if mediaType == "application/octet-stream" {
		cleanHeaders["Content-Disposition"] = "attachment"
		enforced = append(enforced, "forced:content-disposition")
	}

	for fk, fv := range pol.ForceSecurityHeaders {
		cleanHeaders[fk] = fv
		enforced = append(enforced, fmt.Sprintf("forced:%s", strings.ToLower(fk)))
	}

	return NormalizedRule{
		ID:          id,
		Match:       match,
		Status:      resp.Status,
		Headers:     cleanHeaders,
		BodyBase64:  base64.StdEncoding.EncodeToString(rawBody),
		ContentType: mediaType,
		DelayMs:     resp.DelayMs,
	}, enforced, nil
}

// ValidateRedirectLocation blocks non-HTTP(S) schemes and private/loopback/link-local/IMDS targets.
func ValidateRedirectLocation(rawLocation string) error {
	loc := strings.TrimSpace(rawLocation)
	if loc == "" {
		return fmt.Errorf("redirect Location header cannot be empty")
	}
	// Reject protocol-relative URLs (//169.254.169.254/...) or backslash tricks (/\evil).
	if strings.HasPrefix(loc, "//") || strings.Contains(loc, "\\") {
		return fmt.Errorf("redirect Location must be a standard relative path or absolute http/https URL")
	}
	// Relative path redirects on the same capture host are safe.
	if strings.HasPrefix(loc, "/") {
		return nil
	}

	parsed, err := url.Parse(loc)
	if err != nil {
		return fmt.Errorf("invalid redirect Location URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("redirect scheme %q is disallowed on anonymous tier", scheme)
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return fmt.Errorf("redirect Location URL is missing host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localdomain") {
		return fmt.Errorf("redirect target host %q is disallowed on anonymous tier", host)
	}
	if addr, ok := parseAnyIPLiteral(host); ok {
		if isBlockedAddress(addr) {
			return fmt.Errorf("redirect target IP %s is disallowed on anonymous tier", addr.String())
		}
	}
	return nil
}

// parseAnyIPLiteral parses standard IPv4/IPv6 as well as legacy decimal, hex, and octal IPv4 forms.
func parseAnyIPLiteral(host string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap(), true
	}
	// Legacy single integer IPv4 (e.g., 2130706433 or 0x7f000001).
	if val, err := strconv.ParseUint(host, 0, 32); err == nil {
		return netip.AddrFrom4([4]byte{
			byte(val >> 24),
			byte(val >> 16),
			byte(val >> 8),
			byte(val),
		}), true
	}
	// Legacy dotted octal/hex/short IPv4 (e.g., 0177.0.0.1, 127.1, 0x7f.0.0.1).
	parts := strings.Split(host, ".")
	if len(parts) >= 2 && len(parts) <= 4 {
		vals := make([]uint64, len(parts))
		for i, p := range parts {
			if p == "" {
				return netip.Addr{}, false
			}
			v, err := strconv.ParseUint(p, 0, 32)
			if err != nil {
				return netip.Addr{}, false
			}
			vals[i] = v
		}
		var ip uint32
		switch len(vals) {
		case 2:
			if vals[0] > 0xff || vals[1] > 0xffffff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24) | uint32(vals[1])
		case 3:
			if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24) | uint32(vals[1]<<16) | uint32(vals[2])
		case 4:
			if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24) | uint32(vals[1]<<16) | uint32(vals[2]<<8) | uint32(vals[3])
		}
		return netip.AddrFrom4([4]byte{
			byte(ip >> 24),
			byte(ip >> 16),
			byte(ip >> 8),
			byte(ip),
		}), true
	}
	return netip.Addr{}, false
}

func isBlockedAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr == awsIPv6IMDS ||
		cgnatPrefix.Contains(addr) ||
		benchmarkPrefix.Contains(addr) {
		return true
	}
	// Reject 0.0.0.0/8 ("this network")
	if addr.Is4() && addr.As4()[0] == 0 {
		return true
	}
	return false
}
