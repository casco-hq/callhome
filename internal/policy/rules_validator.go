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
	Label      string `json:"label,omitempty" jsonschema:"Optional probe label to match"`
	PathPrefix string `json:"path_prefix,omitempty" jsonschema:"Optional HTTP path prefix to match (mutually exclusive with path_exact)"`
	PathExact  string `json:"path_exact,omitempty" jsonschema:"Optional exact HTTP path to match (mutually exclusive with path_prefix)"`
	Method     string `json:"method,omitempty" jsonschema:"Optional HTTP method to match (e.g. GET, POST)"`
	HitNumber  int    `json:"hit_number,omitempty" jsonschema:"Optional 1-based hit number for this rule"`
}

// RuleResponse defines the HTTP response returned when a rule matches.
type RuleResponse struct {
	Status     int               `json:"status" jsonschema:"HTTP status code (100-599, excluding 101)"`
	Headers    map[string]string `json:"headers,omitempty" jsonschema:"Optional HTTP response headers"`
	Body       string            `json:"body,omitempty" jsonschema:"Optional UTF-8 response body (mutually exclusive with body_base64, echo, and size_bytes)"`
	BodyBase64 string            `json:"body_base64,omitempty" jsonschema:"Optional base64-encoded binary response body (mutually exclusive with body, echo, and size_bytes)"`
	Echo       bool              `json:"echo,omitempty" jsonschema:"When true, return incoming request metadata (method, host, path, query, headers, source_ip, tls) as JSON"`
	SizeBytes  int               `json:"size_bytes,omitempty" jsonschema:"Optional streamed synthetic response body size in bytes (mutually exclusive with body, body_base64, and echo)"`
	DelayMs    int               `json:"delay_ms,omitempty" jsonschema:"Optional artificial delay in milliseconds"`
}

// NormalizedRule is a policy-validated response rule stored in Valkey.
type NormalizedRule struct {
	ID          string            `json:"id"`
	Match       RuleMatch         `json:"match"`
	Status      int               `json:"status"`
	Headers     map[string]string `json:"headers"`
	BodyBase64  string            `json:"body_base64"`
	Echo        bool              `json:"echo,omitempty"`
	SizeBytes   int               `json:"size_bytes,omitempty"`
	ContentType string            `json:"content_type"`
	DelayMs     int               `json:"delay_ms"`
}

// hopByHopResponseHeaders are always stripped regardless of tier policy because
// allowing them would corrupt HTTP/1.1 connection framing on the capture listener.
var hopByHopResponseHeaders = map[string]struct{}{
	"transfer-encoding":   {},
	"content-length":      {},
	"connection":          {},
	"keep-alive":          {},
	"upgrade":             {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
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

// StatusForbidsResponseBody reports whether RFC 9110 forbids a message body for status.
func StatusForbidsResponseBody(status int) bool {
	return (status >= 100 && status < 200) || status == 204 || status == 205 || status == 304
}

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
	if match.PathPrefix != "" && match.PathExact != "" {
		return NormalizedRule{}, nil, fmt.Errorf("specify either path_prefix or path_exact, not both")
	}
	if match.PathPrefix != "" {
		if !strings.HasPrefix(match.PathPrefix, "/") {
			return NormalizedRule{}, nil, fmt.Errorf("path_prefix must start with '/'")
		}
		if IsReservedACMEHTTPPath(match.PathPrefix) {
			return NormalizedRule{}, nil, fmt.Errorf("path_prefix %q is reserved for ACME HTTP-01 validation", match.PathPrefix)
		}
	}
	if match.PathExact != "" {
		if !strings.HasPrefix(match.PathExact, "/") {
			return NormalizedRule{}, nil, fmt.Errorf("path_exact must start with '/'")
		}
		if IsReservedACMEHTTPPath(match.PathExact) {
			return NormalizedRule{}, nil, fmt.Errorf("path_exact %q is reserved for ACME HTTP-01 validation", match.PathExact)
		}
	}

	if resp.SizeBytes < 0 {
		return NormalizedRule{}, nil, fmt.Errorf("size_bytes must be >= 0")
	}
	if resp.SizeBytes > 0 {
		if StatusForbidsResponseBody(resp.Status) {
			return NormalizedRule{}, nil, fmt.Errorf("size_bytes cannot be used with %d responses", resp.Status)
		}
		if pol.MaxSyntheticResponseBytes <= 0 {
			return NormalizedRule{}, nil, fmt.Errorf("size_bytes synthetic streaming responses are disallowed on the %s tier", pol.Name)
		}
		if resp.SizeBytes > pol.MaxSyntheticResponseBytes {
			return NormalizedRule{}, nil, fmt.Errorf("size_bytes exceeds %d byte limit", pol.MaxSyntheticResponseBytes)
		}
		if resp.Echo || resp.Body != "" || resp.BodyBase64 != "" {
			return NormalizedRule{}, nil, fmt.Errorf("size_bytes cannot be combined with body, body_base64, or echo")
		}
	}
	if resp.Echo && (resp.Body != "" || resp.BodyBase64 != "") {
		return NormalizedRule{}, nil, fmt.Errorf("cannot specify body or body_base64 when echo is true")
	}
	if resp.Body != "" && resp.BodyBase64 != "" {
		return NormalizedRule{}, nil, fmt.Errorf("specify either body or body_base64, not both")
	}
	var rawBody []byte
	if !resp.Echo && resp.SizeBytes == 0 {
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
	}

	cleanHeaders := make(map[string]string, len(resp.Headers)+4)
	enforced := make([]string, 0, 4)
	contentType := "text/plain; charset=utf-8"
	if resp.Echo {
		contentType = "application/json; charset=utf-8"
	}

	for k, v := range resp.Headers {
		key := strings.TrimSpace(k)
		if key == "" || strings.ContainsAny(key, "\r\n:") || strings.ContainsAny(v, "\r\n") {
			return NormalizedRule{}, nil, fmt.Errorf("invalid response header %q", k)
		}
		lower := strings.ToLower(key)
		_, hopBlocked := hopByHopResponseHeaders[lower]
		_, policyBlocked := pol.DisallowedResponseHeaders[lower]
		if hopBlocked || policyBlocked {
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
	if mediaType == "application/octet-stream" && pol.ForceAttachmentOnOctetStream {
		deleteHeaderCaseInsensitive(cleanHeaders, "Content-Disposition")
		cleanHeaders["Content-Disposition"] = "attachment"
		enforced = append(enforced, "forced:content-disposition")
	}

	for fk, fv := range pol.ForceSecurityHeaders {
		deleteHeaderCaseInsensitive(cleanHeaders, fk)
		cleanHeaders[fk] = fv
		enforced = append(enforced, fmt.Sprintf("forced:%s", strings.ToLower(fk)))
	}

	return NormalizedRule{
		ID:          id,
		Match:       match,
		Status:      resp.Status,
		Headers:     cleanHeaders,
		BodyBase64:  base64.StdEncoding.EncodeToString(rawBody),
		Echo:        resp.Echo,
		SizeBytes:   resp.SizeBytes,
		ContentType: mediaType,
		DelayMs:     resp.DelayMs,
	}, enforced, nil
}

func deleteHeaderCaseInsensitive(headers map[string]string, target string) {
	for existing := range headers {
		if strings.EqualFold(existing, target) {
			delete(headers, existing)
		}
	}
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
