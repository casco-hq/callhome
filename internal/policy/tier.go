package policy

import (
	"net/netip"
	"strings"
	"time"
)

// TierPolicy defines rate limits, retention bounds, and response safety guardrails.
// Separating policy into a struct lets an optional authenticated/internal tier override limits later.
type TierPolicy struct {
	Name string

	DefaultTTL         time.Duration
	MaxTTL             time.Duration
	MaxTotalLifetime   time.Duration
	MaxExtensions      int
	PersistentEventTTL time.Duration

	AllowPersistentInboxes bool
	AllowCustomInboxID     bool

	MaxActiveInboxesPerIP  int
	MaxInboxesPerHourPerIP int

	MaxMCPSessionsPerHourPerIP int

	MaxInteractionsPerInbox int
	MaxCaptureBodyBytes     int
	MaxProbesPerInbox       int
	MaxRulesPerInbox        int
	MaxDNSRulesPerInbox     int

	MinDNSTTLSeconds        int
	MaxDNSTTLSeconds        int
	AllowPrivateDNSAnswers  bool
	AllowDNSRebinding       bool
	AllowInboxACMEChallenge bool
	AllowInboxCAA           bool

	MaxResponseBodyBytes int
	MaxResponseDelayMs   int

	DefaultWaitTimeoutMs         int
	MaxWaitTimeoutMs             int
	MaxConcurrentWaitersPerIP    int
	MaxConcurrentWaitersPerInbox int

	MaxConcurrentStreamsPerIP    int
	MaxConcurrentStreamsPerInbox int
	MaxStreamDuration            time.Duration

	InboxBurstRPS    float64
	SourceIPBurstRPS float64

	AllowedResponseContentTypes  map[string]struct{}
	DisallowedResponseHeaders    map[string]struct{}
	ForceAttachmentOnOctetStream bool
	BlockHTMLAndSVG              bool
	ForceSecurityHeaders         map[string]string
	DisallowPrivateRedirects     bool
}

// AnonymousPolicy returns the strict unauthenticated public tier policy.
func AnonymousPolicy() TierPolicy {
	return TierPolicy{
		Name:                         "anonymous",
		DefaultTTL:                   30 * time.Minute,
		MaxTTL:                       2 * time.Hour,
		MaxTotalLifetime:             4 * time.Hour,
		MaxExtensions:                2,
		PersistentEventTTL:           24 * time.Hour,
		AllowPersistentInboxes:       false,
		AllowCustomInboxID:           false,
		MaxActiveInboxesPerIP:        10,
		MaxInboxesPerHourPerIP:       30,
		MaxMCPSessionsPerHourPerIP:   120,
		MaxInteractionsPerInbox:      200,
		MaxCaptureBodyBytes:          128 * 1024,
		MaxProbesPerInbox:            100,
		MaxRulesPerInbox:             20,
		MaxDNSRulesPerInbox:          20,
		MinDNSTTLSeconds:             1,
		MaxDNSTTLSeconds:             300,
		AllowPrivateDNSAnswers:       false,
		AllowDNSRebinding:            false,
		AllowInboxACMEChallenge:      false,
		AllowInboxCAA:                false,
		MaxResponseBodyBytes:         32 * 1024,
		MaxResponseDelayMs:           10_000,
		DefaultWaitTimeoutMs:         15_000,
		MaxWaitTimeoutMs:             25_000,
		MaxConcurrentWaitersPerIP:    3,
		MaxConcurrentWaitersPerInbox: 1,
		MaxConcurrentStreamsPerIP:    4,
		MaxConcurrentStreamsPerInbox: 2,
		MaxStreamDuration:            30 * time.Minute,
		InboxBurstRPS:                20,
		SourceIPBurstRPS:             60,
		AllowedResponseContentTypes: map[string]struct{}{
			"text/plain":               {},
			"application/json":         {},
			"application/xml":          {},
			"text/xml":                 {},
			"image/png":                {},
			"image/gif":                {},
			"text/css":                 {},
			"application/octet-stream": {},
		},
		DisallowedResponseHeaders: map[string]struct{}{
			"set-cookie":                {},
			"content-security-policy":   {},
			"x-content-type-options":    {},
			"x-robots-tag":              {},
			"strict-transport-security": {},
			"content-disposition":       {},
			"refresh":                   {},
		},
		ForceAttachmentOnOctetStream: true,
		BlockHTMLAndSVG:              true,
		ForceSecurityHeaders: map[string]string{
			"Content-Security-Policy": "sandbox; default-src 'none'",
			"X-Content-Type-Options":  "nosniff",
			"X-Robots-Tag":            "noindex, nofollow",
		},
		DisallowPrivateRedirects: true,
	}
}

// IPBucket normalizes a client IP into a rate-limit bucket: IPv4 /32 and IPv6 /64.
func IPBucket(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix := netip.PrefixFrom(addr, 64).Masked()
	return prefix.String()
}
