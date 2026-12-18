package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime"
	"os"
	"strings"
	"time"
)

// PolicyOverride holds optional overrides applied on top of AnonymousPolicy()
// for self-hosted deployments configured via CALLHOME_POLICY_FILE or CALLHOME_POLICY_JSON.
// Omitted fields inherit the base policy defaults.
type PolicyOverride struct {
	Name *string `json:"name,omitempty"`

	DefaultTTLSeconds         *int  `json:"default_ttl_seconds,omitempty"`
	MaxTTLSeconds             *int  `json:"max_ttl_seconds,omitempty"`
	MaxTotalLifetimeSeconds   *int  `json:"max_total_lifetime_seconds,omitempty"`
	MaxExtensions             *int  `json:"max_extensions,omitempty"`
	PersistentEventTTLSeconds *int  `json:"persistent_event_ttl_seconds,omitempty"`
	AllowPersistentInboxes    *bool `json:"allow_persistent_inboxes,omitempty"`
	AllowCustomInboxID        *bool `json:"allow_custom_inbox_id,omitempty"`

	MaxActiveInboxesPerIP      *int `json:"max_active_inboxes_per_ip,omitempty"`
	MaxInboxesPerHourPerIP     *int `json:"max_inboxes_per_hour_per_ip,omitempty"`
	MaxMCPSessionsPerHourPerIP *int `json:"max_mcp_sessions_per_hour_per_ip,omitempty"`

	MaxInteractionsPerInbox *int `json:"max_interactions_per_inbox,omitempty"`
	MaxCaptureBodyBytes     *int `json:"max_capture_body_bytes,omitempty"`
	MaxProbesPerInbox       *int `json:"max_probes_per_inbox,omitempty"`
	MaxRulesPerInbox        *int `json:"max_rules_per_inbox,omitempty"`
	MaxDNSRulesPerInbox     *int `json:"max_dns_rules_per_inbox,omitempty"`

	MinDNSTTLSeconds        *int  `json:"min_dns_ttl_seconds,omitempty"`
	MaxDNSTTLSeconds        *int  `json:"max_dns_ttl_seconds,omitempty"`
	AllowPrivateDNSAnswers  *bool `json:"allow_private_dns_answers,omitempty"`
	AllowDNSRebinding       *bool `json:"allow_dns_rebinding,omitempty"`
	AllowInboxACMEChallenge *bool `json:"allow_inbox_acme_challenge,omitempty"`
	AllowInboxCAA           *bool `json:"allow_inbox_caa,omitempty"`

	MaxResponseBodyBytes *int `json:"max_response_body_bytes,omitempty"`
	MaxResponseDelayMs   *int `json:"max_response_delay_ms,omitempty"`

	DefaultWaitTimeoutMs         *int `json:"default_wait_timeout_ms,omitempty"`
	MaxWaitTimeoutMs             *int `json:"max_wait_timeout_ms,omitempty"`
	MaxConcurrentWaitersPerIP    *int `json:"max_concurrent_waiters_per_ip,omitempty"`
	MaxConcurrentWaitersPerInbox *int `json:"max_concurrent_waiters_per_inbox,omitempty"`

	MaxConcurrentStreamsPerIP    *int `json:"max_concurrent_streams_per_ip,omitempty"`
	MaxConcurrentStreamsPerInbox *int `json:"max_concurrent_streams_per_inbox,omitempty"`
	MaxStreamDurationSeconds     *int `json:"max_stream_duration_seconds,omitempty"`

	InboxBurstRPS    *float64 `json:"inbox_burst_rps,omitempty"`
	SourceIPBurstRPS *float64 `json:"source_ip_burst_rps,omitempty"`

	AllowedResponseContentTypes  *[]string          `json:"allowed_response_content_types,omitempty"`
	DisallowedResponseHeaders    *[]string          `json:"disallowed_response_headers,omitempty"`
	ForceAttachmentOnOctetStream *bool              `json:"force_attachment_on_octet_stream,omitempty"`
	BlockHTMLAndSVG              *bool              `json:"block_html_and_svg,omitempty"`
	ForceSecurityHeaders         *map[string]string `json:"force_security_headers,omitempty"`
	DisallowPrivateRedirects     *bool              `json:"disallow_private_redirects,omitempty"`
}

// ParseOverrideJSON decodes a strict JSON policy override object, rejecting unknown fields
// or trailing tokens so configuration typos fail fast on startup.
func ParseOverrideJSON(raw []byte) (PolicyOverride, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return PolicyOverride{}, fmt.Errorf("policy override JSON is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var ov PolicyOverride
	if err := dec.Decode(&ov); err != nil {
		return PolicyOverride{}, fmt.Errorf("parse policy override JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return PolicyOverride{}, fmt.Errorf("parse policy override JSON: unexpected trailing data")
	}
	return ov, nil
}

// LoadOverrideFile reads and parses a JSON policy override file from disk.
func LoadOverrideFile(path string) (PolicyOverride, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return PolicyOverride{}, fmt.Errorf("read policy file %q: %w", path, err)
	}
	ov, err := ParseOverrideJSON(raw)
	if err != nil {
		return PolicyOverride{}, fmt.Errorf("policy file %q: %w", path, err)
	}
	return ov, nil
}

// ApplyOverride merges non-nil fields from ov onto a copy of base and validates the result.
func ApplyOverride(base TierPolicy, ov PolicyOverride) (TierPolicy, error) {
	out := clonePolicy(base)

	if ov.Name != nil {
		out.Name = strings.TrimSpace(*ov.Name)
	}
	if ov.DefaultTTLSeconds != nil {
		out.DefaultTTL = time.Duration(*ov.DefaultTTLSeconds) * time.Second
	}
	if ov.MaxTTLSeconds != nil {
		out.MaxTTL = time.Duration(*ov.MaxTTLSeconds) * time.Second
	}
	if ov.MaxTotalLifetimeSeconds != nil {
		out.MaxTotalLifetime = time.Duration(*ov.MaxTotalLifetimeSeconds) * time.Second
	}
	if ov.MaxExtensions != nil {
		out.MaxExtensions = *ov.MaxExtensions
	}
	if ov.PersistentEventTTLSeconds != nil {
		out.PersistentEventTTL = time.Duration(*ov.PersistentEventTTLSeconds) * time.Second
	}
	if ov.AllowPersistentInboxes != nil {
		out.AllowPersistentInboxes = *ov.AllowPersistentInboxes
	}
	if ov.AllowCustomInboxID != nil {
		out.AllowCustomInboxID = *ov.AllowCustomInboxID
	}
	if ov.MaxActiveInboxesPerIP != nil {
		out.MaxActiveInboxesPerIP = *ov.MaxActiveInboxesPerIP
	}
	if ov.MaxInboxesPerHourPerIP != nil {
		out.MaxInboxesPerHourPerIP = *ov.MaxInboxesPerHourPerIP
	}
	if ov.MaxMCPSessionsPerHourPerIP != nil {
		out.MaxMCPSessionsPerHourPerIP = *ov.MaxMCPSessionsPerHourPerIP
	}
	if ov.MaxInteractionsPerInbox != nil {
		out.MaxInteractionsPerInbox = *ov.MaxInteractionsPerInbox
	}
	if ov.MaxCaptureBodyBytes != nil {
		out.MaxCaptureBodyBytes = *ov.MaxCaptureBodyBytes
	}
	if ov.MaxProbesPerInbox != nil {
		out.MaxProbesPerInbox = *ov.MaxProbesPerInbox
	}
	if ov.MaxRulesPerInbox != nil {
		out.MaxRulesPerInbox = *ov.MaxRulesPerInbox
	}
	if ov.MaxDNSRulesPerInbox != nil {
		out.MaxDNSRulesPerInbox = *ov.MaxDNSRulesPerInbox
	}
	if ov.MinDNSTTLSeconds != nil {
		out.MinDNSTTLSeconds = *ov.MinDNSTTLSeconds
	}
	if ov.MaxDNSTTLSeconds != nil {
		out.MaxDNSTTLSeconds = *ov.MaxDNSTTLSeconds
	}
	if ov.AllowPrivateDNSAnswers != nil {
		out.AllowPrivateDNSAnswers = *ov.AllowPrivateDNSAnswers
	}
	if ov.AllowDNSRebinding != nil {
		out.AllowDNSRebinding = *ov.AllowDNSRebinding
	}
	if ov.AllowInboxACMEChallenge != nil {
		out.AllowInboxACMEChallenge = *ov.AllowInboxACMEChallenge
	}
	if ov.AllowInboxCAA != nil {
		out.AllowInboxCAA = *ov.AllowInboxCAA
	}
	if ov.MaxResponseBodyBytes != nil {
		out.MaxResponseBodyBytes = *ov.MaxResponseBodyBytes
	}
	if ov.MaxResponseDelayMs != nil {
		out.MaxResponseDelayMs = *ov.MaxResponseDelayMs
	}
	if ov.DefaultWaitTimeoutMs != nil {
		out.DefaultWaitTimeoutMs = *ov.DefaultWaitTimeoutMs
	}
	if ov.MaxWaitTimeoutMs != nil {
		out.MaxWaitTimeoutMs = *ov.MaxWaitTimeoutMs
	}
	if ov.MaxConcurrentWaitersPerIP != nil {
		out.MaxConcurrentWaitersPerIP = *ov.MaxConcurrentWaitersPerIP
	}
	if ov.MaxConcurrentWaitersPerInbox != nil {
		out.MaxConcurrentWaitersPerInbox = *ov.MaxConcurrentWaitersPerInbox
	}
	if ov.MaxConcurrentStreamsPerIP != nil {
		out.MaxConcurrentStreamsPerIP = *ov.MaxConcurrentStreamsPerIP
	}
	if ov.MaxConcurrentStreamsPerInbox != nil {
		out.MaxConcurrentStreamsPerInbox = *ov.MaxConcurrentStreamsPerInbox
	}
	if ov.MaxStreamDurationSeconds != nil {
		out.MaxStreamDuration = time.Duration(*ov.MaxStreamDurationSeconds) * time.Second
	}
	if ov.InboxBurstRPS != nil {
		out.InboxBurstRPS = *ov.InboxBurstRPS
	}
	if ov.SourceIPBurstRPS != nil {
		out.SourceIPBurstRPS = *ov.SourceIPBurstRPS
	}
	if ov.AllowedResponseContentTypes != nil {
		allowed := make(map[string]struct{}, len(*ov.AllowedResponseContentTypes))
		for _, rawType := range *ov.AllowedResponseContentTypes {
			mt, _, err := mime.ParseMediaType(strings.TrimSpace(rawType))
			if err != nil || mt == "" {
				return TierPolicy{}, fmt.Errorf("invalid allowed_response_content_types entry %q", rawType)
			}
			allowed[strings.ToLower(mt)] = struct{}{}
		}
		out.AllowedResponseContentTypes = allowed
	}
	if ov.DisallowedResponseHeaders != nil {
		disallowed := make(map[string]struct{}, len(*ov.DisallowedResponseHeaders))
		for _, rawHeader := range *ov.DisallowedResponseHeaders {
			key := strings.ToLower(strings.TrimSpace(rawHeader))
			if key == "" || strings.ContainsAny(key, "\r\n:") {
				return TierPolicy{}, fmt.Errorf("invalid disallowed_response_headers entry %q", rawHeader)
			}
			disallowed[key] = struct{}{}
		}
		out.DisallowedResponseHeaders = disallowed
	}
	if ov.ForceAttachmentOnOctetStream != nil {
		out.ForceAttachmentOnOctetStream = *ov.ForceAttachmentOnOctetStream
	}
	if ov.BlockHTMLAndSVG != nil {
		out.BlockHTMLAndSVG = *ov.BlockHTMLAndSVG
	}
	if ov.ForceSecurityHeaders != nil {
		headers := make(map[string]string, len(*ov.ForceSecurityHeaders))
		for k, v := range *ov.ForceSecurityHeaders {
			key := strings.TrimSpace(k)
			if key == "" || strings.ContainsAny(key, "\r\n:") || strings.ContainsAny(v, "\r\n") {
				return TierPolicy{}, fmt.Errorf("invalid force_security_headers entry %q", k)
			}
			headers[key] = v
		}
		out.ForceSecurityHeaders = headers
	}
	if ov.DisallowPrivateRedirects != nil {
		out.DisallowPrivateRedirects = *ov.DisallowPrivateRedirects
	}

	if err := out.Validate(); err != nil {
		return TierPolicy{}, err
	}
	return out, nil
}

// Validate checks internal consistency and safe bounds on a TierPolicy.
func (p TierPolicy) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("policy name must not be empty")
	}
	if p.DefaultTTL < 60*time.Second {
		return fmt.Errorf("default_ttl_seconds must be at least 60")
	}
	if p.MaxTTL < p.DefaultTTL {
		return fmt.Errorf("max_ttl_seconds must be >= default_ttl_seconds")
	}
	if p.MaxTotalLifetime < p.MaxTTL {
		return fmt.Errorf("max_total_lifetime_seconds must be >= max_ttl_seconds")
	}
	if p.MaxExtensions < 0 {
		return fmt.Errorf("max_extensions must be >= 0")
	}
	if p.PersistentEventTTL < 60*time.Second {
		return fmt.Errorf("persistent_event_ttl_seconds must be at least 60")
	}
	if p.MaxActiveInboxesPerIP < 0 {
		return fmt.Errorf("max_active_inboxes_per_ip must be >= 0")
	}
	if p.MaxInboxesPerHourPerIP < 0 {
		return fmt.Errorf("max_inboxes_per_hour_per_ip must be >= 0")
	}
	if p.MaxMCPSessionsPerHourPerIP < 0 {
		return fmt.Errorf("max_mcp_sessions_per_hour_per_ip must be >= 0")
	}
	if p.MaxInteractionsPerInbox < 1 {
		return fmt.Errorf("max_interactions_per_inbox must be >= 1")
	}
	if p.MaxCaptureBodyBytes < 1 {
		return fmt.Errorf("max_capture_body_bytes must be >= 1")
	}
	if p.MaxProbesPerInbox < 1 {
		return fmt.Errorf("max_probes_per_inbox must be >= 1")
	}
	if p.MaxRulesPerInbox < 1 {
		return fmt.Errorf("max_rules_per_inbox must be >= 1")
	}
	if p.MaxDNSRulesPerInbox < 1 {
		return fmt.Errorf("max_dns_rules_per_inbox must be >= 1")
	}
	if p.MinDNSTTLSeconds < 1 {
		return fmt.Errorf("min_dns_ttl_seconds must be >= 1")
	}
	if p.MaxDNSTTLSeconds < p.MinDNSTTLSeconds {
		return fmt.Errorf("max_dns_ttl_seconds must be >= min_dns_ttl_seconds")
	}
	if p.MaxResponseBodyBytes < 0 {
		return fmt.Errorf("max_response_body_bytes must be >= 0")
	}
	if p.MaxResponseDelayMs < 0 {
		return fmt.Errorf("max_response_delay_ms must be >= 0")
	}
	if p.DefaultWaitTimeoutMs < 1 {
		return fmt.Errorf("default_wait_timeout_ms must be >= 1")
	}
	if p.MaxWaitTimeoutMs < p.DefaultWaitTimeoutMs {
		return fmt.Errorf("max_wait_timeout_ms must be >= default_wait_timeout_ms")
	}
	if p.MaxConcurrentWaitersPerIP < 1 {
		return fmt.Errorf("max_concurrent_waiters_per_ip must be >= 1")
	}
	if p.MaxConcurrentWaitersPerInbox < 1 {
		return fmt.Errorf("max_concurrent_waiters_per_inbox must be >= 1")
	}
	if p.MaxConcurrentStreamsPerIP < 1 {
		return fmt.Errorf("max_concurrent_streams_per_ip must be >= 1")
	}
	if p.MaxConcurrentStreamsPerInbox < 1 {
		return fmt.Errorf("max_concurrent_streams_per_inbox must be >= 1")
	}
	if p.MaxStreamDuration <= 0 {
		return fmt.Errorf("max_stream_duration_seconds must be >= 1")
	}
	if math.IsNaN(p.InboxBurstRPS) || math.IsInf(p.InboxBurstRPS, 0) || p.InboxBurstRPS <= 0 {
		return fmt.Errorf("inbox_burst_rps must be > 0")
	}
	if math.IsNaN(p.SourceIPBurstRPS) || math.IsInf(p.SourceIPBurstRPS, 0) || p.SourceIPBurstRPS <= 0 {
		return fmt.Errorf("source_ip_burst_rps must be > 0")
	}
	return nil
}

func clonePolicy(in TierPolicy) TierPolicy {
	out := in
	if in.AllowedResponseContentTypes != nil {
		out.AllowedResponseContentTypes = make(map[string]struct{}, len(in.AllowedResponseContentTypes))
		for k, v := range in.AllowedResponseContentTypes {
			out.AllowedResponseContentTypes[k] = v
		}
	}
	if in.DisallowedResponseHeaders != nil {
		out.DisallowedResponseHeaders = make(map[string]struct{}, len(in.DisallowedResponseHeaders))
		for k, v := range in.DisallowedResponseHeaders {
			out.DisallowedResponseHeaders[k] = v
		}
	}
	if in.ForceSecurityHeaders != nil {
		out.ForceSecurityHeaders = make(map[string]string, len(in.ForceSecurityHeaders))
		for k, v := range in.ForceSecurityHeaders {
			out.ForceSecurityHeaders[k] = v
		}
	}
	return out
}
