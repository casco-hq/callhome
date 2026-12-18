package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/protocol"
	"github.com/casco-hq/callhome/internal/store"
)

var (
	ErrUnauthorizedOrNotFound = errors.New("inbox not found or unauthorized")
	ErrInvalidInput           = errors.New("invalid input")
	ErrForbidden              = errors.New("forbidden")
)

// AuthContext carries caller session/capability credentials and normalized IP.
type AuthContext struct {
	SessionID   string
	SecretToken string
	ClientIP    string
}

type ServiceOption func(*Service)

// WithCaptureDomains configures the full set of capture domains accepted when creating an inbox.
func WithCaptureDomains(domains []string) ServiceOption {
	return func(s *Service) {
		for _, d := range domains {
			norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if norm != "" {
				s.captureDomains[norm] = struct{}{}
			}
		}
	}
}

type Service struct {
	store                store.Store
	pol                  policy.TierPolicy
	defaultCaptureDomain string
	captureDomains       map[string]struct{}
	logger               *slog.Logger
}

func NewService(st store.Store, pol policy.TierPolicy, defaultCaptureDomain string, logger *slog.Logger, opts ...ServiceOption) *Service {
	normDefault := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(defaultCaptureDomain), "."))
	domains := map[string]struct{}{}
	if normDefault != "" {
		domains[normDefault] = struct{}{}
	}
	svc := &Service{
		store:                st,
		pol:                  pol,
		defaultCaptureDomain: normDefault,
		captureDomains:       domains,
		logger:               logger,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}
	return svc
}

func (s *Service) Policy() policy.TierPolicy { return s.pol }

type CreateInboxInput struct {
	InboxID                string `json:"inbox_id,omitempty" jsonschema:"Optional 20-char Crockford base32 inbox ID (requires server policy allow_custom_inbox_id)"`
	Persistent             bool   `json:"persistent,omitempty" jsonschema:"If true, create a non-expiring inbox (requires server policy allow_persistent_inboxes)"`
	InitialSeq             int64  `json:"initial_seq,omitempty" jsonschema:"Optional starting sequence number when recreating a custom inbox ID (requires server policy allow_custom_inbox_id)"`
	TTLSeconds             int    `json:"ttl_seconds,omitempty" jsonschema:"Inbox lifetime in seconds (default 1800, max 7200)"`
	Label                  string `json:"label,omitempty" jsonschema:"Optional descriptive label for this inbox"`
	Domain                 string `json:"domain,omitempty" jsonschema:"Optional capture domain for this inbox (must be configured in CALLHOME_CAPTURE_DOMAINS)"`
	RedactSensitiveHeaders bool   `json:"redact_sensitive_headers,omitempty" jsonschema:"If true, hash Authorization, Cookie, and X-Api-Key headers before storage"`
}

type InboxLimits struct {
	MaxInteractions      int `json:"max_interactions"`
	MaxCaptureBodyBytes  int `json:"max_capture_body_bytes"`
	MaxResponseBodyBytes int `json:"max_response_body_bytes"`
	MaxRules             int `json:"max_rules"`
	MaxDNSRules          int `json:"max_dns_rules"`
	MaxWaitTimeoutMs     int `json:"max_wait_timeout_ms"`
}

type CreateInboxOutput struct {
	InboxID     string                  `json:"inbox_id"`
	SecretToken string                  `json:"secret_token"`
	Endpoints   protocol.InboxEndpoints `json:"endpoints"`
	HTTPSURL    string                  `json:"https_url"`
	HTTPURL     string                  `json:"http_url"`
	PathURL     string                  `json:"path_url"`
	DNSHost     string                  `json:"dns_host"`
	Persistent  bool                    `json:"persistent,omitempty"`
	ExpiresAt   string                  `json:"expires_at,omitempty"`
	Limits      InboxLimits             `json:"limits"`
}

func (s *Service) CreateInbox(ctx context.Context, auth AuthContext, in CreateInboxInput) (CreateInboxOutput, error) {
	if in.Persistent {
		if !s.pol.AllowPersistentInboxes {
			return CreateInboxOutput{}, fmt.Errorf("%w: persistent inboxes are disabled by server policy", ErrForbidden)
		}
		if in.TTLSeconds > 0 {
			return CreateInboxOutput{}, fmt.Errorf("%w: ttl_seconds cannot be combined with persistent=true", ErrInvalidInput)
		}
	}
	if in.InitialSeq < 0 {
		return CreateInboxOutput{}, fmt.Errorf("%w: initial_seq must be >= 0", ErrInvalidInput)
	}

	customID := strings.ToLower(strings.TrimSpace(in.InboxID))
	if customID != "" {
		if !s.pol.AllowCustomInboxID {
			return CreateInboxOutput{}, fmt.Errorf("%w: custom inbox_id is disabled by server policy", ErrForbidden)
		}
		if !protocol.IsValidInboxID(customID) {
			return CreateInboxOutput{}, fmt.Errorf("%w: inbox_id must be a 20-character lowercase Crockford base32 string", ErrInvalidInput)
		}
	}
	if in.InitialSeq > 0 {
		if !s.pol.AllowCustomInboxID {
			return CreateInboxOutput{}, fmt.Errorf("%w: initial_seq requires custom inbox_id policy", ErrForbidden)
		}
		if customID == "" {
			return CreateInboxOutput{}, fmt.Errorf("%w: initial_seq requires inbox_id", ErrInvalidInput)
		}
	}

	var ttl time.Duration
	if !in.Persistent {
		ttl = s.pol.DefaultTTL
		if in.TTLSeconds > 0 {
			ttl = time.Duration(in.TTLSeconds) * time.Second
			if ttl > s.pol.MaxTTL {
				ttl = s.pol.MaxTTL
			}
			if ttl < 60*time.Second {
				ttl = 60 * time.Second
			}
		}
	}
	if len(in.Label) > 64 {
		return CreateInboxOutput{}, fmt.Errorf("%w: label must be at most 64 characters", ErrInvalidInput)
	}
	domain := s.defaultCaptureDomain
	if rawDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Domain), ".")); rawDomain != "" {
		if _, ok := s.captureDomains[rawDomain]; !ok {
			return CreateInboxOutput{}, fmt.Errorf("%w: unsupported capture domain %q", ErrInvalidInput, in.Domain)
		}
		domain = rawDomain
	}

	inboxID := customID
	if inboxID == "" {
		var err error
		inboxID, err = protocol.GenerateInboxID()
		if err != nil {
			return CreateInboxOutput{}, err
		}
	}
	secret, err := protocol.GenerateSecretToken()
	if err != nil {
		return CreateInboxOutput{}, err
	}

	now := time.Now().UTC()
	var expiresAt time.Time
	var expiresAtStr string
	if !in.Persistent {
		expiresAt = now.Add(ttl)
		expiresAtStr = expiresAt.Format(time.RFC3339)
	}
	meta := store.InboxMeta{
		ID:                     inboxID,
		SecretHash:             protocol.HashSecret(secret),
		Domain:                 domain,
		Label:                  strings.TrimSpace(in.Label),
		Tier:                   s.pol.Name,
		RedactSensitiveHeaders: in.RedactSensitiveHeaders,
		Persistent:             in.Persistent,
		CreatedAt:              now,
		ExpiresAt:              expiresAt,
		Seq:                    in.InitialSeq,
	}

	ipBucket := policy.IPBucket(auth.ClientIP)
	if err := s.store.CreateInbox(ctx, meta, ttl, ipBucket, s.pol); err != nil {
		return CreateInboxOutput{}, err
	}
	if auth.SessionID != "" {
		_ = s.store.BindSessionInbox(ctx, auth.SessionID, inboxID)
	}

	s.logger.Info("audit_event",
		"audit", true,
		"event_type", "audit.inbox_created",
		"inbox_id", inboxID,
		"client_ip", auth.ClientIP,
		"domain", meta.Domain,
		"persistent", meta.Persistent,
		"ttl_seconds", int(ttl.Seconds()),
		"label", meta.Label,
		"redact_sensitive_headers", meta.RedactSensitiveHeaders,
	)

	ep := protocol.FormatInboxEndpoints(meta.Domain, inboxID)
	return CreateInboxOutput{
		InboxID:     inboxID,
		SecretToken: secret,
		Endpoints:   ep,
		HTTPSURL:    ep.HTTPSURL,
		HTTPURL:     ep.HTTPURL,
		PathURL:     ep.PathURL,
		DNSHost:     ep.DNSHost,
		Persistent:  meta.Persistent,
		ExpiresAt:   expiresAtStr,
		Limits: InboxLimits{
			MaxInteractions:      s.pol.MaxInteractionsPerInbox,
			MaxCaptureBodyBytes:  s.pol.MaxCaptureBodyBytes,
			MaxResponseBodyBytes: s.pol.MaxResponseBodyBytes,
			MaxRules:             s.pol.MaxRulesPerInbox,
			MaxDNSRules:          s.pol.MaxDNSRulesPerInbox,
			MaxWaitTimeoutMs:     s.pol.MaxWaitTimeoutMs,
		},
	}, nil
}

type MintProbeInput struct {
	InboxID     string `json:"inbox_id,omitempty" jsonschema:"Target inbox ID (defaults to active session inbox)"`
	SecretToken string `json:"secret_token,omitempty" jsonschema:"Inbox capability secret (optional within same MCP session)"`
	Label       string `json:"label" jsonschema:"DNS-safe probe label (lowercase alphanumeric and single hyphens, max 40 chars)"`
	Note        string `json:"note,omitempty" jsonschema:"Optional hypothesis or parameter note attached to matching callbacks"`
}

type MintProbeOutput struct {
	InboxID  string `json:"inbox_id"`
	Label    string `json:"label"`
	Note     string `json:"note,omitempty"`
	HTTPSURL string `json:"https_url"`
	HTTPURL  string `json:"http_url"`
	PathURL  string `json:"path_url"`
	DNSHost  string `json:"dns_host"`
}

func (s *Service) MintProbe(ctx context.Context, auth AuthContext, in MintProbeInput) (MintProbeOutput, error) {
	label := strings.ToLower(strings.TrimSpace(in.Label))
	if err := protocol.ValidateLabel(label); err != nil {
		return MintProbeOutput{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if len(in.Note) > 256 {
		return MintProbeOutput{}, fmt.Errorf("%w: note must be at most 256 characters", ErrInvalidInput)
	}

	meta, err := s.authorizeInbox(ctx, auth, in.InboxID, in.SecretToken)
	if err != nil {
		return MintProbeOutput{}, err
	}

	probe := store.ProbeMeta{
		Label:     label,
		Note:      strings.TrimSpace(in.Note),
		CreatedAt: time.Now().UTC(),
	}
	if err := s.store.SaveProbe(ctx, meta.ID, probe, s.pol.MaxProbesPerInbox); err != nil {
		return MintProbeOutput{}, err
	}
	s.logger.Info("audit_event",
		"audit", true,
		"event_type", "audit.probe_minted",
		"inbox_id", meta.ID,
		"client_ip", auth.ClientIP,
		"label", label,
		"note", probe.Note,
	)

	ep := protocol.FormatProbeEndpoints(meta.Domain, meta.ID, label)
	return MintProbeOutput{
		InboxID:  meta.ID,
		Label:    label,
		Note:     probe.Note,
		HTTPSURL: ep.HTTPSURL,
		HTTPURL:  ep.HTTPURL,
		PathURL:  ep.PathURL,
		DNSHost:  ep.DNSHost,
	}, nil
}

type WaitForCallbackInput struct {
	InboxID      string                   `json:"inbox_id,omitempty" jsonschema:"Target inbox ID (defaults to active session inbox)"`
	SecretToken  string                   `json:"secret_token,omitempty" jsonschema:"Inbox capability secret (optional within same MCP session)"`
	Match        *store.InteractionFilter `json:"match,omitempty" jsonschema:"Optional filter criteria for matching interactions"`
	AfterSeq     int64                    `json:"after_seq,omitempty" jsonschema:"Only return interactions with seq strictly greater than this cursor"`
	MinCount     int                      `json:"min_count,omitempty" jsonschema:"Stop waiting once this many matching interactions arrive (default 1, max 10)"`
	TimeoutMs    int                      `json:"timeout_ms,omitempty" jsonschema:"Max wait time in milliseconds (default 15000, max 25000)"`
	ExcludeNoise *bool                    `json:"exclude_noise,omitempty" jsonschema:"Exclude known scanner/favicon noise (default true)"`
}

type WaitForCallbackOutput struct {
	InboxID      string                     `json:"inbox_id"`
	Matched      bool                       `json:"matched"`
	TimedOut     bool                       `json:"timed_out"`
	NextSeq      int64                      `json:"next_seq"`
	Interactions []store.InteractionSummary `json:"interactions"`
}

func (s *Service) WaitForCallback(ctx context.Context, auth AuthContext, in WaitForCallbackInput) (WaitForCallbackOutput, error) {
	meta, err := s.authorizeInbox(ctx, auth, in.InboxID, in.SecretToken)
	if err != nil {
		return WaitForCallbackOutput{}, err
	}

	minCount := in.MinCount
	if minCount <= 0 {
		minCount = 1
	}
	if minCount > 10 {
		minCount = 10
	}

	timeoutMs := in.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = s.pol.DefaultWaitTimeoutMs
	}
	if timeoutMs > s.pol.MaxWaitTimeoutMs {
		timeoutMs = s.pol.MaxWaitTimeoutMs
	}

	excludeNoise := true
	if in.ExcludeNoise != nil {
		excludeNoise = *in.ExcludeNoise
	}

	ipBucket := policy.IPBucket(auth.ClientIP)
	release, err := s.store.AcquireWaiterSlot(ctx, ipBucket, meta.ID, s.pol)
	if err != nil {
		return WaitForCallbackOutput{}, err
	}
	defer release()

	// Subscribe BEFORE reading backlog so no event published during the read can be missed.
	sub, err := s.store.SubscribeInbox(ctx, meta.ID)
	if err != nil {
		return WaitForCallbackOutput{}, err
	}
	defer func() { _ = sub.Close() }()

	backlog, err := s.store.ListInteractions(ctx, meta.ID, in.AfterSeq)
	if err != nil {
		return WaitForCallbackOutput{}, err
	}

	matched := make([]store.InteractionSummary, 0, 10)
	seenSeq := make(map[int64]struct{}, len(backlog)+10)
	nextSeq := in.AfterSeq

	for _, ev := range backlog {
		seenSeq[ev.Seq] = struct{}{}
		if ev.Seq > nextSeq {
			nextSeq = ev.Seq
		}
		if s.matchesFilter(ctx, meta.ID, ev, in.Match, excludeNoise) {
			matched = append(matched, ev)
			if len(matched) >= minCount {
				return WaitForCallbackOutput{
					InboxID:      meta.ID,
					Matched:      true,
					TimedOut:     false,
					NextSeq:      nextSeq,
					Interactions: matched,
				}, nil
			}
		}
	}

	timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return WaitForCallbackOutput{
				InboxID:      meta.ID,
				Matched:      len(matched) > 0,
				TimedOut:     false,
				NextSeq:      nextSeq,
				Interactions: matched,
			}, ctx.Err()
		case <-timer.C:
			return WaitForCallbackOutput{
				InboxID:      meta.ID,
				Matched:      len(matched) >= minCount,
				TimedOut:     len(matched) < minCount,
				NextSeq:      nextSeq,
				Interactions: matched,
			}, nil
		case ev, ok := <-sub.Events():
			if !ok {
				return WaitForCallbackOutput{
					InboxID:      meta.ID,
					Matched:      len(matched) >= minCount,
					TimedOut:     len(matched) < minCount,
					NextSeq:      nextSeq,
					Interactions: matched,
				}, nil
			}
			if _, dup := seenSeq[ev.Seq]; dup || ev.Seq <= in.AfterSeq {
				continue
			}
			seenSeq[ev.Seq] = struct{}{}
			if ev.Seq > nextSeq {
				nextSeq = ev.Seq
			}
			if s.matchesFilter(ctx, meta.ID, ev, in.Match, excludeNoise) {
				matched = append(matched, ev)
				if len(matched) >= minCount {
					return WaitForCallbackOutput{
						InboxID:      meta.ID,
						Matched:      true,
						TimedOut:     false,
						NextSeq:      nextSeq,
						Interactions: matched,
					}, nil
				}
			}
		}
	}
}

type ListInteractionsInput struct {
	InboxID      string                   `json:"inbox_id,omitempty" jsonschema:"Target inbox ID (defaults to active session inbox)"`
	SecretToken  string                   `json:"secret_token,omitempty" jsonschema:"Inbox capability secret (optional within same MCP session)"`
	AfterSeq     int64                    `json:"after_seq,omitempty" jsonschema:"Return interactions with seq strictly greater than this cursor"`
	Limit        int                      `json:"limit,omitempty" jsonschema:"Max interactions to return (default 20, max 50)"`
	Filter       *store.InteractionFilter `json:"filter,omitempty" jsonschema:"Optional filter criteria"`
	ExcludeNoise *bool                    `json:"exclude_noise,omitempty" jsonschema:"Exclude known scanner/favicon noise (default true)"`
}

type ListInteractionsOutput struct {
	InboxID              string                     `json:"inbox_id"`
	Interactions         []store.InteractionSummary `json:"interactions"`
	NextSeq              int64                      `json:"next_seq"`
	TotalStored          int                        `json:"total_stored"`
	SuppressedNoiseCount int                        `json:"suppressed_noise_count"`
}

func (s *Service) ListInteractions(ctx context.Context, auth AuthContext, in ListInteractionsInput) (ListInteractionsOutput, error) {
	meta, err := s.authorizeInbox(ctx, auth, in.InboxID, in.SecretToken)
	if err != nil {
		return ListInteractionsOutput{}, err
	}

	limit := in.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	excludeNoise := true
	if in.ExcludeNoise != nil {
		excludeNoise = *in.ExcludeNoise
	}

	all, err := s.store.ListInteractions(ctx, meta.ID, in.AfterSeq)
	if err != nil {
		return ListInteractionsOutput{}, err
	}

	out := make([]store.InteractionSummary, 0, min(50, len(all)))
	nextSeq := in.AfterSeq
	suppressedNoise := 0

	for _, ev := range all {
		if excludeNoise && len(ev.NoiseFlags) > 0 {
			suppressedNoise++
			if ev.Seq > nextSeq {
				nextSeq = ev.Seq
			}
			continue
		}
		if !s.matchesFilter(ctx, meta.ID, ev, in.Filter, false) {
			if ev.Seq > nextSeq {
				nextSeq = ev.Seq
			}
			continue
		}
		out = append(out, ev)
		if ev.Seq > nextSeq {
			nextSeq = ev.Seq
		}
		if len(out) >= limit {
			break
		}
	}

	return ListInteractionsOutput{
		InboxID:              meta.ID,
		Interactions:         out,
		NextSeq:              nextSeq,
		TotalStored:          len(all),
		SuppressedNoiseCount: suppressedNoise,
	}, nil
}

type GetInteractionInput struct {
	InboxID        string `json:"inbox_id,omitempty" jsonschema:"Target inbox ID (defaults to active session inbox)"`
	SecretToken    string `json:"secret_token,omitempty" jsonschema:"Inbox capability secret (optional within same MCP session)"`
	InteractionID  string `json:"interaction_id" jsonschema:"Interaction ID returned by wait_for_callback or list_interactions"`
	BodyOffset     int    `json:"body_offset,omitempty" jsonschema:"Byte offset into captured body (default 0)"`
	BodyMaxBytes   int    `json:"body_max_bytes,omitempty" jsonschema:"Max body bytes to return (default 8192, max 65536)"`
	IncludeRawWire bool   `json:"include_raw_wire,omitempty" jsonschema:"Include raw HTTP wire text or raw DNS packet dump"`
}

type GetInteractionOutput struct {
	Summary       store.InteractionSummary `json:"summary"`
	Headers       []policy.HeaderPair      `json:"headers,omitempty"`
	Query         map[string][]string      `json:"query,omitempty"`
	BodyEncoding  string                   `json:"body_encoding,omitempty"` // "utf8" or "base64"
	BodySlice     string                   `json:"body_slice,omitempty"`
	BodyOffset    int                      `json:"body_offset"`
	BodyReturned  int                      `json:"body_returned"`
	BodyTotal     int                      `json:"body_total"`
	BodyTruncated bool                     `json:"body_truncated"`
	ParsedJSON    any                      `json:"parsed_json,omitempty"`
	ParsedForm    url.Values               `json:"parsed_form,omitempty"`
	RawWire       string                   `json:"raw_wire,omitempty"`
	RawDNSQuery   string                   `json:"raw_dns_query,omitempty"`
}

func (s *Service) GetInteraction(ctx context.Context, auth AuthContext, in GetInteractionInput) (GetInteractionOutput, error) {
	if strings.TrimSpace(in.InteractionID) == "" {
		return GetInteractionOutput{}, fmt.Errorf("%w: interaction_id is required", ErrInvalidInput)
	}
	meta, err := s.authorizeInbox(ctx, auth, in.InboxID, in.SecretToken)
	if err != nil {
		return GetInteractionOutput{}, err
	}

	blob, err := s.store.GetInteractionBlob(ctx, meta.ID, in.InteractionID)
	if err != nil {
		return GetInteractionOutput{}, err
	}

	offset := max(0, in.BodyOffset)
	maxBytes := in.BodyMaxBytes
	if maxBytes <= 0 {
		maxBytes = 8192
	}
	if maxBytes > 65536 {
		maxBytes = 65536
	}

	var slice []byte
	if offset < len(blob.Body) {
		end := min(len(blob.Body), offset+maxBytes)
		slice = blob.Body[offset:end]
	}

	encoding := ""
	bodyText := ""
	if len(slice) > 0 {
		if utf8.Valid(slice) {
			encoding = "utf8"
			bodyText = string(slice)
		} else {
			encoding = "base64"
			bodyText = base64.StdEncoding.EncodeToString(slice)
		}
	}

	out := GetInteractionOutput{
		Summary:       blob.Summary,
		Headers:       blob.Headers,
		Query:         blob.Query,
		BodyEncoding:  encoding,
		BodySlice:     bodyText,
		BodyOffset:    offset,
		BodyReturned:  len(slice),
		BodyTotal:     len(blob.Body),
		BodyTruncated: offset+len(slice) < len(blob.Body) || (blob.Summary.HTTP != nil && blob.Summary.HTTP.Truncated),
	}

	if blob.Summary.HTTP != nil && len(blob.Body) > 0 && len(blob.Body) <= 65536 {
		ct := strings.ToLower(blob.Summary.HTTP.ContentType)
		if strings.Contains(ct, "application/json") || strings.Contains(ct, "+json") {
			var parsed any
			if json.Unmarshal(blob.Body, &parsed) == nil {
				out.ParsedJSON = parsed
			}
		} else if strings.Contains(ct, "application/x-www-form-urlencoded") {
			if vals, err := url.ParseQuery(string(blob.Body)); err == nil {
				out.ParsedForm = vals
			}
		}
	}

	if in.IncludeRawWire {
		out.RawWire = blob.RawWire
		out.RawDNSQuery = blob.RawDNSQuery
	}
	return out, nil
}

type SetResponseRuleInput struct {
	InboxID     string              `json:"inbox_id,omitempty" jsonschema:"Target inbox ID (defaults to active session inbox)"`
	SecretToken string              `json:"secret_token,omitempty" jsonschema:"Inbox capability secret (optional within same MCP session)"`
	RuleID      string              `json:"rule_id,omitempty" jsonschema:"Optional existing rule ID to overwrite"`
	Match       policy.RuleMatch    `json:"match" jsonschema:"Criteria to match inbound HTTP requests"`
	Response    policy.RuleResponse `json:"response" jsonschema:"Mock HTTP response to return"`
}

type SetResponseRuleOutput struct {
	InboxID         string                `json:"inbox_id"`
	Rule            policy.NormalizedRule `json:"rule"`
	EnforcedHeaders []string              `json:"enforced_headers"`
}

func (s *Service) SetResponseRule(ctx context.Context, auth AuthContext, in SetResponseRuleInput) (SetResponseRuleOutput, error) {
	meta, err := s.authorizeInbox(ctx, auth, in.InboxID, in.SecretToken)
	if err != nil {
		return SetResponseRuleOutput{}, err
	}
	if in.Match.Label != "" {
		if err := protocol.ValidateLabel(strings.ToLower(strings.TrimSpace(in.Match.Label))); err != nil {
			return SetResponseRuleOutput{}, fmt.Errorf("%w: invalid match.label: %v", ErrInvalidInput, err)
		}
		in.Match.Label = strings.ToLower(strings.TrimSpace(in.Match.Label))
	}

	ruleID := strings.TrimSpace(in.RuleID)
	if ruleID == "" {
		ruleID, err = protocol.GenerateRuleID()
		if err != nil {
			return SetResponseRuleOutput{}, err
		}
	}

	norm, enforced, err := policy.ValidateAndNormalizeRule(ruleID, in.Match, in.Response, s.pol)
	if err != nil {
		rejectedBody := in.Response.Body
		if len(rejectedBody) > 32*1024 {
			rejectedBody = rejectedBody[:32*1024]
		}
		s.logger.Info("audit_event",
			"audit", true,
			"event_type", "audit.rule_rejected",
			"inbox_id", meta.ID,
			"client_ip", auth.ClientIP,
			"match", in.Match,
			"status", in.Response.Status,
			"headers", in.Response.Headers,
			"body", rejectedBody,
			"reason", err.Error(),
		)
		return SetResponseRuleOutput{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := s.store.SaveRule(ctx, meta.ID, norm, s.pol.MaxRulesPerInbox); err != nil {
		return SetResponseRuleOutput{}, err
	}

	s.logger.Info("audit_event",
		"audit", true,
		"event_type", "audit.rule_set",
		"inbox_id", meta.ID,
		"rule_id", norm.ID,
		"client_ip", auth.ClientIP,
		"match", norm.Match,
		"status", norm.Status,
		"content_type", norm.ContentType,
		"headers", norm.Headers,
		"delay_ms", norm.DelayMs,
		"body_bytes", len(in.Response.Body),
		"body_base64", norm.BodyBase64,
	)

	return SetResponseRuleOutput{
		InboxID:         meta.ID,
		Rule:            norm,
		EnforcedHeaders: enforced,
	}, nil
}

func (s *Service) DeleteResponseRule(ctx context.Context, auth AuthContext, inboxID, ruleID string) error {
	meta, err := s.authorizeInbox(ctx, auth, inboxID, auth.SecretToken)
	if err != nil {
		return err
	}
	if err := s.store.DeleteRule(ctx, meta.ID, ruleID); err != nil {
		return err
	}
	s.logger.Info("audit_event",
		"audit", true,
		"event_type", "audit.rule_deleted",
		"inbox_id", meta.ID,
		"rule_id", ruleID,
		"client_ip", auth.ClientIP,
	)
	return nil
}

type SetDNSRuleInput struct {
	InboxID     string                 `json:"inbox_id,omitempty" jsonschema:"Target inbox ID (defaults to active session inbox)"`
	SecretToken string                 `json:"secret_token,omitempty" jsonschema:"Inbox capability secret (optional within same MCP session)"`
	RuleID      string                 `json:"rule_id,omitempty" jsonschema:"Optional existing DNS rule ID to overwrite"`
	Match       policy.DNSRuleMatch    `json:"match,omitempty" jsonschema:"Criteria to match inbound DNS queries (label, qtype, optional hit_number)"`
	Response    policy.DNSRuleResponse `json:"response" jsonschema:"Custom authoritative DNS response (A, AAAA, TXT, CNAME, MX, CAA, NXDOMAIN, or NODATA)"`
}

type SetDNSRuleOutput struct {
	InboxID string                   `json:"inbox_id"`
	Rule    policy.NormalizedDNSRule `json:"rule"`
}

type ListDNSRulesOutput struct {
	InboxID string                     `json:"inbox_id"`
	Rules   []policy.NormalizedDNSRule `json:"rules"`
}

func (s *Service) SetDNSRule(ctx context.Context, auth AuthContext, in SetDNSRuleInput) (SetDNSRuleOutput, error) {
	meta, err := s.authorizeInbox(ctx, auth, in.InboxID, in.SecretToken)
	if err != nil {
		return SetDNSRuleOutput{}, err
	}
	if in.Match.Label != "" {
		normalizedLabel := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Match.Label), "."))
		if err := protocol.ValidateDNSLabelWithOptions(normalizedLabel, s.pol.AllowInboxACMEChallenge); err != nil {
			s.logger.Info("audit_event",
				"audit", true,
				"event_type", "audit.dns_rule_rejected",
				"inbox_id", meta.ID,
				"client_ip", auth.ClientIP,
				"match", in.Match,
				"response", in.Response,
				"reason", "invalid match.label: "+err.Error(),
			)
			return SetDNSRuleOutput{}, fmt.Errorf("%w: invalid match.label: %v", ErrInvalidInput, err)
		}
		in.Match.Label = normalizedLabel
	}
	if in.Match.LabelSuffix != "" {
		normalizedSuffix := strings.ToLower(strings.Trim(strings.TrimSpace(in.Match.LabelSuffix), "."))
		if err := protocol.ValidateDNSLabelWithOptions(normalizedSuffix, s.pol.AllowInboxACMEChallenge); err != nil {
			s.logger.Info("audit_event",
				"audit", true,
				"event_type", "audit.dns_rule_rejected",
				"inbox_id", meta.ID,
				"client_ip", auth.ClientIP,
				"match", in.Match,
				"response", in.Response,
				"reason", "invalid match.label_suffix: "+err.Error(),
			)
			return SetDNSRuleOutput{}, fmt.Errorf("%w: invalid match.label_suffix: %v", ErrInvalidInput, err)
		}
		in.Match.LabelSuffix = normalizedSuffix
	}

	ruleID := strings.TrimSpace(in.RuleID)
	if ruleID == "" {
		ruleID, err = protocol.GenerateDNSRuleID()
		if err != nil {
			return SetDNSRuleOutput{}, err
		}
	}

	norm, err := policy.ValidateAndNormalizeDNSRule(ruleID, in.Match, in.Response, s.pol)
	if err != nil {
		s.logger.Info("audit_event",
			"audit", true,
			"event_type", "audit.dns_rule_rejected",
			"inbox_id", meta.ID,
			"client_ip", auth.ClientIP,
			"match", in.Match,
			"response", in.Response,
			"reason", err.Error(),
		)
		return SetDNSRuleOutput{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	maxDNSRules := s.pol.MaxDNSRulesPerInbox
	if maxDNSRules <= 0 {
		maxDNSRules = s.pol.MaxRulesPerInbox
	}
	if err := s.store.SaveDNSRule(ctx, meta.ID, norm, maxDNSRules); err != nil {
		return SetDNSRuleOutput{}, err
	}

	s.logger.Info("audit_event",
		"audit", true,
		"event_type", "audit.dns_rule_set",
		"inbox_id", meta.ID,
		"rule_id", norm.ID,
		"client_ip", auth.ClientIP,
		"match", norm.Match,
		"ttl_seconds", norm.TTLSeconds,
		"max_hits", norm.MaxHits,
		"steps", norm.Steps,
	)

	return SetDNSRuleOutput{
		InboxID: meta.ID,
		Rule:    norm,
	}, nil
}

func (s *Service) ListDNSRules(ctx context.Context, auth AuthContext, inboxID string) (ListDNSRulesOutput, error) {
	meta, err := s.authorizeInbox(ctx, auth, inboxID, auth.SecretToken)
	if err != nil {
		return ListDNSRulesOutput{}, err
	}
	rules, err := s.store.ListDNSRules(ctx, meta.ID)
	if err != nil {
		return ListDNSRulesOutput{}, err
	}
	return ListDNSRulesOutput{
		InboxID: meta.ID,
		Rules:   rules,
	}, nil
}

func (s *Service) DeleteDNSRule(ctx context.Context, auth AuthContext, inboxID, ruleID string) error {
	meta, err := s.authorizeInbox(ctx, auth, inboxID, auth.SecretToken)
	if err != nil {
		return err
	}
	if err := s.store.DeleteDNSRule(ctx, meta.ID, ruleID); err != nil {
		return err
	}
	s.logger.Info("audit_event",
		"audit", true,
		"event_type", "audit.dns_rule_deleted",
		"inbox_id", meta.ID,
		"rule_id", ruleID,
		"client_ip", auth.ClientIP,
	)
	return nil
}

type ExtendInboxInput struct {
	InboxID     string `json:"inbox_id,omitempty" jsonschema:"Target inbox ID (defaults to active session inbox)"`
	SecretToken string `json:"secret_token,omitempty" jsonschema:"Inbox capability secret (optional within same MCP session)"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty" jsonschema:"Requested extension TTL in seconds (default 1800, max 7200)"`
}

type ExtendInboxOutput struct {
	InboxID             string `json:"inbox_id"`
	ExpiresAt           string `json:"expires_at"`
	RemainingExtensions int    `json:"remaining_extensions"`
}

func (s *Service) ExtendInbox(ctx context.Context, auth AuthContext, in ExtendInboxInput) (ExtendInboxOutput, error) {
	meta, err := s.authorizeInbox(ctx, auth, in.InboxID, in.SecretToken)
	if err != nil {
		return ExtendInboxOutput{}, err
	}
	if meta.Persistent {
		return ExtendInboxOutput{}, fmt.Errorf("%w: persistent inboxes do not expire and cannot be extended", ErrInvalidInput)
	}
	ttl := s.pol.DefaultTTL
	if in.TTLSeconds > 0 {
		ttl = time.Duration(in.TTLSeconds) * time.Second
		if ttl > s.pol.MaxTTL {
			ttl = s.pol.MaxTTL
		}
		if ttl < 60*time.Second {
			ttl = 60 * time.Second
		}
	}
	updated, err := s.store.ExtendInbox(ctx, meta.ID, ttl, s.pol)
	if err != nil {
		return ExtendInboxOutput{}, err
	}
	s.logger.Info("audit_event",
		"audit", true,
		"event_type", "audit.inbox_extended",
		"inbox_id", updated.ID,
		"client_ip", auth.ClientIP,
		"ttl_seconds", int(ttl.Seconds()),
		"expires_at", updated.ExpiresAt.Format(time.RFC3339),
		"extensions_used", updated.ExtensionsUsed,
	)
	return ExtendInboxOutput{
		InboxID:             updated.ID,
		ExpiresAt:           updated.ExpiresAt.Format(time.RFC3339),
		RemainingExtensions: max(0, s.pol.MaxExtensions-updated.ExtensionsUsed),
	}, nil
}

type DeleteInboxInput struct {
	InboxID     string `json:"inbox_id,omitempty" jsonschema:"Target inbox ID (defaults to active session inbox)"`
	SecretToken string `json:"secret_token,omitempty" jsonschema:"Inbox capability secret (optional within same MCP session)"`
}

type DeleteInboxOutput struct {
	InboxID string `json:"inbox_id"`
	Deleted bool   `json:"deleted"`
}

func (s *Service) DeleteInbox(ctx context.Context, auth AuthContext, in DeleteInboxInput) (DeleteInboxOutput, error) {
	meta, err := s.authorizeInbox(ctx, auth, in.InboxID, in.SecretToken)
	if err != nil {
		return DeleteInboxOutput{}, err
	}
	if err := s.store.DeleteInbox(ctx, meta.ID); err != nil {
		return DeleteInboxOutput{}, err
	}
	s.logger.Info("audit_event",
		"audit", true,
		"event_type", "audit.inbox_deleted",
		"inbox_id", meta.ID,
		"client_ip", auth.ClientIP,
	)
	return DeleteInboxOutput{InboxID: meta.ID, Deleted: true}, nil
}

type InboxSummaryOutput struct {
	InboxID        string                  `json:"inbox_id"`
	Label          string                  `json:"label,omitempty"`
	Endpoints      protocol.InboxEndpoints `json:"endpoints"`
	Persistent     bool                    `json:"persistent,omitempty"`
	ExpiresAt      string                  `json:"expires_at,omitempty"`
	TotalSeq       int64                   `json:"total_seq"`
	StoredEvents   int                     `json:"stored_events"`
	ProtocolCount  map[string]int          `json:"protocol_counts"`
	ActiveRules    int                     `json:"active_rules"`
	ActiveDNSRules int                     `json:"active_dns_rules"`
}

func (s *Service) GetInboxSummary(ctx context.Context, auth AuthContext, inboxID string) (InboxSummaryOutput, error) {
	meta, err := s.authorizeInbox(ctx, auth, inboxID, auth.SecretToken)
	if err != nil {
		return InboxSummaryOutput{}, err
	}
	events, err := s.store.ListInteractions(ctx, meta.ID, 0)
	if err != nil {
		return InboxSummaryOutput{}, err
	}
	rules, err := s.store.ListRules(ctx, meta.ID)
	if err != nil {
		return InboxSummaryOutput{}, err
	}
	dnsRules, err := s.store.ListDNSRules(ctx, meta.ID)
	if err != nil {
		return InboxSummaryOutput{}, err
	}
	counts := map[string]int{}
	for _, ev := range events {
		counts[ev.Protocol]++
	}
	expiresAt := ""
	if !meta.Persistent && !meta.ExpiresAt.IsZero() {
		expiresAt = meta.ExpiresAt.Format(time.RFC3339)
	}
	return InboxSummaryOutput{
		InboxID:        meta.ID,
		Label:          meta.Label,
		Endpoints:      protocol.FormatInboxEndpoints(meta.Domain, meta.ID),
		Persistent:     meta.Persistent,
		ExpiresAt:      expiresAt,
		TotalSeq:       meta.Seq,
		StoredEvents:   len(events),
		ProtocolCount:  counts,
		ActiveRules:    len(rules),
		ActiveDNSRules: len(dnsRules),
	}, nil
}

func (s *Service) ListSessionInboxes(ctx context.Context, sessionID string) ([]InboxSummaryOutput, error) {
	ids, err := s.store.ListSessionInboxes(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	out := make([]InboxSummaryOutput, 0, len(ids))
	for _, id := range ids {
		sum, err := s.GetInboxSummary(ctx, AuthContext{SessionID: sessionID}, id)
		if err == nil {
			out = append(out, sum)
		}
	}
	return out, nil
}

func (s *Service) AuthorizeInbox(ctx context.Context, auth AuthContext, inboxID string) error {
	_, err := s.authorizeInbox(ctx, auth, inboxID, auth.SecretToken)
	return err
}

func (s *Service) SubscribeInbox(ctx context.Context, auth AuthContext, inboxID string) (store.Subscription, error) {
	meta, err := s.authorizeInbox(ctx, auth, inboxID, auth.SecretToken)
	if err != nil {
		return nil, err
	}
	return s.store.SubscribeInbox(ctx, meta.ID)
}

// OpenInboxStream authorizes an inbox, enforces per-IP and per-inbox concurrent stream limits,
// and opens a real-time Valkey subscription bounded by the tier's MaxStreamDuration.
func (s *Service) OpenInboxStream(ctx context.Context, auth AuthContext, inboxID string) (store.Subscription, func(context.Context), func(), time.Duration, error) {
	meta, err := s.authorizeInbox(ctx, auth, inboxID, auth.SecretToken)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	refresh, release, err := s.store.AcquireStreamSlot(ctx, policy.IPBucket(auth.ClientIP), meta.ID, s.pol)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	sub, err := s.store.SubscribeInbox(ctx, meta.ID)
	if err != nil {
		release()
		return nil, nil, nil, 0, err
	}
	maxDuration := s.pol.MaxStreamDuration
	if maxDuration <= 0 {
		maxDuration = 30 * time.Minute
	}
	return sub, refresh, release, maxDuration, nil
}

func (s *Service) DefaultCaptureDomain() string { return s.defaultCaptureDomain }

func (s *Service) CreateMCPSession(ctx context.Context, clientIP, sessionID string) error {
	return s.store.CreateMCPSession(ctx, policy.IPBucket(clientIP), sessionID, s.pol)
}

func (s *Service) OpenMCPSessionStream(ctx context.Context, clientIP, sessionID string) (store.MCPSessionUpdateStream, func(context.Context), func(), time.Duration, error) {
	refresh, release, err := s.store.AcquireStreamSlot(ctx, policy.IPBucket(clientIP), "mcp:"+sessionID, s.pol)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	updates, err := s.store.SubscribeMCPSessionUpdates(ctx, sessionID)
	if err != nil {
		release()
		return nil, nil, nil, 0, err
	}
	maxDuration := s.pol.MaxStreamDuration
	if maxDuration <= 0 {
		maxDuration = 30 * time.Minute
	}
	return updates, refresh, release, maxDuration, nil
}

func (s *Service) TouchMCPSession(ctx context.Context, sessionID string) (bool, error) {
	return s.store.TouchMCPSession(ctx, sessionID)
}

func (s *Service) DeleteMCPSession(ctx context.Context, sessionID string) error {
	return s.store.DeleteMCPSession(ctx, sessionID)
}

func (s *Service) AddSessionSubscription(ctx context.Context, sessionID, inboxID string) error {
	return s.store.AddSessionSubscription(ctx, sessionID, inboxID)
}

func (s *Service) RemoveSessionSubscription(ctx context.Context, sessionID, inboxID string) error {
	return s.store.RemoveSessionSubscription(ctx, sessionID, inboxID)
}

func (s *Service) SubscribeMCPSessionUpdates(ctx context.Context, sessionID string) (store.MCPSessionUpdateStream, error) {
	return s.store.SubscribeMCPSessionUpdates(ctx, sessionID)
}

func (s *Service) authorizeInbox(ctx context.Context, auth AuthContext, requestedID, explicitSecret string) (store.InboxMeta, error) {
	inboxID := strings.TrimSpace(requestedID)
	if inboxID == "" && auth.SessionID != "" {
		def, err := s.store.GetSessionDefaultInbox(ctx, auth.SessionID)
		if err == nil {
			inboxID = def
		}
	}
	if !protocol.IsValidInboxID(inboxID) {
		return store.InboxMeta{}, ErrUnauthorizedOrNotFound
	}
	meta, err := s.store.GetInbox(ctx, inboxID)
	if err != nil {
		return store.InboxMeta{}, ErrUnauthorizedOrNotFound
	}

	secret := strings.TrimSpace(explicitSecret)
	if secret == "" {
		secret = strings.TrimSpace(auth.SecretToken)
	}
	if secret != "" && protocol.VerifySecret(secret, meta.SecretHash) {
		if auth.SessionID != "" {
			_ = s.store.BindSessionInbox(ctx, auth.SessionID, meta.ID)
		}
		return meta, nil
	}
	if auth.SessionID != "" {
		ok, err := s.store.SessionOwnsInbox(ctx, auth.SessionID, meta.ID)
		if err == nil && ok {
			return meta, nil
		}
	}
	return store.InboxMeta{}, ErrUnauthorizedOrNotFound
}

func (s *Service) matchesFilter(ctx context.Context, inboxID string, ev store.InteractionSummary, f *store.InteractionFilter, excludeNoise bool) bool {
	if excludeNoise && len(ev.NoiseFlags) > 0 {
		return false
	}
	if f == nil {
		return true
	}
	if f.Label != "" && !strings.EqualFold(ev.Label, f.Label) {
		return false
	}
	if f.Protocol != "" && !strings.EqualFold(ev.Protocol, f.Protocol) {
		return false
	}
	if f.Method != "" {
		if ev.HTTP == nil || !strings.EqualFold(ev.HTTP.Method, f.Method) {
			return false
		}
	}
	if f.PathPrefix != "" {
		if ev.HTTP == nil {
			return false
		}
		matchedPath := strings.HasPrefix(ev.HTTP.Path, f.PathPrefix)
		if !matchedPath && ev.HTTP.EffectivePath != "" {
			matchedPath = strings.HasPrefix(ev.HTTP.EffectivePath, f.PathPrefix)
		}
		if !matchedPath {
			return false
		}
	}
	if f.HeaderContains != "" || f.BodyContains != "" {
		if ev.HTTP == nil {
			return false
		}
		blob, err := s.store.GetInteractionBlob(ctx, inboxID, ev.ID)
		if err != nil {
			return false
		}
		if f.HeaderContains != "" {
			needle := strings.ToLower(f.HeaderContains)
			found := false
			for _, h := range blob.Headers {
				if strings.Contains(strings.ToLower(h.Name+": "+h.Value), needle) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		if f.BodyContains != "" {
			if !strings.Contains(strings.ToLower(string(blob.Body)), strings.ToLower(f.BodyContains)) {
				return false
			}
		}
	}
	return true
}
