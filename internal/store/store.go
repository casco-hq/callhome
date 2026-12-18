package store

import (
	"context"
	"errors"
	"time"

	"github.com/casco-hq/callhome/internal/policy"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrQuotaExceeded = errors.New("quota exceeded")
	ErrConflict      = errors.New("already exists")
)

// Subscription delivers real-time InteractionSummary events for an inbox.
type Subscription interface {
	Events() <-chan InteractionSummary
	Close() error
}

// MCPSessionUpdateStream delivers resource URI update notifications for an MCP session.
type MCPSessionUpdateStream interface {
	URIs() <-chan string
	Close() error
}

// Store abstracts ephemeral Valkey storage so a future persistent Postgres+S3 tier can plug in cleanly.
type Store interface {
	Ping(ctx context.Context) error

	// Inboxes
	CreateInbox(ctx context.Context, meta InboxMeta, ttl time.Duration, ipBucket string, pol policy.TierPolicy) error
	GetInbox(ctx context.Context, inboxID string) (InboxMeta, error)
	ExtendInbox(ctx context.Context, inboxID string, newTTL time.Duration, pol policy.TierPolicy) (InboxMeta, error)
	DeleteInbox(ctx context.Context, inboxID string) error

	// Probes
	SaveProbe(ctx context.Context, inboxID string, probe ProbeMeta, maxProbes int) error
	GetProbe(ctx context.Context, inboxID, label string) (ProbeMeta, bool, error)

	// Response rules
	SaveRule(ctx context.Context, inboxID string, rule policy.NormalizedRule, maxRules int) error
	ListRules(ctx context.Context, inboxID string) ([]policy.NormalizedRule, error)
	DeleteRule(ctx context.Context, inboxID, ruleID string) error
	IncrementRuleHit(ctx context.Context, inboxID, ruleID string) (int, error)

	// DNS response rules
	SaveDNSRule(ctx context.Context, inboxID string, rule policy.NormalizedDNSRule, maxRules int) error
	ListDNSRules(ctx context.Context, inboxID string) ([]policy.NormalizedDNSRule, error)
	DeleteDNSRule(ctx context.Context, inboxID, ruleID string) error
	IncrementDNSRuleHit(ctx context.Context, inboxID, ruleID string) (int, error)

	// Interactions & Pub/Sub
	AppendInteraction(ctx context.Context, inboxID string, summary InteractionSummary, blob InteractionBlob, maxEvents int, persistentEventTTL time.Duration) (int64, error)
	ListInteractions(ctx context.Context, inboxID string, afterSeq int64) ([]InteractionSummary, error)
	GetInteractionBlob(ctx context.Context, inboxID, interactionID string) (InteractionBlob, error)
	SubscribeInbox(ctx context.Context, inboxID string) (Subscription, error)

	// Waiter & stream concurrency guards
	AcquireWaiterSlot(ctx context.Context, ipBucket, inboxID string, pol policy.TierPolicy) (func(), error)
	AcquireStreamSlot(ctx context.Context, ipBucket, inboxID string, pol policy.TierPolicy) (refresh func(context.Context), release func(), err error)

	// MCP session lifecycle, inbox bindings, and shared resource subscriptions
	CreateMCPSession(ctx context.Context, ipBucket, sessionID string, pol policy.TierPolicy) error
	TouchMCPSession(ctx context.Context, sessionID string) (bool, error)
	DeleteMCPSession(ctx context.Context, sessionID string) error
	BindSessionInbox(ctx context.Context, sessionID, inboxID string) error
	SessionOwnsInbox(ctx context.Context, sessionID, inboxID string) (bool, error)
	GetSessionDefaultInbox(ctx context.Context, sessionID string) (string, error)
	ListSessionInboxes(ctx context.Context, sessionID string) ([]string, error)
	AddSessionSubscription(ctx context.Context, sessionID, inboxID string) error
	RemoveSessionSubscription(ctx context.Context, sessionID, inboxID string) error
	ListSessionSubscriptions(ctx context.Context, sessionID string) ([]string, error)
	SubscribeMCPSessionUpdates(ctx context.Context, sessionID string) (MCPSessionUpdateStream, error)

	// ACME DNS-01 TXT challenge helpers
	AddACMETXT(ctx context.Context, fqdn, value string, ttl time.Duration) error
	RemoveACMETXT(ctx context.Context, fqdn, value string) error
	GetACMETXTs(ctx context.Context, fqdn string) ([]string, error)
}
