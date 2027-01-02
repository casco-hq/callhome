package store

import (
	"time"

	"github.com/casco-hq/callhome/internal/policy"
)

// InboxMeta holds the metadata of an active ephemeral callback inbox.
type InboxMeta struct {
	ID                     string    `json:"id"`
	SecretHash             string    `json:"-"`
	Domain                 string    `json:"domain"`
	Label                  string    `json:"label,omitempty"`
	Tier                   string    `json:"tier"`
	RedactSensitiveHeaders bool      `json:"redact_sensitive_headers"`
	CreatedAt              time.Time `json:"created_at"`
	ExpiresAt              time.Time `json:"expires_at"`
	ExtensionsUsed         int       `json:"extensions_used"`
	Seq                    int64     `json:"seq"`
}

// ProbeMeta holds optional user-registered probe metadata for correlation.
type ProbeMeta struct {
	Label     string    `json:"label"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// SourceInfo holds enriched caller network metadata.
type SourceInfo struct {
	IP    string `json:"ip"`
	ASN   string `json:"asn,omitempty"`
	Org   string `json:"org,omitempty"`
	Cloud string `json:"cloud,omitempty"`
}

// HTTPSummary is the compact HTTP summary returned by list/wait tools.
type HTTPSummary struct {
	Method        string   `json:"method"`
	Host          string   `json:"host"`
	Path          string   `json:"path"`
	EffectivePath string   `json:"effective_path,omitempty"`
	QueryKeys     []string `json:"query_keys,omitempty"`
	UserAgent     string   `json:"user_agent,omitempty"`
	ContentType   string   `json:"content_type,omitempty"`
	BodyBytes     int      `json:"body_bytes"`
	Truncated     bool     `json:"truncated,omitempty"`
	BodySHA256    string   `json:"body_sha256,omitempty"`
	BodyPreview   string   `json:"body_preview,omitempty"`
	MatchedRule   string   `json:"matched_rule,omitempty"`
}

// TLSSummary holds handshake & JA4 fingerprint telemetry for HTTPS hits.
type TLSSummary struct {
	SNI     string `json:"sni,omitempty"`
	Version string `json:"version,omitempty"`
	ALPN    string `json:"alpn,omitempty"`
	JA4     string `json:"ja4,omitempty"`
}

// DNSSummary holds structured DNS query telemetry.
type DNSSummary struct {
	QName            string `json:"qname"`
	QType            string `json:"qtype"`
	RCode            string `json:"rcode"`
	Transport        string `json:"transport"` // "udp" or "tcp"
	EDNSClientSubnet string `json:"edns_client_subnet,omitempty"`
	MatchedRule      string `json:"matched_rule,omitempty"`
}

// WebSocketSummary holds telemetry for captured RFC 6455 WebSocket upgrade callbacks.
type WebSocketSummary struct {
	Origin         string `json:"origin,omitempty"`
	Subprotocol    string `json:"subprotocol,omitempty"`
	Version        string `json:"version,omitempty"`
	Upgraded       bool   `json:"upgraded"`
	FramesCaptured int    `json:"frames_captured"`
}

// InteractionSummary is the token-efficient event record returned by wait/list.
// Keep Seq as the first field so the atomic Lua script can stamp the sequence number deterministically.
type InteractionSummary struct {
	Seq                 int64             `json:"seq"`
	ID                  string            `json:"id"`
	InboxID             string            `json:"inbox_id"`
	ReceivedAt          time.Time         `json:"received_at"`
	MsSinceInboxCreated int64             `json:"ms_since_inbox_created"`
	Protocol            string            `json:"protocol"` // "http", "https", "dns", "ws", "wss"
	Label               string            `json:"label,omitempty"`
	ProbeNote           string            `json:"probe_note,omitempty"`
	Source              SourceInfo        `json:"source"`
	HTTP                *HTTPSummary      `json:"http,omitempty"`
	TLS                 *TLSSummary       `json:"tls,omitempty"`
	DNS                 *DNSSummary       `json:"dns,omitempty"`
	WebSocket           *WebSocketSummary `json:"websocket,omitempty"`
	NoiseFlags          []string          `json:"noise_flags,omitempty"`
}

// InteractionBlob is stored compressed (zstd) separately and loaded only on get_interaction.
type InteractionBlob struct {
	Summary     InteractionSummary  `json:"summary"`
	Headers     []policy.HeaderPair `json:"headers,omitempty"`
	Query       map[string][]string `json:"query,omitempty"`
	Body        []byte              `json:"body,omitempty"`
	RawWire     string              `json:"raw_wire,omitempty"`
	RawDNSQuery string              `json:"raw_dns_query,omitempty"`
}

// InteractionFilter narrows list_interactions and wait_for_callback results.
type InteractionFilter struct {
	Label          string `json:"label,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	Method         string `json:"method,omitempty"`
	PathPrefix     string `json:"path_prefix,omitempty"`
	HeaderContains string `json:"header_contains,omitempty"`
	BodyContains   string `json:"body_contains,omitempty"`
}
