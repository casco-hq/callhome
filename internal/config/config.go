package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/casco-hq/callhome/internal/audit"
)

// CAARecord represents an authoritative DNS CAA record (RFC 8659 / RFC 8657).
type CAARecord struct {
	Flag  uint8
	Tag   string
	Value string
}

type Config struct {
	ValkeyAddr     string
	ValkeyPassword string
	ValkeyTLS      bool
	ValkeyDB       int

	CaptureDomains       []string
	DefaultCaptureDomain string
	CapturePublicIPs     []string
	CapturePublicHost    string
	DNSCAA               []CAARecord

	HTTPAddr   string
	HTTPSAddr  string
	DNSAddr    string
	HealthAddr string

	TLSMode     string // "acme", "selfsigned", "off"
	ACMEEmail   string
	ACMEStaging bool

	MCPAddr           string
	MCPPublicBaseURL  string
	MCPHost           string
	WebOrigin         string
	TrustProxyHeaders bool
	TrustedProxyHops  int

	GeoIPASNPath string

	AuditLogMode              audit.Mode
	PolicyFile                string
	PolicyJSON                string
	AllowPrivateDNSAnswers    bool
	AllowPrivateDNSAnswersSet bool
	AllowDNSRebinding         bool
	AllowDNSRebindingSet      bool

	WebhookURL     string
	WebhookSecret  string
	WebhookFilter  string // "all" or "persistent"
	WebhookTimeout time.Duration
}

func Load() (Config, error) {
	domains := splitCSV(envOrDefault("CALLHOME_CAPTURE_DOMAINS", "localhost.localtest"))
	if len(domains) == 0 {
		return Config{}, fmt.Errorf("CALLHOME_CAPTURE_DOMAINS must contain at least one domain")
	}
	for i, d := range domains {
		domains[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	}

	defaultDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(envOrDefault("CALLHOME_DEFAULT_CAPTURE_DOMAIN", domains[0])), "."))
	found := false
	for _, d := range domains {
		if d == defaultDomain {
			found = true
			break
		}
	}
	if !found {
		return Config{}, fmt.Errorf("CALLHOME_DEFAULT_CAPTURE_DOMAIN %q is not in CALLHOME_CAPTURE_DOMAINS", defaultDomain)
	}

	tlsMode := strings.ToLower(strings.TrimSpace(envOrDefault("CALLHOME_TLS_MODE", "selfsigned")))
	switch tlsMode {
	case "acme", "selfsigned", "off":
	default:
		return Config{}, fmt.Errorf("invalid CALLHOME_TLS_MODE %q (expected acme, selfsigned, or off)", tlsMode)
	}

	auditLogMode, err := audit.ParseMode(os.Getenv("CALLHOME_AUDIT_LOG_MODE"))
	if err != nil {
		return Config{}, err
	}

	dnsCAA, err := ParseCAARecords(os.Getenv("CALLHOME_DNS_CAA_RECORDS"))
	if err != nil {
		return Config{}, err
	}

	policyFile := strings.TrimSpace(os.Getenv("CALLHOME_POLICY_FILE"))
	policyJSON := strings.TrimSpace(os.Getenv("CALLHOME_POLICY_JSON"))
	if policyFile != "" && policyJSON != "" {
		return Config{}, fmt.Errorf("specify either CALLHOME_POLICY_FILE or CALLHOME_POLICY_JSON, not both")
	}

	allowPrivateDNS, allowPrivateDNSSet := envBoolWithSet("CALLHOME_ALLOW_PRIVATE_DNS_ANSWERS", false)
	allowDNSRebinding, allowDNSRebindingSet := envBoolWithSet("CALLHOME_ALLOW_DNS_REBINDING", false)

	webhookURL := strings.TrimSpace(os.Getenv("CALLHOME_WEBHOOK_URL"))
	if webhookURL != "" {
		parsedWebhook, err := url.Parse(webhookURL)
		if err != nil || (parsedWebhook.Scheme != "http" && parsedWebhook.Scheme != "https") || parsedWebhook.Host == "" {
			return Config{}, fmt.Errorf("invalid CALLHOME_WEBHOOK_URL %q (expected http:// or https:// URL)", webhookURL)
		}
	}
	webhookFilter := strings.ToLower(strings.TrimSpace(envOrDefault("CALLHOME_WEBHOOK_FILTER", "all")))
	switch webhookFilter {
	case "all", "persistent":
	default:
		return Config{}, fmt.Errorf("invalid CALLHOME_WEBHOOK_FILTER %q (expected all or persistent)", webhookFilter)
	}
	webhookTimeoutMs := envInt("CALLHOME_WEBHOOK_TIMEOUT_MS", 5000)
	if webhookTimeoutMs < 100 || webhookTimeoutMs > 30000 {
		return Config{}, fmt.Errorf("invalid CALLHOME_WEBHOOK_TIMEOUT_MS %d (must be between 100 and 30000)", webhookTimeoutMs)
	}

	return Config{
		ValkeyAddr:                envOrDefault("CALLHOME_VALKEY_ADDR", "127.0.0.1:6379"),
		ValkeyPassword:            os.Getenv("CALLHOME_VALKEY_PASSWORD"),
		ValkeyTLS:                 envBool("CALLHOME_VALKEY_TLS", false),
		ValkeyDB:                  envInt("CALLHOME_VALKEY_DB", 0),
		CaptureDomains:            domains,
		DefaultCaptureDomain:      defaultDomain,
		CapturePublicIPs:          splitCSV(os.Getenv("CALLHOME_CAPTURE_PUBLIC_IPS")),
		CapturePublicHost:         strings.TrimSpace(os.Getenv("CALLHOME_CAPTURE_PUBLIC_HOST")),
		DNSCAA:                    dnsCAA,
		HTTPAddr:                  envOrDefault("CALLHOME_HTTP_ADDR", ":8080"),
		HTTPSAddr:                 envOrDefault("CALLHOME_HTTPS_ADDR", ":8443"),
		DNSAddr:                   envOrDefault("CALLHOME_DNS_ADDR", ":5353"),
		HealthAddr:                envOrDefault("CALLHOME_HEALTH_ADDR", ":8081"),
		TLSMode:                   tlsMode,
		ACMEEmail:                 strings.TrimSpace(os.Getenv("CALLHOME_ACME_EMAIL")),
		ACMEStaging:               envBool("CALLHOME_ACME_STAGING", false),
		MCPAddr:                   envOrDefault("CALLHOME_MCP_ADDR", ":8080"),
		MCPPublicBaseURL:          strings.TrimRight(strings.TrimSpace(os.Getenv("CALLHOME_MCP_PUBLIC_BASE_URL")), "/"),
		MCPHost:                   strings.ToLower(strings.TrimSpace(os.Getenv("CALLHOME_MCP_HOST"))),
		WebOrigin:                 strings.TrimRight(strings.TrimSpace(os.Getenv("CALLHOME_WEB_ORIGIN")), "/"),
		TrustProxyHeaders:         envBool("CALLHOME_TRUST_PROXY_HEADERS", false),
		TrustedProxyHops:          envInt("CALLHOME_TRUSTED_PROXY_HOPS", 1),
		GeoIPASNPath:              strings.TrimSpace(os.Getenv("CALLHOME_GEOIP_ASN_PATH")),
		AuditLogMode:              auditLogMode,
		PolicyFile:                policyFile,
		PolicyJSON:                policyJSON,
		AllowPrivateDNSAnswers:    allowPrivateDNS,
		AllowPrivateDNSAnswersSet: allowPrivateDNSSet,
		AllowDNSRebinding:         allowDNSRebinding,
		AllowDNSRebindingSet:      allowDNSRebindingSet,
		WebhookURL:                webhookURL,
		WebhookSecret:             os.Getenv("CALLHOME_WEBHOOK_SECRET"),
		WebhookFilter:             webhookFilter,
		WebhookTimeout:            time.Duration(webhookTimeoutMs) * time.Millisecond,
	}, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	val, _ := envBoolWithSet(key, fallback)
	return val
}

func envBoolWithSet(key string, fallback bool) (bool, bool) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, false
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return fallback, false
	}
	return parsed, true
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return parsed
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ParseCAARecords parses pipe- or newline-separated CAA records in standard zone format:
// `<flag> <tag> "<value>"` (e.g. `0 issue "letsencrypt.org; accounturi=...; validationmethods=dns-01"`).
func ParseCAARecords(raw string) ([]CAARecord, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "|", "\n")
	lines := strings.Split(normalized, "\n")

	out := make([]CAARecord, 0, len(lines))
	for _, line := range lines {
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, " ", 3)
		if len(parts) < 3 {
			return nil, fmt.Errorf("invalid CALLHOME_DNS_CAA_RECORDS entry %q (expected '<flag> <tag> <value>')", entry)
		}
		flagVal, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid CAA flag in %q: %w", entry, err)
		}
		tag := strings.ToLower(strings.TrimSpace(parts[1]))
		if tag == "" {
			return nil, fmt.Errorf("missing CAA tag in %q", entry)
		}
		for i := 0; i < len(tag); i++ {
			c := tag[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				return nil, fmt.Errorf("invalid CAA tag %q in %q", tag, entry)
			}
		}
		val := strings.TrimSpace(parts[2])
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		out = append(out, CAARecord{
			Flag:  uint8(flagVal),
			Tag:   tag,
			Value: val,
		})
	}
	return out, nil
}
