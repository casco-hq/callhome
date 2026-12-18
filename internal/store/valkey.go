package store

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/redis/go-redis/v9"

	"github.com/casco-hq/callhome/internal/policy"
)

const (
	sessionTTL    = 2 * time.Hour
	waiterTTL     = 35 * time.Second
	streamSlotTTL = 60 * time.Second
)

var (
	zstdEncoder, _ = zstd.NewWriter(nil)
	zstdDecoder, _ = zstd.NewReader(nil)
)

// createInboxScript atomically creates an inbox hash only if it does not already exist,
// setting a millisecond TTL for ephemeral inboxes or leaving the key persistent when ttl_ms == 0.
var createInboxScript = redis.NewScript(`
local meta_key = KEYS[1]
if redis.call('EXISTS', meta_key) == 1 then
  return 0
end

redis.call('HSET', meta_key,
  'id', ARGV[1],
  'secret_hash', ARGV[2],
  'domain', ARGV[3],
  'label', ARGV[4],
  'tier', ARGV[5],
  'redact_sensitive_headers', ARGV[6],
  'persistent', ARGV[7],
  'created_at', ARGV[8],
  'expires_at', ARGV[9],
  'extensions_used', '0',
  'seq', ARGV[10]
)

local ttl_ms = tonumber(ARGV[11])
if ttl_ms > 0 then
  redis.call('PEXPIRE', meta_key, ttl_ms)
end
return 1
`)

// appendInteractionScript atomically verifies inbox existence, increments seq,
// stamps seq into summary JSON, appends & trims the event list, stores the blob,
// and publishes to the waiter Pub/Sub channel.
var appendInteractionScript = redis.NewScript(`
local meta_key = KEYS[1]
local events_key = KEYS[2]
local blob_key = KEYS[3]
local wait_channel = ARGV[1]
local summary_json = ARGV[2]
local blob_bytes = ARGV[3]
local max_events = tonumber(ARGV[4])
local persistent_event_ttl_ms = tonumber(ARGV[5])

if redis.call('EXISTS', meta_key) == 0 then
  return 0
end

local ttl = redis.call('PTTL', meta_key)
if ttl == -2 or ttl == 0 then
  return 0
end

local event_ttl = ttl
if ttl == -1 then
  event_ttl = persistent_event_ttl_ms
end
if event_ttl <= 0 then
  return 0
end

local seq = redis.call('HINCRBY', meta_key, 'seq', 1)
local final_summary = string.gsub(summary_json, '"seq":0', '"seq":' .. tostring(seq), 1)

redis.call('RPUSH', events_key, final_summary)
redis.call('LTRIM', events_key, -max_events, -1)
redis.call('PEXPIRE', events_key, event_ttl)
redis.call('SET', blob_key, blob_bytes, 'PX', event_ttl)
redis.call('PUBLISH', wait_channel, final_summary)
return seq
`)

// slidingWindowScript enforces a per-IP hourly creation rate limit atomically.
var slidingWindowScript = redis.NewScript(`
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local max_count = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= max_count then
  return 0
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return 1
`)

// acquireWaiterScript enforces concurrent waiter limits per IP and per inbox atomically.
var acquireWaiterScript = redis.NewScript(`
local ip_key = KEYS[1]
local inbox_key = KEYS[2]
local max_ip = tonumber(ARGV[1])
local max_inbox = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])

local cur_ip = tonumber(redis.call('GET', ip_key) or '0')
if cur_ip >= max_ip then
  return -1
end
local cur_inbox = tonumber(redis.call('GET', inbox_key) or '0')
if cur_inbox >= max_inbox then
  return -2
end

redis.call('INCR', ip_key)
redis.call('PEXPIRE', ip_key, ttl_ms)
redis.call('INCR', inbox_key)
redis.call('PEXPIRE', inbox_key, ttl_ms)
return 1
`)

var releaseWaiterScript = redis.NewScript(`
local ip_key = KEYS[1]
local inbox_key = KEYS[2]

local v1 = redis.call('DECR', ip_key)
if v1 <= 0 then
  redis.call('DEL', ip_key)
end
local v2 = redis.call('DECR', inbox_key)
if v2 <= 0 then
  redis.call('DEL', inbox_key)
end
return 1
`)

// ValkeyStore implements Store using Valkey/Redis.
type ValkeyStore struct {
	client *redis.Client
	nowFn  func() time.Time
}

// NewValkeyClient builds a configured go-redis client for Valkey.
func NewValkeyClient(addr, password string, useTLS bool, db int) *redis.Client {
	opts := &redis.Options{
		Addr:         addr,
		Password:     password,
		DB:           db,
		DialTimeout:  3 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
		PoolSize:     64,
	}
	if useTLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return redis.NewClient(opts)
}

func NewValkeyStore(client *redis.Client) *ValkeyStore {
	return &ValkeyStore{
		client: client,
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
}

func (s *ValkeyStore) Client() *redis.Client { return s.client }

func (s *ValkeyStore) Ping(ctx context.Context) error {
	return s.client.Ping(ctx).Err()
}

func metaKey(id string) string             { return "inbox:" + id + ":meta" }
func probesKey(id string) string           { return "inbox:" + id + ":probes" }
func rulesKey(id string) string            { return "inbox:" + id + ":rules" }
func ruleHitsKey(id string) string         { return "inbox:" + id + ":rule_hits" }
func dnsRulesKey(id string) string         { return "inbox:" + id + ":dns_rules" }
func dnsRuleHitsKey(id string) string      { return "inbox:" + id + ":dns_rule_hits" }
func eventsKey(id string) string           { return "inbox:" + id + ":events" }
func blobKey(id, intID string) string      { return "inbox:" + id + ":blob:" + intID }
func waitChannel(id string) string         { return "wait:" + id }
func sessionKey(sid string) string         { return "session:" + sid }
func sessionCtrlChannel(sid string) string { return "session_ctrl:" + sid }
func rlCreateKey(bucket string) string     { return "rl:create:" + bucket }
func rlActiveKey(bucket string) string     { return "rl:active:" + bucket }
func rlWaitIPKey(bucket string) string     { return "rl:wait:ip:" + bucket }
func rlWaitInboxKey(id string) string      { return "rl:wait:inbox:" + id }
func rlStreamIPKey(bucket string) string   { return "rl:stream:ip:" + bucket }
func rlStreamInboxKey(id string) string    { return "rl:stream:inbox:" + id }
func rlMCPInitKey(bucket string) string    { return "rl:mcp_init:" + bucket }
func acmeTXTKey(fqdn string) string {
	return "acme:txt:" + strings.ToLower(strings.TrimSuffix(fqdn, "."))
}

func (s *ValkeyStore) CreateInbox(ctx context.Context, meta InboxMeta, ttl time.Duration, ipBucket string, pol policy.TierPolicy) error {
	now := s.nowFn()
	// 1. Check active inbox count for this IP bucket (prune expired IDs first).
	if ipBucket != "" && pol.MaxActiveInboxesPerIP > 0 {
		activeKey := rlActiveKey(ipBucket)
		members, err := s.client.SMembers(ctx, activeKey).Result()
		if err != nil {
			return fmt.Errorf("read active inboxes: %w", err)
		}
		activeCount := 0
		var stale []any
		for _, id := range members {
			exists, err := s.client.Exists(ctx, metaKey(id)).Result()
			if err != nil {
				return fmt.Errorf("check active inbox: %w", err)
			}
			if exists > 0 {
				activeCount++
			} else {
				stale = append(stale, id)
			}
		}
		if len(stale) > 0 {
			_ = s.client.SRem(ctx, activeKey, stale...).Err()
		}
		if activeCount >= pol.MaxActiveInboxesPerIP {
			return fmt.Errorf("%w: maximum active inboxes (%d) reached for this IP", ErrQuotaExceeded, pol.MaxActiveInboxesPerIP)
		}
	}

	// 2. Enforce hourly creation sliding window.
	if ipBucket != "" && pol.MaxInboxesPerHourPerIP > 0 {
		allowed, err := slidingWindowScript.Run(ctx, s.client,
			[]string{rlCreateKey(ipBucket)},
			now.UnixMilli(),
			int64(time.Hour/time.Millisecond),
			pol.MaxInboxesPerHourPerIP,
			meta.ID,
		).Int()
		if err != nil {
			return fmt.Errorf("check creation rate limit: %w", err)
		}
		if allowed == 0 {
			return fmt.Errorf("%w: hourly inbox creation limit (%d/hour) reached", ErrQuotaExceeded, pol.MaxInboxesPerHourPerIP)
		}
	}

	// 3. Persist inbox hash atomically (rejecting duplicate active inbox IDs).
	expiresAtStr := ""
	var ttlMs int64
	if !meta.Persistent {
		expiresAtStr = meta.ExpiresAt.UTC().Format(time.RFC3339Nano)
		ttlMs = int64(ttl / time.Millisecond)
		if ttlMs <= 0 {
			ttlMs = 1
		}
	}
	created, err := createInboxScript.Run(ctx, s.client,
		[]string{metaKey(meta.ID)},
		meta.ID,
		meta.SecretHash,
		meta.Domain,
		meta.Label,
		meta.Tier,
		strconv.FormatBool(meta.RedactSensitiveHeaders),
		strconv.FormatBool(meta.Persistent),
		meta.CreatedAt.UTC().Format(time.RFC3339Nano),
		expiresAtStr,
		strconv.FormatInt(meta.Seq, 10),
		ttlMs,
	).Int()
	if err != nil {
		return fmt.Errorf("create inbox: %w", err)
	}
	if created == 0 {
		return fmt.Errorf("%w: inbox %q already exists", ErrConflict, meta.ID)
	}
	if ipBucket != "" && (!meta.Persistent || pol.MaxActiveInboxesPerIP > 0) {
		pipe := s.client.TxPipeline()
		pipe.SAdd(ctx, rlActiveKey(ipBucket), meta.ID)
		if !meta.Persistent {
			pipe.Expire(ctx, rlActiveKey(ipBucket), pol.MaxTotalLifetime)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return fmt.Errorf("track active inbox: %w", err)
		}
	}
	return nil
}

// inboxMetaTTL checks whether an inbox exists and returns its remaining TTL or persistent=true when it has no expiry.
func (s *ValkeyStore) inboxMetaTTL(ctx context.Context, inboxID string) (time.Duration, bool, error) {
	ttl, err := s.client.PTTL(ctx, metaKey(inboxID)).Result()
	if err != nil {
		return 0, false, err
	}
	if ttl == -1 {
		return 0, true, nil
	}
	if ttl <= 0 {
		return 0, false, ErrNotFound
	}
	return ttl, false, nil
}

func (s *ValkeyStore) GetInbox(ctx context.Context, inboxID string) (InboxMeta, error) {
	vals, err := s.client.HGetAll(ctx, metaKey(inboxID)).Result()
	if err != nil {
		return InboxMeta{}, fmt.Errorf("get inbox: %w", err)
	}
	if len(vals) == 0 {
		return InboxMeta{}, ErrNotFound
	}
	return parseInboxMeta(vals)
}

func (s *ValkeyStore) ExtendInbox(ctx context.Context, inboxID string, newTTL time.Duration, pol policy.TierPolicy) (InboxMeta, error) {
	meta, err := s.GetInbox(ctx, inboxID)
	if err != nil {
		return InboxMeta{}, err
	}
	if meta.Persistent {
		return InboxMeta{}, fmt.Errorf("persistent inbox does not expire")
	}
	if meta.ExtensionsUsed >= pol.MaxExtensions {
		return InboxMeta{}, fmt.Errorf("%w: maximum extensions (%d) reached", ErrQuotaExceeded, pol.MaxExtensions)
	}
	now := s.nowFn()
	maxExpiry := meta.CreatedAt.Add(pol.MaxTotalLifetime)
	targetExpiry := now.Add(newTTL)
	if targetExpiry.After(maxExpiry) {
		targetExpiry = maxExpiry
	}
	remaining := time.Until(targetExpiry)
	if remaining <= 0 {
		return InboxMeta{}, fmt.Errorf("%w: inbox has reached maximum lifetime", ErrQuotaExceeded)
	}

	meta.ExpiresAt = targetExpiry
	meta.ExtensionsUsed++

	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, metaKey(inboxID), map[string]any{
		"expires_at":      meta.ExpiresAt.UTC().Format(time.RFC3339Nano),
		"extensions_used": strconv.Itoa(meta.ExtensionsUsed),
	})
	for _, k := range []string{metaKey(inboxID), probesKey(inboxID), rulesKey(inboxID), ruleHitsKey(inboxID), dnsRulesKey(inboxID), dnsRuleHitsKey(inboxID), eventsKey(inboxID)} {
		pipe.PExpire(ctx, k, remaining)
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return InboxMeta{}, fmt.Errorf("extend inbox: %w", err)
	}
	// Refresh blob TTLs for existing events.
	events, err := s.ListInteractions(ctx, inboxID, 0)
	if err == nil && len(events) > 0 {
		bpipe := s.client.Pipeline()
		for _, ev := range events {
			bpipe.PExpire(ctx, blobKey(inboxID, ev.ID), remaining)
		}
		_, _ = bpipe.Exec(ctx)
	}
	return meta, nil
}

func (s *ValkeyStore) DeleteInbox(ctx context.Context, inboxID string) error {
	events, _ := s.ListInteractions(ctx, inboxID, 0)
	keys := []string{
		metaKey(inboxID),
		probesKey(inboxID),
		rulesKey(inboxID),
		ruleHitsKey(inboxID),
		dnsRulesKey(inboxID),
		dnsRuleHitsKey(inboxID),
		eventsKey(inboxID),
	}
	for _, ev := range events {
		keys = append(keys, blobKey(inboxID, ev.ID))
	}
	return s.client.Del(ctx, keys...).Err()
}

func (s *ValkeyStore) SaveProbe(ctx context.Context, inboxID string, probe ProbeMeta, maxProbes int) error {
	ttl, persistent, err := s.inboxMetaTTL(ctx, inboxID)
	if err != nil {
		return err
	}
	count, err := s.client.HLen(ctx, probesKey(inboxID)).Result()
	if err != nil {
		return err
	}
	exists, err := s.client.HExists(ctx, probesKey(inboxID), probe.Label).Result()
	if err != nil {
		return err
	}
	if !exists && int(count) >= maxProbes {
		return fmt.Errorf("%w: maximum registered probes (%d) reached", ErrQuotaExceeded, maxProbes)
	}
	raw, err := json.Marshal(probe)
	if err != nil {
		return err
	}
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, probesKey(inboxID), probe.Label, string(raw))
	if !persistent {
		pipe.PExpire(ctx, probesKey(inboxID), ttl)
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) GetProbe(ctx context.Context, inboxID, label string) (ProbeMeta, bool, error) {
	if label == "" {
		return ProbeMeta{}, false, nil
	}
	val, err := s.client.HGet(ctx, probesKey(inboxID), label).Result()
	if errors.Is(err, redis.Nil) {
		return ProbeMeta{}, false, nil
	}
	if err != nil {
		return ProbeMeta{}, false, err
	}
	var p ProbeMeta
	if err := json.Unmarshal([]byte(val), &p); err != nil {
		return ProbeMeta{}, false, err
	}
	return p, true, nil
}

func (s *ValkeyStore) SaveRule(ctx context.Context, inboxID string, rule policy.NormalizedRule, maxRules int) error {
	ttl, persistent, err := s.inboxMetaTTL(ctx, inboxID)
	if err != nil {
		return err
	}
	count, err := s.client.HLen(ctx, rulesKey(inboxID)).Result()
	if err != nil {
		return err
	}
	exists, err := s.client.HExists(ctx, rulesKey(inboxID), rule.ID).Result()
	if err != nil {
		return err
	}
	if !exists && int(count) >= maxRules {
		return fmt.Errorf("%w: maximum response rules (%d) reached", ErrQuotaExceeded, maxRules)
	}
	raw, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, rulesKey(inboxID), rule.ID, string(raw))
	if !persistent {
		pipe.PExpire(ctx, rulesKey(inboxID), ttl)
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) ListRules(ctx context.Context, inboxID string) ([]policy.NormalizedRule, error) {
	vals, err := s.client.HGetAll(ctx, rulesKey(inboxID)).Result()
	if err != nil {
		return nil, err
	}
	rules := make([]policy.NormalizedRule, 0, len(vals))
	for _, raw := range vals {
		var r policy.NormalizedRule
		if err := json.Unmarshal([]byte(raw), &r); err == nil {
			rules = append(rules, r)
		}
	}
	// Deterministic evaluation order: more specific rules (with hit_number, label, method, longer path_prefix) first.
	sort.Slice(rules, func(i, j int) bool {
		si, sj := ruleSpecificity(rules[i]), ruleSpecificity(rules[j])
		if si != sj {
			return si > sj
		}
		return rules[i].ID < rules[j].ID
	})
	return rules, nil
}

func (s *ValkeyStore) DeleteRule(ctx context.Context, inboxID, ruleID string) error {
	return s.client.HDel(ctx, rulesKey(inboxID), ruleID).Err()
}

func (s *ValkeyStore) IncrementRuleHit(ctx context.Context, inboxID, ruleID string) (int, error) {
	ttl, persistent, err := s.inboxMetaTTL(ctx, inboxID)
	if err != nil {
		return 0, err
	}
	val, err := s.client.HIncrBy(ctx, ruleHitsKey(inboxID), ruleID, 1).Result()
	if err != nil {
		return 0, err
	}
	if !persistent {
		_ = s.client.PExpire(ctx, ruleHitsKey(inboxID), ttl).Err()
	}
	return int(val), nil
}

func (s *ValkeyStore) SaveDNSRule(ctx context.Context, inboxID string, rule policy.NormalizedDNSRule, maxRules int) error {
	ttl, persistent, err := s.inboxMetaTTL(ctx, inboxID)
	if err != nil {
		return err
	}
	count, err := s.client.HLen(ctx, dnsRulesKey(inboxID)).Result()
	if err != nil {
		return err
	}
	exists, err := s.client.HExists(ctx, dnsRulesKey(inboxID), rule.ID).Result()
	if err != nil {
		return err
	}
	if !exists && int(count) >= maxRules {
		return fmt.Errorf("%w: maximum DNS rules (%d) reached", ErrQuotaExceeded, maxRules)
	}
	raw, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, dnsRulesKey(inboxID), rule.ID, string(raw))
	if !persistent {
		pipe.PExpire(ctx, dnsRulesKey(inboxID), ttl)
	}
	pipe.HDel(ctx, dnsRuleHitsKey(inboxID), rule.ID)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) ListDNSRules(ctx context.Context, inboxID string) ([]policy.NormalizedDNSRule, error) {
	vals, err := s.client.HGetAll(ctx, dnsRulesKey(inboxID)).Result()
	if err != nil {
		return nil, err
	}
	rules := make([]policy.NormalizedDNSRule, 0, len(vals))
	for _, raw := range vals {
		var r policy.NormalizedDNSRule
		if err := json.Unmarshal([]byte(raw), &r); err == nil {
			rules = append(rules, r)
		}
	}
	sort.Slice(rules, func(i, j int) bool {
		si, sj := dnsRuleSpecificity(rules[i]), dnsRuleSpecificity(rules[j])
		if si != sj {
			return si > sj
		}
		return rules[i].ID < rules[j].ID
	})
	return rules, nil
}

func (s *ValkeyStore) DeleteDNSRule(ctx context.Context, inboxID, ruleID string) error {
	pipe := s.client.TxPipeline()
	pipe.HDel(ctx, dnsRulesKey(inboxID), ruleID)
	pipe.HDel(ctx, dnsRuleHitsKey(inboxID), ruleID)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) IncrementDNSRuleHit(ctx context.Context, inboxID, ruleID string) (int, error) {
	ttl, persistent, err := s.inboxMetaTTL(ctx, inboxID)
	if err != nil {
		return 0, err
	}
	val, err := s.client.HIncrBy(ctx, dnsRuleHitsKey(inboxID), ruleID, 1).Result()
	if err != nil {
		return 0, err
	}
	if !persistent {
		_ = s.client.PExpire(ctx, dnsRuleHitsKey(inboxID), ttl).Err()
	}
	return int(val), nil
}

func (s *ValkeyStore) AppendInteraction(ctx context.Context, inboxID string, summary InteractionSummary, blob InteractionBlob, maxEvents int, persistentEventTTL time.Duration) (int64, error) {
	summary.Seq = 0
	summaryBytes, err := json.Marshal(summary)
	if err != nil {
		return 0, fmt.Errorf("marshal summary: %w", err)
	}
	blob.Summary = summary
	blobRaw, err := json.Marshal(blob)
	if err != nil {
		return 0, fmt.Errorf("marshal blob: %w", err)
	}
	compressed := zstdEncoder.EncodeAll(blobRaw, make([]byte, 0, len(blobRaw)/2))

	if persistentEventTTL <= 0 {
		persistentEventTTL = 24 * time.Hour
	}

	seq, err := appendInteractionScript.Run(ctx, s.client,
		[]string{metaKey(inboxID), eventsKey(inboxID), blobKey(inboxID, summary.ID)},
		waitChannel(inboxID),
		string(summaryBytes),
		string(compressed),
		maxEvents,
		int64(persistentEventTTL/time.Millisecond),
	).Int64()
	if err != nil {
		return 0, fmt.Errorf("append interaction: %w", err)
	}
	if seq == 0 {
		return 0, ErrNotFound
	}
	return seq, nil
}

func (s *ValkeyStore) ListInteractions(ctx context.Context, inboxID string, afterSeq int64) ([]InteractionSummary, error) {
	items, err := s.client.LRange(ctx, eventsKey(inboxID), 0, -1).Result()
	if err != nil {
		return nil, fmt.Errorf("list interactions: %w", err)
	}
	out := make([]InteractionSummary, 0, len(items))
	for _, raw := range items {
		var ev InteractionSummary
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			continue
		}
		if ev.Seq > afterSeq {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (s *ValkeyStore) GetInteractionBlob(ctx context.Context, inboxID, interactionID string) (InteractionBlob, error) {
	compressed, err := s.client.Get(ctx, blobKey(inboxID, interactionID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return InteractionBlob{}, ErrNotFound
	}
	if err != nil {
		return InteractionBlob{}, fmt.Errorf("get blob: %w", err)
	}
	raw, err := zstdDecoder.DecodeAll(compressed, nil)
	if err != nil {
		return InteractionBlob{}, fmt.Errorf("decompress blob: %w", err)
	}
	var blob InteractionBlob
	if err := json.Unmarshal(raw, &blob); err != nil {
		return InteractionBlob{}, fmt.Errorf("unmarshal blob: %w", err)
	}
	return blob, nil
}

type valkeySubscription struct {
	pubsub *redis.PubSub
	ch     chan InteractionSummary
	cancel context.CancelFunc
}

func (sub *valkeySubscription) Events() <-chan InteractionSummary { return sub.ch }

func (sub *valkeySubscription) Close() error {
	sub.cancel()
	return sub.pubsub.Close()
}

func (s *ValkeyStore) SubscribeInbox(ctx context.Context, inboxID string) (Subscription, error) {
	ps := s.client.Subscribe(ctx, waitChannel(inboxID))
	// Wait for SUBSCRIBE confirmation before returning so callers never miss subsequent PUBLISHes.
	if _, err := ps.Receive(ctx); err != nil {
		_ = ps.Close()
		return nil, fmt.Errorf("subscribe inbox: %w", err)
	}
	subCtx, cancel := context.WithCancel(context.Background())
	out := make(chan InteractionSummary, 64)
	go func() {
		defer close(out)
		msgCh := ps.Channel()
		for {
			select {
			case <-subCtx.Done():
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				var ev InteractionSummary
				if err := json.Unmarshal([]byte(msg.Payload), &ev); err != nil {
					continue
				}
				select {
				case out <- ev:
				case <-subCtx.Done():
					return
				}
			}
		}
	}()
	return &valkeySubscription{pubsub: ps, ch: out, cancel: cancel}, nil
}

func (s *ValkeyStore) AcquireWaiterSlot(ctx context.Context, ipBucket, inboxID string, pol policy.TierPolicy) (func(), error) {
	res, err := acquireWaiterScript.Run(ctx, s.client,
		[]string{rlWaitIPKey(ipBucket), rlWaitInboxKey(inboxID)},
		pol.MaxConcurrentWaitersPerIP,
		pol.MaxConcurrentWaitersPerInbox,
		int64(waiterTTL/time.Millisecond),
	).Int()
	if err != nil {
		return nil, fmt.Errorf("acquire waiter slot: %w", err)
	}
	if res == -1 {
		return nil, fmt.Errorf("%w: max concurrent wait_for_callback calls (%d) reached for this IP", ErrQuotaExceeded, pol.MaxConcurrentWaitersPerIP)
	}
	if res == -2 {
		return nil, fmt.Errorf("%w: max concurrent wait_for_callback calls (%d) reached for this inbox", ErrQuotaExceeded, pol.MaxConcurrentWaitersPerInbox)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			relCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = releaseWaiterScript.Run(relCtx, s.client, []string{rlWaitIPKey(ipBucket), rlWaitInboxKey(inboxID)}).Err()
		})
	}, nil
}

func (s *ValkeyStore) AcquireStreamSlot(ctx context.Context, ipBucket, inboxID string, pol policy.TierPolicy) (func(context.Context), func(), error) {
	maxIP := pol.MaxConcurrentStreamsPerIP
	if maxIP <= 0 {
		maxIP = pol.MaxConcurrentWaitersPerIP
	}
	maxInbox := pol.MaxConcurrentStreamsPerInbox
	if maxInbox <= 0 {
		maxInbox = pol.MaxConcurrentWaitersPerInbox
	}
	ipKey := rlStreamIPKey(ipBucket)
	inboxKey := rlStreamInboxKey(inboxID)
	res, err := acquireWaiterScript.Run(ctx, s.client,
		[]string{ipKey, inboxKey},
		maxIP,
		maxInbox,
		int64(streamSlotTTL/time.Millisecond),
	).Int()
	if err != nil {
		return nil, nil, fmt.Errorf("acquire stream slot: %w", err)
	}
	if res == -1 {
		return nil, nil, fmt.Errorf("%w: max concurrent streams (%d) reached for this IP", ErrQuotaExceeded, maxIP)
	}
	if res == -2 {
		return nil, nil, fmt.Errorf("%w: max concurrent streams (%d) reached for this inbox", ErrQuotaExceeded, maxInbox)
	}

	refresh := func(rCtx context.Context) {
		pipe := s.client.Pipeline()
		pipe.PExpire(rCtx, ipKey, streamSlotTTL)
		pipe.PExpire(rCtx, inboxKey, streamSlotTTL)
		_, _ = pipe.Exec(rCtx)
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			relCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = releaseWaiterScript.Run(relCtx, s.client, []string{ipKey, inboxKey}).Err()
		})
	}
	return refresh, release, nil
}

func (s *ValkeyStore) CreateMCPSession(ctx context.Context, ipBucket, sessionID string, pol policy.TierPolicy) error {
	if sessionID == "" {
		return nil
	}
	if ipBucket != "" && pol.MaxMCPSessionsPerHourPerIP > 0 {
		allowed, err := slidingWindowScript.Run(ctx, s.client,
			[]string{rlMCPInitKey(ipBucket)},
			s.nowFn().UnixMilli(),
			int64(time.Hour/time.Millisecond),
			pol.MaxMCPSessionsPerHourPerIP,
			sessionID,
		).Int()
		if err != nil {
			return fmt.Errorf("check mcp session creation rate limit: %w", err)
		}
		if allowed == 0 {
			return fmt.Errorf("%w: hourly MCP session limit (%d/hour) reached", ErrQuotaExceeded, pol.MaxMCPSessionsPerHourPerIP)
		}
	}
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, sessionKey(sessionID), "_created", "1")
	pipe.Expire(ctx, sessionKey(sessionID), sessionTTL)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) TouchMCPSession(ctx context.Context, sessionID string) (bool, error) {
	if sessionID == "" {
		return false, nil
	}
	exists, err := s.client.Exists(ctx, sessionKey(sessionID)).Result()
	if err != nil {
		return false, err
	}
	if exists == 0 {
		return false, nil
	}
	_ = s.client.Expire(ctx, sessionKey(sessionID), sessionTTL).Err()
	return true, nil
}

func (s *ValkeyStore) DeleteMCPSession(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	pipe := s.client.TxPipeline()
	pipe.Del(ctx, sessionKey(sessionID))
	pipe.Publish(ctx, sessionCtrlChannel(sessionID), "close")
	_, err := pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) BindSessionInbox(ctx context.Context, sessionID, inboxID string) error {
	if sessionID == "" {
		return nil
	}
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, sessionKey(sessionID), "default_inbox", inboxID, "inbox:"+inboxID, "1")
	pipe.Expire(ctx, sessionKey(sessionID), sessionTTL)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) SessionOwnsInbox(ctx context.Context, sessionID, inboxID string) (bool, error) {
	if sessionID == "" || inboxID == "" {
		return false, nil
	}
	ok, err := s.client.HExists(ctx, sessionKey(sessionID), "inbox:"+inboxID).Result()
	if err != nil {
		return false, err
	}
	if ok {
		_ = s.client.Expire(ctx, sessionKey(sessionID), sessionTTL).Err()
	}
	return ok, nil
}

func (s *ValkeyStore) GetSessionDefaultInbox(ctx context.Context, sessionID string) (string, error) {
	if sessionID == "" {
		return "", ErrNotFound
	}
	val, err := s.client.HGet(ctx, sessionKey(sessionID), "default_inbox").Result()
	if errors.Is(err, redis.Nil) || val == "" {
		return "", ErrNotFound
	}
	return val, err
}

func (s *ValkeyStore) ListSessionInboxes(ctx context.Context, sessionID string) ([]string, error) {
	if sessionID == "" {
		return nil, nil
	}
	vals, err := s.client.HGetAll(ctx, sessionKey(sessionID)).Result()
	if err != nil {
		return nil, err
	}
	var ids []string
	for k := range vals {
		if strings.HasPrefix(k, "inbox:") {
			ids = append(ids, strings.TrimPrefix(k, "inbox:"))
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func (s *ValkeyStore) AddSessionSubscription(ctx context.Context, sessionID, inboxID string) error {
	if sessionID == "" || inboxID == "" {
		return nil
	}
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, sessionKey(sessionID), "sub:"+inboxID, "1")
	pipe.Expire(ctx, sessionKey(sessionID), sessionTTL)
	pipe.Publish(ctx, sessionCtrlChannel(sessionID), "+"+inboxID)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) RemoveSessionSubscription(ctx context.Context, sessionID, inboxID string) error {
	if sessionID == "" || inboxID == "" {
		return nil
	}
	pipe := s.client.TxPipeline()
	pipe.HDel(ctx, sessionKey(sessionID), "sub:"+inboxID)
	pipe.Publish(ctx, sessionCtrlChannel(sessionID), "-"+inboxID)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) ListSessionSubscriptions(ctx context.Context, sessionID string) ([]string, error) {
	if sessionID == "" {
		return nil, nil
	}
	vals, err := s.client.HGetAll(ctx, sessionKey(sessionID)).Result()
	if err != nil {
		return nil, err
	}
	var ids []string
	for k := range vals {
		if strings.HasPrefix(k, "sub:") {
			ids = append(ids, strings.TrimPrefix(k, "sub:"))
		}
	}
	sort.Strings(ids)
	return ids, nil
}

type valkeySessionUpdateStream struct {
	pubsub *redis.PubSub
	ch     chan string
	cancel context.CancelFunc
	once   sync.Once
}

func (st *valkeySessionUpdateStream) URIs() <-chan string { return st.ch }

func (st *valkeySessionUpdateStream) Close() error {
	var err error
	st.once.Do(func() {
		st.cancel()
		err = st.pubsub.Close()
	})
	return err
}

func (s *ValkeyStore) SubscribeMCPSessionUpdates(ctx context.Context, sessionID string) (MCPSessionUpdateStream, error) {
	ctrlCh := sessionCtrlChannel(sessionID)
	channels := []string{ctrlCh}
	existing, err := s.ListSessionSubscriptions(ctx, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session subscriptions: %w", err)
	}
	for _, inboxID := range existing {
		channels = append(channels, waitChannel(inboxID))
	}

	ps := s.client.Subscribe(ctx, channels...)
	if _, err := ps.Receive(ctx); err != nil {
		_ = ps.Close()
		return nil, fmt.Errorf("subscribe mcp session updates: %w", err)
	}

	subCtx, cancel := context.WithCancel(context.Background())
	out := make(chan string, 64)
	go func() {
		defer close(out)
		msgCh := ps.Channel()
		for {
			select {
			case <-subCtx.Done():
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				if msg.Channel == ctrlCh {
					switch {
					case msg.Payload == "close":
						return
					case strings.HasPrefix(msg.Payload, "+"):
						inboxID := strings.TrimPrefix(msg.Payload, "+")
						if inboxID != "" {
							_ = ps.Subscribe(subCtx, waitChannel(inboxID))
						}
					case strings.HasPrefix(msg.Payload, "-"):
						inboxID := strings.TrimPrefix(msg.Payload, "-")
						if inboxID != "" {
							_ = ps.Unsubscribe(subCtx, waitChannel(inboxID))
						}
					}
					continue
				}
				if strings.HasPrefix(msg.Channel, "wait:") {
					inboxID := strings.TrimPrefix(msg.Channel, "wait:")
					uri := "callback://inboxes/" + inboxID + "/summary"
					select {
					case out <- uri:
					case <-subCtx.Done():
						return
					}
				}
			}
		}
	}()
	return &valkeySessionUpdateStream{pubsub: ps, ch: out, cancel: cancel}, nil
}

func (s *ValkeyStore) AddACMETXT(ctx context.Context, fqdn, value string, ttl time.Duration) error {
	key := acmeTXTKey(fqdn)
	pipe := s.client.TxPipeline()
	pipe.SAdd(ctx, key, value)
	pipe.Expire(ctx, key, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *ValkeyStore) RemoveACMETXT(ctx context.Context, fqdn, value string) error {
	return s.client.SRem(ctx, acmeTXTKey(fqdn), value).Err()
}

func (s *ValkeyStore) GetACMETXTs(ctx context.Context, fqdn string) ([]string, error) {
	vals, err := s.client.SMembers(ctx, acmeTXTKey(fqdn)).Result()
	if err != nil {
		return nil, err
	}
	sort.Strings(vals)
	return vals, nil
}

func parseInboxMeta(vals map[string]string) (InboxMeta, error) {
	createdAt, err := time.Parse(time.RFC3339Nano, vals["created_at"])
	if err != nil {
		return InboxMeta{}, fmt.Errorf("parse created_at: %w", err)
	}
	persistent, _ := strconv.ParseBool(vals["persistent"])
	var expiresAt time.Time
	if rawExpires := strings.TrimSpace(vals["expires_at"]); rawExpires != "" {
		expiresAt, err = time.Parse(time.RFC3339Nano, rawExpires)
		if err != nil {
			return InboxMeta{}, fmt.Errorf("parse expires_at: %w", err)
		}
	} else if !persistent {
		return InboxMeta{}, fmt.Errorf("parse expires_at: missing expires_at on non-persistent inbox")
	}
	ext, _ := strconv.Atoi(vals["extensions_used"])
	seq, _ := strconv.ParseInt(vals["seq"], 10, 64)
	redact, _ := strconv.ParseBool(vals["redact_sensitive_headers"])

	return InboxMeta{
		ID:                     vals["id"],
		SecretHash:             vals["secret_hash"],
		Domain:                 vals["domain"],
		Label:                  vals["label"],
		Tier:                   vals["tier"],
		RedactSensitiveHeaders: redact,
		Persistent:             persistent,
		CreatedAt:              createdAt,
		ExpiresAt:              expiresAt,
		ExtensionsUsed:         ext,
		Seq:                    seq,
	}, nil
}

func ruleSpecificity(r policy.NormalizedRule) int {
	score := 0
	if r.Match.HitNumber > 0 {
		score += 1000
	}
	if r.Match.Label != "" {
		score += 100
	}
	if r.Match.Method != "" {
		score += 50
	}
	if r.Match.PathExact != "" {
		score += 500 + len(r.Match.PathExact)
	} else {
		score += len(r.Match.PathPrefix)
	}
	return score
}

func dnsRuleSpecificity(r policy.NormalizedDNSRule) int {
	score := 0
	if r.Match.HitNumber > 0 {
		score += 1000
	}
	if r.Match.Label != "" {
		score += 200 + len(r.Match.Label)
	} else if r.Match.LabelSuffix != "" {
		score += 100 + len(r.Match.LabelSuffix)
	}
	if r.Match.QType != "" {
		score += 50
	}
	return score
}
