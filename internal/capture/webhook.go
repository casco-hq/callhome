package capture

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

const (
	webhookEventType      = "interaction.captured"
	webhookQueueSize      = 1024
	webhookWorkerCount    = 4
	webhookMaxAttempts    = 3
	webhookMaxBodyBytes   = 65536
	webhookBaseBackoff    = 250 * time.Millisecond
	webhookHeaderEvent    = "X-Callhome-Event"
	webhookHeaderDelivery = "X-Callhome-Delivery"
	webhookHeaderTime     = "X-Callhome-Timestamp"
	webhookHeaderSig      = "X-Callhome-Signature"
)

// WebhookDetail mirrors Callhome's interaction detail fields for downstream consumers.
type WebhookDetail struct {
	Headers       []policy.HeaderPair `json:"headers,omitempty"`
	Query         map[string][]string `json:"query,omitempty"`
	BodyEncoding  string              `json:"body_encoding,omitempty"`
	BodySlice     string              `json:"body_slice,omitempty"`
	BodyOffset    int                 `json:"body_offset"`
	BodyReturned  int                 `json:"body_returned"`
	BodyTotal     int                 `json:"body_total"`
	BodyTruncated bool                `json:"body_truncated"`
	RawWire       string              `json:"raw_wire,omitempty"`
	RawDNSQuery   string              `json:"raw_dns_query,omitempty"`
}

// WebhookEvent is the JSON envelope delivered to an operator-configured outbound webhook sink.
type WebhookEvent struct {
	Event       string                   `json:"event"`
	InboxID     string                   `json:"inbox_id"`
	InboxLabel  string                   `json:"inbox_label,omitempty"`
	InboxDomain string                   `json:"inbox_domain"`
	Persistent  bool                     `json:"persistent"`
	Seq         int64                    `json:"seq"`
	Interaction store.InteractionSummary `json:"interaction"`
	Detail      WebhookDetail            `json:"detail"`
}

// WebhookSink asynchronously delivers captured interactions to an operator-configured HTTP endpoint.
type WebhookSink struct {
	url     string
	secret  string
	filter  string
	client  *http.Client
	logger  *slog.Logger
	backoff time.Duration
	nowFn   func() time.Time

	mu     sync.RWMutex
	closed bool
	ch     chan WebhookEvent
	wg     sync.WaitGroup
}

// NewWebhookSink creates a disabled sink (nil) when targetURL is empty.
func NewWebhookSink(targetURL, secret, filter string, timeout time.Duration, logger *slog.Logger) *WebhookSink {
	if targetURL == "" {
		return nil
	}
	if filter == "" {
		filter = "all"
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &WebhookSink{
		url:    targetURL,
		secret: secret,
		filter: filter,
		client: &http.Client{
			Timeout: timeout,
			// Never follow redirects so webhook secrets and payloads cannot be redirected elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger:  logger,
		backoff: webhookBaseBackoff,
		nowFn:   func() time.Time { return time.Now().UTC() },
		ch:      make(chan WebhookEvent, webhookQueueSize),
	}
}

// Start launches background delivery workers.
func (w *WebhookSink) Start(ctx context.Context) {
	if w == nil {
		return
	}
	for i := 0; i < webhookWorkerCount; i++ {
		w.wg.Add(1)
		go w.worker(ctx)
	}
}

// Enqueue non-blockingly queues a captured interaction for outbound webhook delivery.
func (w *WebhookSink) Enqueue(meta store.InboxMeta, summary store.InteractionSummary, blob store.InteractionBlob) {
	if w == nil {
		return
	}
	if w.filter == "persistent" && !meta.Persistent {
		return
	}

	ev := WebhookEvent{
		Event:       webhookEventType,
		InboxID:     meta.ID,
		InboxLabel:  meta.Label,
		InboxDomain: meta.Domain,
		Persistent:  meta.Persistent,
		Seq:         summary.Seq,
		Interaction: summary,
		Detail:      buildWebhookDetail(summary, blob),
	}

	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return
	}
	select {
	case w.ch <- ev:
	default:
		w.logger.Warn("webhook queue full, dropping event", "inbox_id", meta.ID, "interaction_id", summary.ID, "seq", summary.Seq)
	}
}

// Shutdown closes the queue and waits for workers to drain until ctx expires.
func (w *WebhookSink) Shutdown(ctx context.Context) error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.ch)
	}
	w.mu.Unlock()

	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *WebhookSink) worker(ctx context.Context) {
	defer w.wg.Done()
	for ev := range w.ch {
		w.deliver(ctx, ev)
	}
}

func (w *WebhookSink) deliver(ctx context.Context, ev WebhookEvent) {
	body, err := json.Marshal(ev)
	if err != nil {
		w.logger.Warn("webhook marshal failed", "inbox_id", ev.InboxID, "interaction_id", ev.Interaction.ID, "err", err)
		return
	}

	var lastErr error
	for attempt := 1; attempt <= webhookMaxAttempts; attempt++ {
		if ctx.Err() != nil {
			return
		}
		retryable, err := w.sendOnce(ctx, ev, body)
		if err == nil {
			return
		}
		lastErr = err
		if !retryable || attempt == webhookMaxAttempts {
			break
		}
		delay := w.backoff * time.Duration(1<<(attempt-1))
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return
		}
	}

	w.logger.Warn("webhook delivery failed",
		"inbox_id", ev.InboxID,
		"interaction_id", ev.Interaction.ID,
		"seq", ev.Seq,
		"err", lastErr,
	)
}

func (w *WebhookSink) sendOnce(ctx context.Context, ev WebhookEvent, body []byte) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	ts := strconv.FormatInt(w.nowFn().Unix(), 10)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "callhome-webhook/1.0")
	req.Header.Set(webhookHeaderEvent, ev.Event)
	req.Header.Set(webhookHeaderDelivery, ev.Interaction.ID)
	req.Header.Set(webhookHeaderTime, ts)
	if w.secret != "" {
		req.Header.Set(webhookHeaderSig, SignWebhookPayload(w.secret, ts, body))
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return true, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return true, fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return false, fmt.Errorf("webhook status %d", resp.StatusCode)
}

// SignWebhookPayload computes "sha256=<hex>" over "<timestamp>.<body>" using HMAC-SHA256.
func SignWebhookPayload(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func buildWebhookDetail(summary store.InteractionSummary, blob store.InteractionBlob) WebhookDetail {
	slice := blob.Body
	if len(slice) > webhookMaxBodyBytes {
		slice = slice[:webhookMaxBodyBytes]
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
	return WebhookDetail{
		Headers:       blob.Headers,
		Query:         blob.Query,
		BodyEncoding:  encoding,
		BodySlice:     bodyText,
		BodyOffset:    0,
		BodyReturned:  len(slice),
		BodyTotal:     len(blob.Body),
		BodyTruncated: len(slice) < len(blob.Body) || (summary.HTTP != nil && summary.HTTP.Truncated),
		RawWire:       blob.RawWire,
		RawDNSQuery:   blob.RawDNSQuery,
	}
}
