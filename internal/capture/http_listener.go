package capture

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/casco-hq/callhome/internal/enrich"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/protocol"
	"github.com/casco-hq/callhome/internal/store"
)

const (
	maxRawHeaderBytes             = 32 * 1024
	maxRawWireBytes               = 64 * 1024
	bodyPreviewLimit              = 256
	syntheticChunkSizeBytes       = 64 * 1024
	syntheticStreamMaxDuration    = 60 * time.Second
	maxConcurrentSyntheticStreams = 16
)

var syntheticFillChunk = bytes.Repeat([]byte{'A'}, syntheticChunkSizeBytes)

type httpHandler struct {
	store    store.Store
	enricher *enrich.Enricher
	pol      policy.TierPolicy
	domains  []string
	logger   *slog.Logger

	ipLimiter          *TokenBucketLimiter
	inboxLimiter       *TokenBucketLimiter
	syntheticStreamSem chan struct{}
}

func newHTTPHandler(st store.Store, enr *enrich.Enricher, pol policy.TierPolicy, domains []string, logger *slog.Logger) *httpHandler {
	return &httpHandler{
		store:              st,
		enricher:           enr,
		pol:                pol,
		domains:            domains,
		logger:             logger,
		ipLimiter:          NewTokenBucketLimiter(pol.SourceIPBurstRPS, pol.SourceIPBurstRPS*2, 20000),
		inboxLimiter:       NewTokenBucketLimiter(pol.InboxBurstRPS, pol.InboxBurstRPS*2, 10000),
		syntheticStreamSem: make(chan struct{}, maxConcurrentSyntheticStreams),
	}
}

func (h *httpHandler) serveConn(ctx context.Context, rawConn net.Conn, tlsCfg *tls.Config) {
	defer func() { _ = rawConn.Close() }()

	remoteIP, _, _ := net.SplitHostPort(rawConn.RemoteAddr().String())
	if !h.ipLimiter.Allow(policy.IPBucket(remoteIP)) {
		writeSimpleResponse(rawConn, http.StatusTooManyRequests, h.pol.ForceSecurityHeaders, "rate limited\n")
		return
	}

	conn := rawConn
	protoName := "http"
	var tlsSummary *store.TLSSummary

	if tlsCfg != nil {
		protoName = "https"
		peeked, chInfo := PeekClientHello(rawConn)
		tconn := tls.Server(peeked, tlsCfg)
		_ = tconn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tconn.HandshakeContext(ctx); err != nil {
			h.logger.Debug("tls handshake failed", "remote_ip", remoteIP, "err", err)
			return
		}
		_ = tconn.SetDeadline(time.Time{})
		state := tconn.ConnectionState()
		tlsSummary = &store.TLSSummary{
			SNI:     firstNonEmpty(state.ServerName, chInfo.SNI),
			Version: tlsVersionName(state.Version),
			ALPN:    firstNonEmpty(state.NegotiatedProtocol, chInfo.ALPN),
			JA4:     chInfo.JA4,
		}
		conn = tconn
	}

	// Read raw HTTP/1.x request preserving exact header casing, ordering, and unnormalized request target.
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	req, br, err := readRawHTTPRequest(conn, h.pol.MaxCaptureBodyBytes)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		if !errors.Is(err, io.EOF) {
			writeSimpleResponse(conn, http.StatusBadRequest, h.pol.ForceSecurityHeaders, "bad request\n")
		}
		return
	}

	host := req.Host
	if host == "" && tlsSummary != nil {
		host = tlsSummary.SNI
	}
	parsed, ok := protocol.ParseHTTPHostAndPath(host, req.Path, h.domains)
	if !ok || parsed.InboxID == "" {
		writeSimpleResponse(conn, http.StatusOK, h.pol.ForceSecurityHeaders, "")
		return
	}

	if !h.inboxLimiter.Allow(parsed.InboxID) {
		writeSimpleResponse(conn, http.StatusTooManyRequests, h.pol.ForceSecurityHeaders, "inbox rate limited\n")
		return
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	meta, err := h.store.GetInbox(lookupCtx, parsed.InboxID)
	cancel()
	if err != nil {
		// Unknown or expired inbox: return generic 200 OK without persisting anything.
		writeSimpleResponse(conn, http.StatusOK, h.pol.ForceSecurityHeaders, "")
		return
	}

	// Evaluate response rules before writing response.
	// Never execute user response rules on /.well-known/acme-challenge/ so anonymous callers cannot satisfy HTTP-01.
	wsInfo, isWSUpgrade := detectWebSocketUpgrade(&req)
	matchedRule, ruleStatus, ruleHeaders, ruleBody, ruleSizeBytes, ruleDelay, ruleEcho := h.evaluateRules(ctx, parsed.InboxID, parsed.Label, req.Method, req.Path, parsed.EffectivePath)

	// Re-enforce synthetic streaming policy at serve time in case capture-edge policy is stricter than stored rules.
	if ruleSizeBytes > 0 {
		if h.pol.MaxSyntheticResponseBytes <= 0 {
			ruleSizeBytes = 0
		} else if ruleSizeBytes > h.pol.MaxSyntheticResponseBytes {
			ruleSizeBytes = h.pol.MaxSyntheticResponseBytes
		}
	}

	var wsSummary *store.WebSocketSummary
	wsHandled := false
	// Allow explicit error/refusal or synthetic-body HTTP rules (e.g. 4xx/5xx or size_bytes) to override WS upgrade,
	// while normal catch-all or label 200 lure rules still let valid WebSocket handshakes upgrade cleanly.
	explicitWSOverride := matchedRule != "" && (ruleStatus >= 400 || ruleSizeBytes > 0)
	if h.pol.AllowWebSocketCapture && isWSUpgrade && !explicitWSOverride && !policy.IsReservedACMEHTTPPath(req.Path) && !policy.IsReservedACMEHTTPPath(parsed.EffectivePath) {
		if protoName == "https" {
			protoName = "wss"
		} else {
			protoName = "ws"
		}
		wsHandled = true
		matchedRule = ""
		ruleStatus = http.StatusSwitchingProtocols
		var wsBody []byte
		var wsTotal int64
		var wsTruncated bool
		wsSummary, wsBody, wsTotal, wsTruncated = captureWebSocketFrames(conn, br, wsInfo, h.pol.MaxCaptureBodyBytes)
		if wsTruncated {
			req.Truncated = true
		}
		if len(wsBody) > 0 || wsTotal > 0 {
			req.Body = wsBody
			req.TotalBodyBytes = int(wsTotal)
			sum := sha256.Sum256(wsBody)
			req.BodySHA256 = hex.EncodeToString(sum[:])
		}
	}

	// Build interaction summary + blob and persist before returning response for causal consistency.
	now := time.Now().UTC()
	intID, err := protocol.GenerateInteractionID(now)
	if err != nil {
		intID = fmt.Sprintf("int_%d", now.UnixNano())
	}

	headers := policy.RedactHeaders(req.Headers, meta.RedactSensitiveHeaders)
	rawWire := req.RawWire
	if meta.RedactSensitiveHeaders {
		wireBody := req.Body
		if wsHandled {
			wireBody = nil
		}
		rawWire = rebuildRedactedWire(req.RequestLine, headers, wireBody)
	}

	effectivePath := ""
	if parsed.EffectivePath != "" && parsed.EffectivePath != req.Path {
		effectivePath = parsed.EffectivePath
	}

	if ruleEcho {
		ruleBody = buildEchoResponseBody(req, headers, host, effectivePath, remoteIP, tlsSummary)
	}

	var queryKeys []string
	for k := range req.Query {
		queryKeys = append(queryKeys, k)
	}
	sort.Strings(queryKeys)

	var bodySHA string
	if req.TotalBodyBytes > 0 {
		bodySHA = req.BodySHA256
	}

	probeNote := ""
	if parsed.Label != "" {
		pCtx, pCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		if p, found, err := h.store.GetProbe(pCtx, parsed.InboxID, parsed.Label); err == nil && found {
			probeNote = p.Note
		}
		pCancel()
	}

	summary := store.InteractionSummary{
		Seq:                 0,
		ID:                  intID,
		InboxID:             parsed.InboxID,
		ReceivedAt:          now,
		MsSinceInboxCreated: max(0, now.Sub(meta.CreatedAt).Milliseconds()),
		Protocol:            protoName,
		Label:               parsed.Label,
		ProbeNote:           probeNote,
		Source:              h.enricher.Source(remoteIP),
		HTTP: &store.HTTPSummary{
			Method:        req.Method,
			Host:          host,
			Path:          req.Path,
			EffectivePath: effectivePath,
			QueryKeys:     queryKeys,
			UserAgent:     req.UserAgent,
			ContentType:   req.ContentType,
			BodyBytes:     req.TotalBodyBytes,
			Truncated:     req.Truncated,
			BodySHA256:    bodySHA,
			BodyPreview:   safePreview(req.Body, bodyPreviewLimit),
			MatchedRule:   matchedRule,
		},
		TLS:        tlsSummary,
		WebSocket:  wsSummary,
		NoiseFlags: enrich.ClassifyHTTPNoise(parsed.EffectivePath, req.UserAgent),
	}
	blob := store.InteractionBlob{
		Summary: summary,
		Headers: headers,
		Query:   req.Query,
		Body:    req.Body,
		RawWire: rawWire,
	}

	syntheticSlotAcquired := false
	syntheticSaturated := false
	if !wsHandled && ruleSizeBytes > 0 {
		select {
		case h.syntheticStreamSem <- struct{}{}:
			syntheticSlotAcquired = true
			defer func() { <-h.syntheticStreamSem }()
		default:
			syntheticSaturated = true
			ruleStatus = http.StatusServiceUnavailable
		}
	}

	saveCtx, saveCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	seq, err := h.store.AppendInteraction(saveCtx, parsed.InboxID, summary, blob, h.pol.MaxInteractionsPerInbox)
	saveCancel()
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		h.logger.Warn("failed to persist http interaction", "inbox_id", parsed.InboxID, "err", err)
	} else if err == nil {
		ja4 := ""
		if tlsSummary != nil {
			ja4 = tlsSummary.JA4
		}
		wsUpgraded := false
		wsFrames := 0
		if wsSummary != nil {
			wsUpgraded = wsSummary.Upgraded
			wsFrames = wsSummary.FramesCaptured
		}
		h.logger.Info("audit_event",
			"audit", true,
			"event_type", "audit.capture_http",
			"inbox_id", parsed.InboxID,
			"interaction_id", intID,
			"seq", seq,
			"protocol", protoName,
			"label", parsed.Label,
			"probe_note", probeNote,
			"source_ip", summary.Source.IP,
			"source_asn", summary.Source.ASN,
			"source_cloud", summary.Source.Cloud,
			"host", host,
			"method", req.Method,
			"path", req.Path,
			"query", req.Query,
			"headers", req.Headers,
			"status", ruleStatus,
			"matched_rule", matchedRule,
			"tls", tlsSummary,
			"websocket_upgraded", wsUpgraded,
			"websocket_frames", wsFrames,
			"websocket", wsSummary,
			"ja4", ja4,
			"body_bytes", req.TotalBodyBytes,
			"truncated", req.Truncated,
			"body_sha256", bodySHA,
			"body_preview", summary.HTTP.BodyPreview,
			"body_base64", base64.StdEncoding.EncodeToString(req.Body),
			"noise_flags", summary.NoiseFlags,
		)
	}

	if wsHandled {
		return
	}

	if ruleDelay > 0 {
		select {
		case <-time.After(time.Duration(ruleDelay) * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}

	if ruleSizeBytes > 0 {
		if syntheticSaturated || !syntheticSlotAcquired {
			body := "synthetic stream capacity reached\n"
			if strings.EqualFold(req.Method, http.MethodHead) {
				body = ""
			}
			writeSimpleResponse(conn, http.StatusServiceUnavailable, h.pol.ForceSecurityHeaders, body)
			return
		}
		delivered := writeStreamingSyntheticHTTPResponse(ctx, conn, ruleStatus, ruleHeaders, ruleSizeBytes, strings.EqualFold(req.Method, http.MethodHead))
		h.logger.Info("synthetic_stream_completed",
			"inbox_id", parsed.InboxID,
			"interaction_id", intID,
			"requested_bytes", ruleSizeBytes,
			"bytes_delivered", delivered,
		)
		return
	}

	writeHTTPResponse(conn, ruleStatus, ruleHeaders, ruleBody)
}

func (h *httpHandler) evaluateRules(ctx context.Context, inboxID, label, method, rawPath, effectivePath string) (ruleID string, status int, headers map[string]string, body []byte, sizeBytes int, delayMs int, echo bool) {
	status = http.StatusOK
	headers = make(map[string]string, len(h.pol.ForceSecurityHeaders)+1)
	headers["Content-Type"] = "text/plain; charset=utf-8"
	for k, v := range h.pol.ForceSecurityHeaders {
		headers[k] = v
	}

	if policy.IsReservedACMEHTTPPath(rawPath) || policy.IsReservedACMEHTTPPath(effectivePath) {
		return "", http.StatusNotFound, headers, nil, 0, 0, false
	}

	rCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	rules, err := h.store.ListRules(rCtx, inboxID)
	cancel()
	if err != nil || len(rules) == 0 {
		return "", status, headers, nil, 0, 0, false
	}

	for _, r := range rules {
		if r.Match.Label != "" && r.Match.Label != label {
			continue
		}
		if r.Match.Method != "" && !strings.EqualFold(r.Match.Method, method) {
			continue
		}
		if r.Match.PathPrefix != "" && !strings.HasPrefix(effectivePath, r.Match.PathPrefix) {
			continue
		}
		if r.Match.PathExact != "" && effectivePath != r.Match.PathExact {
			continue
		}
		if r.Match.HitNumber > 0 {
			hCtx, hCancel := context.WithTimeout(ctx, 500*time.Millisecond)
			hitNum, err := h.store.IncrementRuleHit(hCtx, inboxID, r.ID)
			hCancel()
			if err != nil || hitNum != r.Match.HitNumber {
				continue
			}
		}

		var decoded []byte
		if !r.Echo && r.SizeBytes == 0 {
			decoded, _ = base64.StdEncoding.DecodeString(r.BodyBase64)
		}
		merged := make(map[string]string, len(r.Headers)+len(h.pol.ForceSecurityHeaders))
		for k, v := range r.Headers {
			merged[k] = v
		}
		// Re-enforce security headers at response time as defense-in-depth.
		for k, v := range h.pol.ForceSecurityHeaders {
			for existing := range merged {
				if strings.EqualFold(existing, k) {
					delete(merged, existing)
				}
			}
			merged[k] = v
		}
		return r.ID, r.Status, merged, decoded, r.SizeBytes, r.DelayMs, r.Echo
	}

	return "", status, headers, nil, 0, 0, false
}

type echoResponsePayload struct {
	Method        string              `json:"method"`
	Host          string              `json:"host"`
	Path          string              `json:"path"`
	EffectivePath string              `json:"effective_path,omitempty"`
	Query         url.Values          `json:"query"`
	Headers       []policy.HeaderPair `json:"headers"`
	SourceIP      string              `json:"source_ip"`
	TLS           *store.TLSSummary   `json:"tls,omitempty"`
}

func buildEchoResponseBody(req rawHTTPRequest, headers []policy.HeaderPair, host, effectivePath, sourceIP string, tlsSummary *store.TLSSummary) []byte {
	query := req.Query
	if query == nil {
		query = url.Values{}
	}
	if headers == nil {
		headers = []policy.HeaderPair{}
	}
	payload := echoResponsePayload{
		Method:        req.Method,
		Host:          host,
		Path:          req.Path,
		EffectivePath: effectivePath,
		Query:         query,
		Headers:       headers,
		SourceIP:      sourceIP,
		TLS:           tlsSummary,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return []byte(`{}`)
	}
	return encoded
}

type rawHTTPRequest struct {
	RequestLine    string
	Method         string
	RawTarget      string
	Path           string
	Query          url.Values
	Host           string
	UserAgent      string
	ContentType    string
	Headers        []policy.HeaderPair
	Body           []byte
	TotalBodyBytes int
	Truncated      bool
	BodySHA256     string
	RawWire        string
}

func readRawHTTPRequest(conn net.Conn, maxBodyBytes int) (rawHTTPRequest, *bufio.Reader, error) {
	br := bufio.NewReaderSize(conn, 8192)
	var wireBuf bytes.Buffer

	reqLine, err := readBoundedLine(br, 8192)
	if err != nil {
		return rawHTTPRequest{}, br, err
	}
	wireBuf.WriteString(reqLine)
	wireBuf.WriteString("\r\n")

	parts := strings.SplitN(reqLine, " ", 3)
	if len(parts) != 3 {
		return rawHTTPRequest{}, br, fmt.Errorf("malformed request line")
	}
	method, rawTarget := parts[0], parts[1]

	parsedURL, err := url.ParseRequestURI(rawTarget)
	reqPath := rawTarget
	var query url.Values
	if err == nil {
		reqPath = parsedURL.Path
		if reqPath == "" {
			reqPath = "/"
		}
		query = parsedURL.Query()
	}

	var (
		headers       []policy.HeaderPair
		host          string
		userAgent     string
		contentType   string
		contentLength = -1
		isChunked     bool
		headerBytes   int
	)

	for {
		line, err := readBoundedLine(br, 8192)
		if err != nil {
			return rawHTTPRequest{}, br, err
		}
		headerBytes += len(line) + 2
		if headerBytes > maxRawHeaderBytes {
			return rawHTTPRequest{}, br, fmt.Errorf("headers exceed %d bytes", maxRawHeaderBytes)
		}
		if wireBuf.Len() < maxRawWireBytes {
			wireBuf.WriteString(line)
			wireBuf.WriteString("\r\n")
		}
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := line[:colon]
		val := strings.TrimSpace(line[colon+1:])
		headers = append(headers, policy.HeaderPair{Name: name, Value: val})

		switch strings.ToLower(strings.TrimSpace(name)) {
		case "host":
			if host == "" {
				host = val
			}
		case "user-agent":
			if userAgent == "" {
				userAgent = val
			}
		case "content-type":
			if contentType == "" {
				contentType = val
			}
		case "content-length":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				contentLength = n
			}
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(val), "chunked") {
				isChunked = true
			}
		}
	}

	var body []byte
	var totalBytes int
	var truncated bool
	hasher := sha256.New()

	if isChunked {
		body, totalBytes, truncated, err = readChunkedBody(br, maxBodyBytes, hasher)
		if err != nil && !errors.Is(err, io.EOF) {
			return rawHTTPRequest{}, br, err
		}
	} else if contentLength > 0 {
		body, totalBytes, truncated, err = readFixedBody(br, contentLength, maxBodyBytes, hasher)
		if err != nil && !errors.Is(err, io.EOF) {
			return rawHTTPRequest{}, br, err
		}
	}

	if len(body) > 0 && wireBuf.Len() < maxRawWireBytes {
		rem := maxRawWireBytes - wireBuf.Len()
		if len(body) > rem {
			wireBuf.Write(body[:rem])
		} else {
			wireBuf.Write(body)
		}
	}

	return rawHTTPRequest{
		RequestLine:    reqLine,
		Method:         method,
		RawTarget:      rawTarget,
		Path:           reqPath,
		Query:          query,
		Host:           host,
		UserAgent:      userAgent,
		ContentType:    contentType,
		Headers:        headers,
		Body:           body,
		TotalBodyBytes: totalBytes,
		Truncated:      truncated,
		BodySHA256:     hex.EncodeToString(hasher.Sum(nil)),
		RawWire:        wireBuf.String(),
	}, br, nil
}

func readBoundedLine(br *bufio.Reader, maxLen int) (string, error) {
	var out []byte
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		out = append(out, chunk...)
		if len(out) > maxLen {
			return "", fmt.Errorf("line exceeds %d bytes", maxLen)
		}
		if !isPrefix {
			return string(out), nil
		}
	}
}

func readFixedBody(r io.Reader, contentLength, maxCapture int, hasher io.Writer) ([]byte, int, bool, error) {
	const hardDrainCap = 2 * 1024 * 1024 // never drain more than 2 MiB from untrusted callers
	toRead := contentLength
	if toRead > hardDrainCap {
		toRead = hardDrainCap
	}

	var captured bytes.Buffer
	total := 0
	truncated := contentLength > maxCapture
	buf := make([]byte, 8192)
	remaining := toRead
	for remaining > 0 {
		n := len(buf)
		if n > remaining {
			n = remaining
		}
		readN, err := r.Read(buf[:n])
		if readN > 0 {
			total += readN
			remaining -= readN
			_, _ = hasher.Write(buf[:readN])
			if captured.Len() < maxCapture {
				take := min(readN, maxCapture-captured.Len())
				captured.Write(buf[:take])
			} else {
				truncated = true
			}
		}
		if err != nil {
			return captured.Bytes(), total, truncated, err
		}
	}
	return captured.Bytes(), contentLength, truncated, nil
}

func readChunkedBody(br *bufio.Reader, maxCapture int, hasher io.Writer) ([]byte, int, bool, error) {
	const hardDrainCap int64 = 2 * 1024 * 1024
	var captured bytes.Buffer
	var total int64
	truncated := false
	buf := make([]byte, 8192)

	for {
		line, err := readBoundedLine(br, 256)
		if err != nil {
			return captured.Bytes(), int(total), truncated, err
		}
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || size < 0 {
			return captured.Bytes(), int(total), truncated, fmt.Errorf("invalid chunk size")
		}
		if size == 0 {
			_, _ = readBoundedLine(br, 256)
			return captured.Bytes(), int(total), truncated, nil
		}
		if size > hardDrainCap || size > hardDrainCap-total {
			truncated = true
			return captured.Bytes(), int(total), truncated, nil
		}

		remaining := size
		for remaining > 0 {
			readCap := len(buf)
			if remaining < int64(readCap) {
				readCap = int(remaining)
			}
			n, err := br.Read(buf[:readCap])
			if n > 0 {
				chunk := buf[:n]
				remaining -= int64(n)
				total += int64(n)
				_, _ = hasher.Write(chunk)
				if captured.Len() < maxCapture {
					take := min(n, maxCapture-captured.Len())
					captured.Write(chunk[:take])
					if take < n {
						truncated = true
					}
				} else {
					truncated = true
				}
			}
			if err != nil {
				return captured.Bytes(), int(total), truncated, err
			}
		}
		_, _ = readBoundedLine(br, 256)
	}
}

func rebuildRedactedWire(reqLine string, headers []policy.HeaderPair, body []byte) string {
	var b strings.Builder
	b.WriteString(reqLine)
	b.WriteString("\r\n")
	for _, h := range headers {
		b.WriteString(h.Name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	if len(body) > 0 {
		take := min(len(body), maxRawWireBytes)
		b.Write(body[:take])
	}
	return b.String()
}

func writeSimpleResponse(w io.Writer, status int, secHeaders map[string]string, body string) {
	hdrs := make(map[string]string, len(secHeaders)+1)
	hdrs["Content-Type"] = "text/plain; charset=utf-8"
	for k, v := range secHeaders {
		hdrs[k] = v
	}
	writeHTTPResponse(w, status, hdrs, []byte(body))
}

func writeHTTPResponse(w io.Writer, status int, headers map[string]string, body []byte) {
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "OK"
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", status, statusText)
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&buf, "%s: %s\r\n", k, headers[k])
	}
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	buf.WriteString("Connection: close\r\n\r\n")
	buf.Write(body)
	_, _ = w.Write(buf.Bytes())
}

// writeStreamingSyntheticHTTPResponse streams sizeBytes of synthetic filler without allocating
// or storing the payload in Valkey, enforcing both per-chunk and overall stream write deadlines.
func writeStreamingSyntheticHTTPResponse(ctx context.Context, conn net.Conn, status int, headers map[string]string, sizeBytes int, headOnly bool) int {
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "OK"
	}
	noBodyStatus := policy.StatusForbidsResponseBody(status)
	suppressCL := (status >= 100 && status < 200) || status == http.StatusNoContent

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", status, statusText)
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&buf, "%s: %s\r\n", k, headers[k])
	}
	if !suppressCL {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", sizeBytes)
	}
	buf.WriteString("Connection: close\r\n\r\n")

	overallDeadline := time.Now().Add(syntheticStreamMaxDuration)
	chunkDeadline := func() time.Time {
		d := time.Now().Add(15 * time.Second)
		if d.After(overallDeadline) {
			return overallDeadline
		}
		return d
	}

	_ = conn.SetWriteDeadline(chunkDeadline())
	if _, err := conn.Write(buf.Bytes()); err != nil || headOnly || noBodyStatus {
		return 0
	}

	remaining := sizeBytes
	delivered := 0
	for remaining > 0 {
		if ctx.Err() != nil || !time.Now().Before(overallDeadline) {
			return delivered
		}
		chunkLen := min(remaining, len(syntheticFillChunk))
		_ = conn.SetWriteDeadline(chunkDeadline())
		n, err := conn.Write(syntheticFillChunk[:chunkLen])
		remaining -= n
		delivered += n
		if err != nil {
			return delivered
		}
	}
	return delivered
}

func safePreview(body []byte, limit int) string {
	if len(body) == 0 {
		return ""
	}
	slice := body
	if len(slice) > limit {
		slice = slice[:limit]
	}
	if !utf8.Valid(slice) {
		return fmt.Sprintf("<binary %d bytes>", len(body))
	}
	return string(slice)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
