package capture

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/casco-hq/callhome/internal/store"
)

const (
	wsGUID              = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsInitialReadWait   = 1 * time.Second
	wsIdleReadWait      = 250 * time.Millisecond
	wsMaxCaptureWindow  = 2 * time.Second
	wsMaxSingleFrameLen = 256 * 1024
)

type wsUpgradeInfo struct {
	key         string
	subprotocol string
	origin      string
	version     string
}

func headerHasToken(combined, token string) bool {
	for _, part := range strings.Split(combined, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func firstNonEmptyToken(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func detectWebSocketUpgrade(req *rawHTTPRequest) (wsUpgradeInfo, bool) {
	if !strings.EqualFold(req.Method, "GET") {
		return wsUpgradeInfo{}, false
	}
	var upgrade, connection, key, protocol, origin, version string
	for _, h := range req.Headers {
		switch strings.ToLower(h.Name) {
		case "upgrade":
			if upgrade == "" {
				upgrade = h.Value
			} else {
				upgrade += "," + h.Value
			}
		case "connection":
			if connection == "" {
				connection = h.Value
			} else {
				connection += "," + h.Value
			}
		case "sec-websocket-key":
			key = strings.TrimSpace(h.Value)
		case "sec-websocket-protocol":
			if protocol == "" {
				protocol = firstNonEmptyToken(h.Value)
			}
		case "origin":
			origin = strings.TrimSpace(h.Value)
		case "sec-websocket-version":
			version = strings.TrimSpace(h.Value)
		}
	}
	if !headerHasToken(upgrade, "websocket") || !headerHasToken(connection, "upgrade") {
		return wsUpgradeInfo{}, false
	}
	if version != "" && version != "13" {
		return wsUpgradeInfo{}, false
	}
	decodedKey, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decodedKey) != 16 {
		return wsUpgradeInfo{}, false
	}
	return wsUpgradeInfo{
		key:         key,
		subprotocol: protocol,
		origin:      origin,
		version:     version,
	}, true
}

func computeWebSocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func writeWebSocketUpgradeResponse(conn net.Conn, info wsUpgradeInfo) error {
	var buf bytes.Buffer
	buf.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	buf.WriteString("Upgrade: websocket\r\n")
	buf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&buf, "Sec-WebSocket-Accept: %s\r\n", computeWebSocketAccept(info.key))
	if info.subprotocol != "" && !strings.ContainsAny(info.subprotocol, "\r\n") {
		fmt.Fprintf(&buf, "Sec-WebSocket-Protocol: %s\r\n", info.subprotocol)
	}
	buf.WriteString("\r\n")
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(buf.Bytes())
	return err
}

// captureWebSocketFrames completes a bounded RFC 6455 session, reading client data frames
// from br (preserving any bytes buffered after the HTTP upgrade headers) up to maxBytes.
func captureWebSocketFrames(conn net.Conn, br *bufio.Reader, info wsUpgradeInfo, maxBytes int) (*store.WebSocketSummary, []byte, int64, bool) {
	summary := &store.WebSocketSummary{
		Origin:      info.origin,
		Subprotocol: info.subprotocol,
		Version:     info.version,
		Upgraded:    false,
	}
	if err := writeWebSocketUpgradeResponse(conn, info); err != nil {
		return summary, nil, 0, false
	}
	summary.Upgraded = true

	var reader io.Reader = conn
	if br != nil {
		reader = br
	}

	overallDeadline := time.Now().Add(wsMaxCaptureWindow)
	var captured bytes.Buffer
	var totalBytes int64
	truncated := false
	hasTextFrames := false

	for !truncated {
		now := time.Now()
		if !now.Before(overallDeadline) {
			break
		}
		wait := wsIdleReadWait
		if summary.FramesCaptured == 0 {
			wait = wsInitialReadWait
		}
		readDeadline := now.Add(wait)
		if readDeadline.After(overallDeadline) {
			readDeadline = overallDeadline
		}
		_ = conn.SetReadDeadline(readDeadline)

		var hdr [2]byte
		if _, err := io.ReadFull(reader, hdr[:]); err != nil {
			break
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7f)
		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(reader, ext[:]); err != nil {
				goto done
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(reader, ext[:]); err != nil {
				goto done
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
			// RFC 6455 §5.2 requires the most significant bit of a 64-bit length to be 0.
			if (payloadLen >> 63) != 0 {
				goto done
			}
		}
		if payloadLen > wsMaxSingleFrameLen {
			truncated = true
			break
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(reader, maskKey[:]); err != nil {
				break
			}
		}
		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(reader, payload); err != nil {
				break
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i%4]
				}
			}
		}
		switch opcode {
		case 0x8: // Close
			goto done
		case 0x9: // Ping -> reply Pong
			_ = conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
			if len(payload) <= 125 {
				pong := make([]byte, 2+len(payload))
				pong[0] = 0x8a
				pong[1] = byte(len(payload))
				copy(pong[2:], payload)
				_, _ = conn.Write(pong)
			}
		case 0x0, 0x1, 0x2: // Continuation, Text, Binary
			summary.FramesCaptured++
			// Only separate distinct Text messages with '\n'; never corrupt continuation or binary frames.
			if opcode == 0x1 {
				if hasTextFrames && len(payload) > 0 && captured.Len() < maxBytes {
					captured.WriteByte('\n')
					totalBytes++
				}
				hasTextFrames = true
			}
			totalBytes += int64(len(payload))
			if captured.Len() < maxBytes {
				rem := maxBytes - captured.Len()
				if len(payload) > rem {
					captured.Write(payload[:rem])
					truncated = true
				} else {
					captured.Write(payload)
				}
			} else if len(payload) > 0 {
				truncated = true
			}
		}
	}

done:
	// Send clean RFC 6455 Close frame (FIN + opcode 0x8, zero payload).
	_ = conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
	_, _ = conn.Write([]byte{0x88, 0x00})
	return summary, captured.Bytes(), totalBytes, truncated
}
