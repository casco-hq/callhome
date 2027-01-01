package capture

import (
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

func detectWebSocketUpgrade(req *rawHTTPRequest) (wsUpgradeInfo, bool) {
	if !strings.EqualFold(req.Method, "GET") {
		return wsUpgradeInfo{}, false
	}
	var upgrade, connection, key, protocol, origin, version string
	for _, h := range req.Headers {
		switch strings.ToLower(h.Name) {
		case "upgrade":
			upgrade = strings.TrimSpace(h.Value)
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
				// RFC 6455 allows comma-separated subprotocols; echo the first requested token.
				parts := strings.Split(h.Value, ",")
				protocol = strings.TrimSpace(parts[0])
			}
		case "origin":
			origin = strings.TrimSpace(h.Value)
		case "sec-websocket-version":
			version = strings.TrimSpace(h.Value)
		}
	}
	if !strings.EqualFold(upgrade, "websocket") || key == "" {
		return wsUpgradeInfo{}, false
	}
	hasUpgradeToken := false
	for _, tok := range strings.Split(connection, ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
			hasUpgradeToken = true
			break
		}
	}
	if !hasUpgradeToken {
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

// captureWebSocketFrames completes a bounded RFC 6455 session, reading masked client
// data frames up to maxBytes before sending a clean Close frame.
func captureWebSocketFrames(conn net.Conn, info wsUpgradeInfo, maxBytes int) (*store.WebSocketSummary, []byte, int64, bool) {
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

	overallDeadline := time.Now().Add(wsMaxCaptureWindow)
	var captured bytes.Buffer
	var totalBytes int64
	truncated := false

	for {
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
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			break
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7f)
		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(conn, ext[:]); err != nil {
				goto done
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(conn, ext[:]); err != nil {
				goto done
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}
		if payloadLen > wsMaxSingleFrameLen {
			truncated = true
			totalBytes += int64(payloadLen)
			break
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(conn, maskKey[:]); err != nil {
				break
			}
		}
		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(conn, payload); err != nil {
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
			totalBytes += int64(len(payload))
			if captured.Len() < maxBytes {
				if captured.Len() > 0 && len(payload) > 0 {
					captured.WriteByte('\n')
				}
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
