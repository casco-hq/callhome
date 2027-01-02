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
	"net/http"
	"strings"
	"time"

	"github.com/casco-hq/callhome/internal/store"
)

const (
	wsGUID               = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsInitialReadWait    = 1 * time.Second
	wsIdleReadWait       = 250 * time.Millisecond
	wsMaxCaptureWindow   = 2 * time.Second
	wsMaxSingleFrameLen  = 256 * 1024
	wsMaxFrames          = 256
	wsMaxControlOverhead = 64 * 1024
	wsMaxSubprotocolLen  = 256
	wsCloseNormal        = 1000
	wsCloseProtocolErr   = 1002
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

// isValidHTTPToken checks RFC 7230 token syntax (tchar) for Sec-WebSocket-Protocol negotiation.
func isValidHTTPToken(s string) bool {
	if s == "" || len(s) > wsMaxSubprotocolLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

func firstValidSubprotocolToken(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); isValidHTTPToken(trimmed) {
			return trimmed
		}
	}
	return ""
}

func isHTTP11OrNewer(requestLine string) bool {
	parts := strings.SplitN(requestLine, " ", 3)
	if len(parts) != 3 {
		return false
	}
	major, minor, ok := http.ParseHTTPVersion(strings.TrimSpace(parts[2]))
	return ok && (major > 1 || (major == 1 && minor >= 1))
}

func detectWebSocketUpgrade(req *rawHTTPRequest) (wsUpgradeInfo, bool) {
	if !strings.EqualFold(req.Method, "GET") || !isHTTP11OrNewer(req.RequestLine) {
		return wsUpgradeInfo{}, false
	}
	var upgrade, connection, key, protocol, origin, version string
	keyCount := 0
	versionCount := 0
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
			keyCount++
			key = strings.TrimSpace(h.Value)
		case "sec-websocket-protocol":
			if protocol == "" {
				protocol = firstValidSubprotocolToken(h.Value)
			}
		case "origin":
			origin = strings.TrimSpace(h.Value)
		case "sec-websocket-version":
			versionCount++
			version = strings.TrimSpace(h.Value)
		}
	}
	if !headerHasToken(upgrade, "websocket") || !headerHasToken(connection, "upgrade") {
		return wsUpgradeInfo{}, false
	}
	if versionCount != 1 || version != "13" || keyCount != 1 {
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
	if isValidHTTPToken(info.subprotocol) {
		fmt.Fprintf(&buf, "Sec-WebSocket-Protocol: %s\r\n", info.subprotocol)
	}
	buf.WriteString("\r\n")
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(buf.Bytes())
	return err
}

func writeWebSocketClose(conn net.Conn, code uint16) {
	_ = conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
	var frame [4]byte
	frame[0] = 0x88
	frame[1] = 0x02
	binary.BigEndian.PutUint16(frame[2:], code)
	_, _ = conn.Write(frame[:])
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
	maxWireBytes := int64(maxBytes) + wsMaxControlOverhead
	var captured bytes.Buffer
	var totalBytes int64
	var wireBytesRead int64
	framesProcessed := 0
	truncated := false
	hasTextFrames := false
	inFragment := false
	closeCode := uint16(wsCloseNormal)

	for !truncated {
		if framesProcessed >= wsMaxFrames || wireBytesRead >= maxWireBytes {
			truncated = true
			break
		}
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
		framesProcessed++
		wireBytesRead += 2

		fin := (hdr[0] & 0x80) != 0
		rsv := hdr[0] & 0x70
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7f)

		// RFC 6455 §5.1/§5.2: client frames must be masked and RSV bits must be 0 without extensions.
		if rsv != 0 || !masked {
			closeCode = wsCloseProtocolErr
			break
		}
		switch opcode {
		case 0x0, 0x1, 0x2, 0x8, 0x9, 0xa:
		default:
			closeCode = wsCloseProtocolErr
			goto done
		}
		isControl := opcode >= 0x8
		if isControl && (!fin || payloadLen > 125) {
			closeCode = wsCloseProtocolErr
			break
		}
		if opcode == 0x0 && !inFragment {
			closeCode = wsCloseProtocolErr
			break
		}
		if (opcode == 0x1 || opcode == 0x2) && inFragment {
			closeCode = wsCloseProtocolErr
			break
		}

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(reader, ext[:]); err != nil {
				goto done
			}
			wireBytesRead += 2
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
			if payloadLen < 126 {
				closeCode = wsCloseProtocolErr
				goto done
			}
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(reader, ext[:]); err != nil {
				goto done
			}
			wireBytesRead += 8
			payloadLen = binary.BigEndian.Uint64(ext[:])
			if (payloadLen>>63) != 0 || payloadLen < 65536 {
				closeCode = wsCloseProtocolErr
				goto done
			}
		}

		var maskKey [4]byte
		if _, err := io.ReadFull(reader, maskKey[:]); err != nil {
			break
		}
		wireBytesRead += 4

		if isControl {
			if wireBytesRead+int64(payloadLen) > maxWireBytes {
				truncated = true
				break
			}
			payload := make([]byte, payloadLen)
			if payloadLen > 0 {
				if _, err := io.ReadFull(reader, payload); err != nil {
					break
				}
				wireBytesRead += int64(payloadLen)
				for i := range payload {
					payload[i] ^= maskKey[i%4]
				}
			}
			if opcode == 0x8 {
				if len(payload) == 1 {
					closeCode = wsCloseProtocolErr
				}
				goto done
			}
			if opcode == 0x9 {
				_ = conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
				pong := make([]byte, 2+len(payload))
				pong[0] = 0x8a
				pong[1] = byte(len(payload))
				copy(pong[2:], payload)
				_, _ = conn.Write(pong)
			}
			continue
		}

		// Data frame (0x0 Continuation, 0x1 Text, 0x2 Binary).
		if payloadLen > wsMaxSingleFrameLen {
			truncated = true
			break
		}

		inFragment = !fin
		// Only separate distinct Text messages with '\n'; never corrupt continuation or binary frames.
		sepAdded := false
		if opcode == 0x1 {
			if hasTextFrames && payloadLen > 0 && captured.Len() < maxBytes {
				captured.WriteByte('\n')
				totalBytes++
				sepAdded = true
			}
			hasTextFrames = true
		}

		rem := maxBytes - captured.Len()
		if rem < 0 {
			rem = 0
		}
		readLen := int(payloadLen)
		exceedsCapture := payloadLen > uint64(rem)
		if exceedsCapture {
			readLen = rem
		}
		if wireBytesRead+int64(readLen) > maxWireBytes {
			truncated = true
			break
		}

		var payload []byte
		if readLen > 0 {
			payload = make([]byte, readLen)
			n, err := io.ReadFull(reader, payload)
			if n > 0 {
				wireBytesRead += int64(n)
				for i := range n {
					payload[i] ^= maskKey[i%4]
				}
				captured.Write(payload[:n])
				summary.FramesCaptured++
				totalBytes += int64(n)
			} else if sepAdded {
				captured.Truncate(captured.Len() - 1)
				totalBytes--
			}
			if err != nil {
				truncated = true
				break
			}
		} else {
			summary.FramesCaptured++
		}
		if exceedsCapture {
			truncated = true
			break
		}
	}

done:
	writeWebSocketClose(conn, closeCode)
	return summary, captured.Bytes(), totalBytes, truncated
}
