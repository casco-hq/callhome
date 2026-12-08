package capture

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

// ClientHelloInfo holds parsed TLS ClientHello metadata and its JA4 fingerprint.
type ClientHelloInfo struct {
	SNI  string
	ALPN string
	JA4  string
}

// PeekClientHello reads the first TLS record from conn without consuming it for tls.Server,
// returning a replayable net.Conn and the parsed JA4 fingerprint (best effort).
func PeekClientHello(conn net.Conn) (net.Conn, ClientHelloInfo) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return conn, ClientHelloInfo{}
	}
	// TLS Handshake record type is 0x16.
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if hdr[0] != 0x16 || recLen <= 0 || recLen > 16384 {
		return &replayConn{Conn: conn, buf: hdr[:]}, ClientHelloInfo{}
	}

	raw := make([]byte, 5+recLen)
	copy(raw[:5], hdr[:])
	if _, err := io.ReadFull(conn, raw[5:]); err != nil {
		return &replayConn{Conn: conn, buf: raw[:5]}, ClientHelloInfo{}
	}

	info := parseClientHelloJA4(raw[5:])
	return &replayConn{Conn: conn, buf: raw}, info
}

type replayConn struct {
	net.Conn
	buf []byte
}

func (r *replayConn) Read(p []byte) (int, error) {
	if len(r.buf) > 0 {
		n := copy(p, r.buf)
		r.buf = r.buf[n:]
		return n, nil
	}
	return r.Conn.Read(p)
}

func parseClientHelloJA4(handshake []byte) ClientHelloInfo {
	// Handshake header: 1 byte type (0x01 = ClientHello) + 3 bytes length.
	if len(handshake) < 42 || handshake[0] != 0x01 {
		return ClientHelloInfo{}
	}
	bodyLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if 4+bodyLen > len(handshake) {
		bodyLen = len(handshake) - 4
	}
	b := handshake[4 : 4+bodyLen]
	if len(b) < 38 {
		return ClientHelloInfo{}
	}

	legacyVer := binary.BigEndian.Uint16(b[0:2])
	pos := 34 // 2 bytes version + 32 bytes random

	// Session ID
	if pos >= len(b) {
		return ClientHelloInfo{}
	}
	sidLen := int(b[pos])
	pos += 1 + sidLen
	if pos+2 > len(b) {
		return ClientHelloInfo{}
	}

	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+csLen > len(b) || csLen%2 != 0 {
		return ClientHelloInfo{}
	}
	ciphers := make([]uint16, 0, csLen/2)
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(b[pos+i : pos+i+2])
		if !isGREASE(cs) {
			ciphers = append(ciphers, cs)
		}
	}
	pos += csLen

	// Compression Methods
	if pos >= len(b) {
		return ClientHelloInfo{}
	}
	compLen := int(b[pos])
	pos += 1 + compLen

	var (
		sni         string
		alpn        string
		maxVer      = legacyVer
		exts        []uint16
		sigAlgs     []uint16
		totalNonGrs int
	)

	if pos+2 <= len(b) {
		extTotalLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
		pos += 2
		end := pos + extTotalLen
		if end > len(b) {
			end = len(b)
		}
		for pos+4 <= end {
			extType := binary.BigEndian.Uint16(b[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > end {
				break
			}
			extData := b[pos : pos+extLen]
			pos += extLen

			if isGREASE(extType) {
				continue
			}
			totalNonGrs++
			// JA4 excludes SNI (0x0000) and ALPN (0x0010) from the extension hash list, but counts them in total.
			if extType != 0x0000 && extType != 0x0010 {
				exts = append(exts, extType)
			}

			switch extType {
			case 0x0000: // server_name
				sni = parseSNIExt(extData)
			case 0x0010: // ALPN
				if alpn == "" {
					alpn = parseFirstALPN(extData)
				}
			case 0x002b: // supported_versions
				if v := parseMaxSupportedVersion(extData); v > maxVer {
					maxVer = v
				}
			case 0x000d: // signature_algorithms
				sigAlgs = parseSigAlgs(extData)
			}
		}
	}

	sniChar := "i"
	if sni != "" && net.ParseIP(sni) == nil {
		sniChar = "d"
	}
	alpnCode := formatALPNCode(alpn)

	ciphCount := min(len(ciphers), 99)
	extCount := min(totalNonGrs, 99)

	// JA4_a
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", ja4Version(maxVer), sniChar, ciphCount, extCount, alpnCode)

	// JA4_b: sorted hex cipher suites hashed with SHA-256, truncated to 12 hex chars.
	sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
	ciphParts := make([]string, len(ciphers))
	for i, c := range ciphers {
		ciphParts[i] = fmt.Sprintf("%04x", c)
	}
	ja4b := hash12(strings.Join(ciphParts, ","))

	// JA4_c: sorted extensions + "_" + original-order signature algorithms.
	sort.Slice(exts, func(i, j int) bool { return exts[i] < exts[j] })
	extParts := make([]string, len(exts))
	for i, e := range exts {
		extParts[i] = fmt.Sprintf("%04x", e)
	}
	sigParts := make([]string, len(sigAlgs))
	for i, sa := range sigAlgs {
		sigParts[i] = fmt.Sprintf("%04x", sa)
	}
	cInput := strings.Join(extParts, ",")
	if len(sigParts) > 0 {
		cInput += "_" + strings.Join(sigParts, ",")
	}
	ja4c := hash12(cInput)

	return ClientHelloInfo{
		SNI:  sni,
		ALPN: alpn,
		JA4:  fmt.Sprintf("%s_%s_%s", ja4a, ja4b, ja4c),
	}
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func ja4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

func parseSNIExt(d []byte) string {
	if len(d) < 5 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(d[0:2]))
	if 2+listLen > len(d) || d[2] != 0x00 {
		return ""
	}
	nameLen := int(binary.BigEndian.Uint16(d[3:5]))
	if 5+nameLen > len(d) {
		return ""
	}
	return string(d[5 : 5+nameLen])
}

func parseFirstALPN(d []byte) string {
	if len(d) < 3 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(d[0:2]))
	if 2+listLen > len(d) {
		return ""
	}
	protoLen := int(d[2])
	if 3+protoLen > len(d) {
		return ""
	}
	return string(d[3 : 3+protoLen])
}

func parseMaxSupportedVersion(d []byte) uint16 {
	if len(d) < 3 {
		return 0
	}
	listLen := int(d[0])
	if 1+listLen > len(d) {
		return 0
	}
	var maxV uint16
	for i := 1; i+1 < 1+listLen; i += 2 {
		v := binary.BigEndian.Uint16(d[i : i+2])
		if !isGREASE(v) && v > maxV {
			maxV = v
		}
	}
	return maxV
}

func parseSigAlgs(d []byte) []uint16 {
	if len(d) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(d[0:2]))
	if 2+listLen > len(d) {
		listLen = len(d) - 2
	}
	out := make([]uint16, 0, listLen/2)
	for i := 2; i+1 < 2+listLen; i += 2 {
		v := binary.BigEndian.Uint16(d[i : i+2])
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func formatALPNCode(alpn string) string {
	if len(alpn) == 0 {
		return "00"
	}
	first := alpn[0]
	last := alpn[len(alpn)-1]
	if !isAlphaNum(first) || !isAlphaNum(last) {
		h := hex.EncodeToString([]byte{first, last})
		return string([]byte{h[0], h[len(h)-1]})
	}
	return string([]byte{first, last})
}

func isAlphaNum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}
