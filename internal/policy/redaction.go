package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// HeaderPair preserves raw header name casing and duplicates in wire order.
type HeaderPair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

var sensitiveHeaderNames = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"x-auth-token":        {},
}

// RedactHeaders hashes sensitive header values when redaction is enabled,
// preserving header presence and correlation without persisting plaintext credentials.
func RedactHeaders(headers []HeaderPair, enabled bool) []HeaderPair {
	if !enabled || len(headers) == 0 {
		return headers
	}
	out := make([]HeaderPair, len(headers))
	for i, h := range headers {
		if _, sensitive := sensitiveHeaderNames[strings.ToLower(strings.TrimSpace(h.Name))]; sensitive {
			sum := sha256.Sum256([]byte(h.Value))
			out[i] = HeaderPair{
				Name:  h.Name,
				Value: "redacted:sha256:" + hex.EncodeToString(sum[:8]),
			}
		} else {
			out[i] = h
		}
	}
	return out
}
