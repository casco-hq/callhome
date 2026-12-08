package protocol

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
)

const (
	// Crockford base32 lowercase alphabet (no i, l, o, u) — DNS-label safe.
	crockfordAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	InboxIDLength     = 20
	SecretTokenPrefix = "ch_sec_"
)

// GenerateInboxID produces a 20-char lowercase Crockford base32 ID (~100 bits of entropy).
// Leaving 41 characters for "<label>--" keeps "<label>--<inbox_id>" within the 63-char DNS label limit.
func GenerateInboxID() (string, error) {
	return randomCrockford(InboxIDLength)
}

// GenerateSecretToken produces a 256-bit capability token returned once at inbox creation.
func GenerateSecretToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return SecretTokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// GenerateInteractionID produces a time-prefixed unique interaction ID (int_...).
func GenerateInteractionID(now time.Time) (string, error) {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(now.UTC().UnixMilli()))
	// Encode the low 48 bits of epoch millis (6 bytes -> 10 crockford chars) + 12 random chars.
	tsPart := encodeCrockfordBytes(ts[2:])
	randPart, err := randomCrockford(12)
	if err != nil {
		return "", err
	}
	return "int_" + tsPart + randPart, nil
}

// GenerateRuleID produces a unique response rule ID (rul_...).
func GenerateRuleID() (string, error) {
	suffix, err := randomCrockford(16)
	if err != nil {
		return "", err
	}
	return "rul_" + suffix, nil
}

// GenerateDNSRuleID produces a unique DNS response rule ID (drul_...).
func GenerateDNSRuleID() (string, error) {
	suffix, err := randomCrockford(16)
	if err != nil {
		return "", err
	}
	return "drul_" + suffix, nil
}

// HashSecret returns a hex-encoded SHA-256 digest of a capability secret.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// VerifySecret checks a plaintext secret against a stored SHA-256 hex digest in constant time.
func VerifySecret(secret, expectedHash string) bool {
	if secret == "" || expectedHash == "" {
		return false
	}
	actual := HashSecret(secret)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) == 1
}

// IsValidInboxID validates length and Crockford base32 lowercase alphabet.
func IsValidInboxID(id string) bool {
	if len(id) != InboxIDLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !isCrockfordChar(id[i]) {
			return false
		}
	}
	return true
}

func randomCrockford(length int) (string, error) {
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	out := make([]byte, length)
	for i, b := range buf {
		out[i] = crockfordAlphabet[int(b)&31]
	}
	return string(out), nil
}

func encodeCrockfordBytes(src []byte) string {
	var out []byte
	var bitBuf uint32
	var bitLen uint
	for _, b := range src {
		bitBuf = (bitBuf << 8) | uint32(b)
		bitLen += 8
		for bitLen >= 5 {
			bitLen -= 5
			idx := (bitBuf >> bitLen) & 31
			out = append(out, crockfordAlphabet[idx])
		}
	}
	if bitLen > 0 {
		idx := (bitBuf << (5 - bitLen)) & 31
		out = append(out, crockfordAlphabet[idx])
	}
	return string(out)
}

func isCrockfordChar(c byte) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	if c >= 'a' && c <= 'z' && c != 'i' && c != 'l' && c != 'o' && c != 'u' {
		return true
	}
	return false
}
