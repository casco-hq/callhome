package audit

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestParseMode(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want Mode
	}{
		{"", ModeMetadata},
		{"full", ModeFull},
		{"FULL", ModeFull},
		{"metadata", ModeMetadata},
		{" Metadata ", ModeMetadata},
		{"off", ModeOff},
	} {
		got, err := ParseMode(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("ParseMode(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}

	if _, err := ParseMode("invalid"); err == nil {
		t.Fatalf("expected error for invalid CALLHOME_AUDIT_LOG_MODE")
	}
}

func TestWrapHandler_Modes(t *testing.T) {
	t.Run("full keeps payloads and operational logs", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(WrapHandler(slog.NewJSONHandler(&buf, nil), ModeFull))
		logger.Info("operational", "headers", "keep-in-op")
		logger.Info("audit_event",
			"audit", true,
			"event_type", "audit.capture_http",
			"inbox_id", "abc",
			"headers", "Authorization: secret",
			"body_base64", "c2VjcmV0",
			"raw_dns_query", ";; QUESTION",
		)
		out := buf.String()
		for _, want := range []string{`"keep-in-op"`, `"audit.capture_http"`, `"Authorization: secret"`, `"c2VjcmV0"`, `";; QUESTION"`} {
			if !strings.Contains(out, want) {
				t.Fatalf("ModeFull output missing %s:\n%s", want, out)
			}
		}
	})

	t.Run("metadata strips audit payloads but preserves metadata and operational logs", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(WrapHandler(slog.NewJSONHandler(&buf, nil), ModeMetadata))
		logger.Info("operational", "headers", "keep-in-op")
		logger.With("body", "pre-attached-secret").Info("audit_event",
			"audit", true,
			"event_type", "audit.capture_http",
			"inbox_id", "abc",
			"source_ip", "203.0.113.10",
			"method", "POST",
			"path", "/hook",
			"body_bytes", 12,
			"body_sha256", "deadbeef",
			"headers", "Authorization: secret",
			"query", map[string][]string{"token": {"secret-q"}},
			"body_preview", "secret-preview",
			"body_base64", "c2VjcmV0",
			"raw_dns_query", ";; QUESTION",
			"probe_note", "sensitive-note",
			"note", "mint-note",
			"response", "secret-response",
			"steps", "secret-steps",
			"websocket_upgraded", true,
			"websocket_frames", 2,
			"websocket", map[string]any{"origin": "https://victim.example", "subprotocol": "bearer-secret-token"},
		)
		out := buf.String()
		for _, want := range []string{`"keep-in-op"`, `"audit":true`, `"audit.capture_http"`, `"inbox_id":"abc"`, `"203.0.113.10"`, `"body_bytes":12`, `"deadbeef"`, `"websocket_upgraded":true`, `"websocket_frames":2`} {
			if !strings.Contains(out, want) {
				t.Fatalf("ModeMetadata output missing %s:\n%s", want, out)
			}
		}
		for _, forbidden := range []string{"pre-attached-secret", "Authorization: secret", "secret-q", "secret-preview", "c2VjcmV0", ";; QUESTION", "sensitive-note", "mint-note", "secret-response", "secret-steps", "bearer-secret-token"} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("ModeMetadata leaked %q:\n%s", forbidden, out)
			}
		}
	})

	t.Run("empty mode defaults to metadata", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(WrapHandler(slog.NewJSONHandler(&buf, nil), ""))
		logger.Info("audit_event",
			"audit", true,
			"event_type", "audit.capture_http",
			"inbox_id", "abc",
			"headers", "Authorization: secret",
			"body_base64", "c2VjcmV0",
		)
		out := buf.String()
		if !strings.Contains(out, `"audit.capture_http"`) || !strings.Contains(out, `"inbox_id":"abc"`) {
			t.Fatalf("empty mode dropped metadata:\n%s", out)
		}
		if strings.Contains(out, "Authorization: secret") || strings.Contains(out, "c2VjcmV0") {
			t.Fatalf("empty mode leaked payload:\n%s", out)
		}
	})

	t.Run("off suppresses audit logs but preserves operational logs", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(WrapHandler(slog.NewJSONHandler(&buf, nil), ModeOff))
		logger.Info("mcp-server started", "addr", ":8080")
		logger.Info("audit_event", "audit", true, "event_type", "audit.inbox_created", "inbox_id", "abc")
		logger.With("audit", true).Info("audit_event", "event_type", "audit.capture_dns")

		out := buf.String()
		if !strings.Contains(out, "mcp-server started") {
			t.Fatalf("ModeOff dropped operational log:\n%s", out)
		}
		if strings.Contains(out, "audit_event") || strings.Contains(out, "audit.inbox_created") || strings.Contains(out, "audit.capture_dns") {
			t.Fatalf("ModeOff emitted audit event:\n%s", out)
		}
	})
}
