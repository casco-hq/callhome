package audit

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// Mode controls how structured `"audit": true` events are emitted to stdout.
type Mode string

const (
	// ModeFull emits every audit event with full request/response payloads (headers, body_base64, raw DNS wire).
	ModeFull Mode = "full"
	// ModeMetadata emits every audit event with operational metadata (IPs, paths, hashes, rule IDs) while stripping raw payloads.
	ModeMetadata Mode = "metadata"
	// ModeOff suppresses all structured audit events while leaving operational logs unchanged.
	ModeOff Mode = "off"
)

// payloadKeys are stripped from `"audit": true` records when ModeMetadata is active.
var payloadKeys = map[string]struct{}{
	"headers":       {},
	"query":         {},
	"body":          {},
	"body_preview":  {},
	"body_base64":   {},
	"raw_dns_query": {},
	"probe_note":    {},
	"note":          {},
	"response":      {},
	"steps":         {},
	"websocket":     {},
}

// ParseMode validates CALLHOME_AUDIT_LOG_MODE (defaults to ModeMetadata when empty).
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ModeMetadata):
		return ModeMetadata, nil
	case string(ModeFull):
		return ModeFull, nil
	case string(ModeOff):
		return ModeOff, nil
	default:
		return "", fmt.Errorf("invalid CALLHOME_AUDIT_LOG_MODE %q (expected full, metadata, or off)", raw)
	}
}

// WrapHandler wraps a slog.Handler to enforce audit log mode across all structured `"audit": true` records.
func WrapHandler(inner slog.Handler, mode Mode) slog.Handler {
	if inner == nil || mode == ModeFull {
		return inner
	}
	if mode == "" {
		mode = ModeMetadata
	}
	return &modeHandler{
		inner: inner,
		mode:  mode,
	}
}

type modeHandler struct {
	inner    slog.Handler
	mode     Mode
	preAttrs []slog.Attr
	groups   []string
	isAudit  bool
}

func (h *modeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *modeHandler) Handle(ctx context.Context, rec slog.Record) error {
	isAudit := h.isAudit
	if !isAudit {
		rec.Attrs(func(a slog.Attr) bool {
			if isAuditTrueAttr(a) {
				isAudit = true
				return false
			}
			return true
		})
	}

	if !isAudit {
		return h.dispatch(ctx, h.preAttrs, rec)
	}
	if h.mode == ModeOff {
		return nil
	}

	// ModeMetadata: preserve operational/abuse-investigation fields while stripping raw payloads.
	filtered := slog.NewRecord(rec.Time, rec.Level, rec.Message, rec.PC)
	rec.Attrs(func(a slog.Attr) bool {
		if _, strip := payloadKeys[a.Key]; !strip {
			filtered.AddAttrs(a)
		}
		return true
	})

	filteredPre := make([]slog.Attr, 0, len(h.preAttrs))
	for _, a := range h.preAttrs {
		if _, strip := payloadKeys[a.Key]; !strip {
			filteredPre = append(filteredPre, a)
		}
	}
	return h.dispatch(ctx, filteredPre, filtered)
}

func (h *modeHandler) dispatch(ctx context.Context, attrs []slog.Attr, rec slog.Record) error {
	target := h.inner
	if len(attrs) > 0 {
		target = target.WithAttrs(attrs)
	}
	for _, g := range h.groups {
		target = target.WithGroup(g)
	}
	return target.Handle(ctx, rec)
}

func (h *modeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	// If groups are already open, delegate directly to inner for grouped attributes,
	// preserving top-level audit flag tracking.
	if len(h.groups) > 0 {
		nextInner := h.inner
		if len(h.preAttrs) > 0 {
			nextInner = nextInner.WithAttrs(h.preAttrs)
		}
		for _, g := range h.groups {
			nextInner = nextInner.WithGroup(g)
		}
		return &modeHandler{
			inner:   nextInner.WithAttrs(attrs),
			mode:    h.mode,
			isAudit: h.isAudit,
		}
	}

	nextAudit := h.isAudit
	for _, a := range attrs {
		if isAuditTrueAttr(a) {
			nextAudit = true
		}
	}
	merged := make([]slog.Attr, 0, len(h.preAttrs)+len(attrs))
	merged = append(merged, h.preAttrs...)
	merged = append(merged, attrs...)
	return &modeHandler{
		inner:    h.inner,
		mode:     h.mode,
		preAttrs: merged,
		isAudit:  nextAudit,
	}
}

func (h *modeHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	groups := append(slices.Clone(h.groups), name)
	return &modeHandler{
		inner:    h.inner,
		mode:     h.mode,
		preAttrs: slices.Clone(h.preAttrs),
		groups:   groups,
		isAudit:  h.isAudit,
	}
}

func isAuditTrueAttr(a slog.Attr) bool {
	if a.Key != "audit" {
		return false
	}
	v := a.Value.Resolve()
	return v.Kind() == slog.KindBool && v.Bool()
}
