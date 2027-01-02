package capture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/casco-hq/callhome/internal/config"
	"github.com/casco-hq/callhome/internal/enrich"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/protocol"
	"github.com/casco-hq/callhome/internal/store"
)

type dnsEvent struct {
	inboxID     string
	label       string
	remoteIP    string
	qname       string
	qtype       string
	rcode       string
	transport   string
	ecs         string
	matchedRule string
	rawQuery    string
	now         time.Time
}

type dnsHandler struct {
	store      store.Store
	enricher   *enrich.Enricher
	pol        policy.TierPolicy
	domains    []string
	caaRecords []config.CAARecord
	logger     *slog.Logger
	publicHost string

	ipMu   sync.RWMutex
	ipv4s  []net.IP
	ipv6s  []net.IP
	rrl    *TokenBucketLimiter
	events chan dnsEvent
}

func newDNSHandler(st store.Store, enr *enrich.Enricher, pol policy.TierPolicy, domains []string, staticIPs []string, publicHost string, caaRecords []config.CAARecord, logger *slog.Logger) *dnsHandler {
	h := &dnsHandler{
		store:      st,
		enricher:   enr,
		pol:        pol,
		domains:    domains,
		caaRecords: caaRecords,
		logger:     logger,
		publicHost: publicHost,
		rrl:        NewTokenBucketLimiter(40, 120, 20000),
		events:     make(chan dnsEvent, 2048),
	}
	h.setIPs(parseIPList(staticIPs))
	if len(h.ipv4s) == 0 && len(h.ipv6s) == 0 && publicHost == "" {
		h.setIPs([]net.IP{net.ParseIP("127.0.0.1")})
	}
	return h
}

func (h *dnsHandler) startWorkers(ctx context.Context) {
	if h.publicHost != "" {
		h.refreshPublicHost(ctx)
		go func() {
			t := time.NewTicker(60 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					h.refreshPublicHost(ctx)
				}
			}
		}()
	}

	for range 8 {
		go h.eventWorker(ctx)
	}
}

func (h *dnsHandler) refreshPublicHost(ctx context.Context) {
	rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(rCtx, h.publicHost)
	if err != nil {
		h.logger.Warn("failed to resolve capture public host", "host", h.publicHost, "err", err)
		return
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	if len(ips) > 0 {
		h.setIPs(ips)
	}
}

func (h *dnsHandler) setIPs(ips []net.IP) {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		} else {
			v6 = append(v6, ip)
		}
	}
	h.ipMu.Lock()
	h.ipv4s = v4
	h.ipv6s = v6
	h.ipMu.Unlock()
}

func (h *dnsHandler) getIPs() ([]net.IP, []net.IP) {
	h.ipMu.RLock()
	defer h.ipMu.RUnlock()
	return h.ipv4s, h.ipv6s
}

func (h *dnsHandler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if r == nil || len(r.Question) == 0 {
		return
	}

	remoteIP, _, _ := net.SplitHostPort(w.RemoteAddr().String())
	if !h.rrl.Allow(dnsRRLBucket(remoteIP)) {
		return
	}

	q := r.Question[0]
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true
	resp.RecursionAvailable = false

	parsed, inZone := protocol.ParseDNSQName(q.Name, h.domains)
	if !inZone {
		resp.Authoritative = false
		resp.SetRcode(r, dns.RcodeRefused)
		_ = w.WriteMsg(resp)
		return
	}

	fqdn := dns.Fqdn(parsed.Domain)
	v4s, v6s := h.getIPs()
	matchedRule := ""
	handledByRule := false

	// User DNS rules only apply to inbox-scoped queries and never override zone apex, NS, SOA, ANY (RFC 8482),
	// zone-apex ACME challenges, or (unless enabled by policy) inbox-scoped ACME challenges and CAA queries.
	allowRuleForQName := !parsed.IsACMEChallenge && !parsed.IsZoneApex && !parsed.IsNSRecord &&
		(h.pol.AllowInboxACMEChallenge || !protocol.HasReservedACMELabel(q.Name))
	allowRuleForQType := q.Qtype != dns.TypeANY && q.Qtype != dns.TypeSOA && q.Qtype != dns.TypeNS &&
		(h.pol.AllowInboxCAA || q.Qtype != dns.TypeCAA)
	if parsed.InboxID != "" && allowRuleForQName && allowRuleForQType {
		matchedRule, handledByRule = h.applyDNSRules(r, resp, parsed, fqdn)
	}

	if !handledByRule {
		switch q.Qtype {
		case dns.TypeANY:
			// RFC 8482: prevent DNS amplification via ANY queries.
			resp.Answer = append(resp.Answer, &dns.HINFO{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHINFO, Class: dns.ClassINET, Ttl: 60},
				Cpu: "RFC8482",
				Os:  "",
			})
		case dns.TypeSOA:
			resp.Answer = append(resp.Answer, buildSOA(fqdn))
		case dns.TypeNS:
			if parsed.IsZoneApex {
				resp.Answer = append(resp.Answer,
					&dns.NS{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300}, Ns: "ns1." + fqdn},
					&dns.NS{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300}, Ns: "ns2." + fqdn},
				)
			} else {
				resp.Ns = append(resp.Ns, buildSOA(fqdn))
			}
		case dns.TypeCAA:
			if parsed.IsZoneApex && len(h.caaRecords) > 0 {
				for _, rec := range h.caaRecords {
					resp.Answer = append(resp.Answer, &dns.CAA{
						Hdr:   dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300},
						Flag:  rec.Flag,
						Tag:   rec.Tag,
						Value: rec.Value,
					})
				}
			} else {
				// Return NODATA on subdomains so RFC 8659 tree-climbing evaluates the zone apex CAA policy.
				resp.Ns = append(resp.Ns, buildSOA(fqdn))
			}
		case dns.TypeTXT:
			if parsed.IsACMEChallenge {
				ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
				vals, err := h.store.GetACMETXTs(ctx, q.Name)
				cancel()
				if err == nil && len(vals) > 0 {
					for _, v := range vals {
						resp.Answer = append(resp.Answer, &dns.TXT{
							Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 5},
							Txt: []string{v},
						})
					}
				} else {
					resp.Ns = append(resp.Ns, buildSOA(fqdn))
				}
			} else if parsed.IsZoneApex {
				// Declare that the capture zone apex never sends email.
				resp.Answer = append(resp.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
					Txt: []string{"v=spf1 -all"},
				})
			} else if parsed.IsZoneDMARC {
				// Reject unauthenticated mail for both the capture zone apex and subdomains by default.
				resp.Answer = append(resp.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
					Txt: []string{"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;"},
				})
			} else if parsed.InboxID != "" && !protocol.HasReservedACMELabel(q.Name) {
				resp.Answer = append(resp.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 5},
					Txt: []string{"ok"},
				})
			} else {
				resp.Ns = append(resp.Ns, buildSOA(fqdn))
			}
		case dns.TypeA:
			ttl := uint32(5)
			if parsed.IsNSRecord || parsed.IsZoneApex {
				ttl = 60
			}
			for _, ip := range v4s {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
					A:   ip,
				})
			}
			if len(resp.Answer) == 0 {
				resp.Ns = append(resp.Ns, buildSOA(fqdn))
			}
		case dns.TypeAAAA:
			ttl := uint32(5)
			if parsed.IsNSRecord || parsed.IsZoneApex {
				ttl = 60
			}
			for _, ip := range v6s {
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
					AAAA: ip,
				})
			}
			if len(resp.Answer) == 0 {
				resp.Ns = append(resp.Ns, buildSOA(fqdn))
			}
		case dns.TypeMX:
			if parsed.IsZoneApex {
				// RFC 7505 null MX: the capture zone apex does not accept mail.
				resp.Answer = append(resp.Answer, &dns.MX{
					Hdr:        dns.RR_Header{Name: q.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 300},
					Preference: 0,
					Mx:         ".",
				})
			} else if parsed.InboxID != "" {
				resp.Answer = append(resp.Answer, &dns.MX{
					Hdr:        dns.RR_Header{Name: q.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 30},
					Preference: 10,
					Mx:         fqdn,
				})
			} else {
				resp.Ns = append(resp.Ns, buildSOA(fqdn))
			}
		default:
			resp.Ns = append(resp.Ns, buildSOA(fqdn))
		}
	}

	// Enforce RFC 1035 / RFC 6891 UDP response size limits (TC bit) so non-EDNS resolvers retry over TCP.
	if _, isTCP := w.RemoteAddr().(*net.TCPAddr); !isTCP {
		maxSize := 512
		if opt := r.IsEdns0(); opt != nil {
			if udpSize := int(opt.UDPSize()); udpSize > maxSize {
				maxSize = udpSize
			}
		}
		if maxSize > 1232 {
			maxSize = 1232
		}
		truncateUDPResponse(resp, maxSize)
	}

	_ = w.WriteMsg(resp)

	if parsed.InboxID != "" && !parsed.IsACMEChallenge {
		transport := "udp"
		if _, isTCP := w.RemoteAddr().(*net.TCPAddr); isTCP {
			transport = "tcp"
		}
		ev := dnsEvent{
			inboxID:     parsed.InboxID,
			label:       parsed.Label,
			remoteIP:    remoteIP,
			qname:       strings.TrimSuffix(q.Name, "."),
			qtype:       dns.TypeToString[q.Qtype],
			rcode:       dns.RcodeToString[resp.Rcode],
			transport:   transport,
			ecs:         extractECS(r),
			matchedRule: matchedRule,
			rawQuery:    r.String(),
			now:         time.Now().UTC(),
		}
		select {
		case h.events <- ev:
		default:
			h.logger.Warn("dns capture queue full, dropping event", "inbox_id", parsed.InboxID)
		}
	}
}

func (h *dnsHandler) applyDNSRules(r, resp *dns.Msg, parsed protocol.ParsedDNSAddress, zoneFQDN string) (ruleID string, handled bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	rules, err := h.store.ListDNSRules(ctx, parsed.InboxID)
	cancel()
	if err != nil || len(rules) == 0 {
		return "", false
	}

	q := r.Question[0]
	qTypeStr := dns.TypeToString[q.Qtype]
	v4s, v6s := h.getIPs()
	hasV4 := len(v4s) > 0
	hasV6 := len(v6s) > 0
	suppressOppositeAddrFamily := false

	for _, rule := range rules {
		if rule.Match.Label != "" && !strings.EqualFold(rule.Match.Label, parsed.Label) {
			continue
		}
		if rule.Match.LabelSuffix != "" && !matchesDNSLabelSuffix(parsed.Label, rule.Match.LabelSuffix) {
			continue
		}
		if len(rule.Steps) == 0 {
			continue
		}

		// Track whether an active static rule overrides the opposite IP address family (A vs AAAA)
		// so configuring an AAAA-only rule produces true IPv6-only resolution (NODATA on A).
		if rule.MaxHits == 0 && rule.Match.HitNumber == 0 {
			if q.Qtype == dns.TypeA && ruleHasRecordType(rule, "AAAA") && !ruleHasRecordType(rule, "A") && (!ruleHasRecordType(rule, "DEFAULT") || !hasV4) {
				suppressOppositeAddrFamily = true
			}
			if q.Qtype == dns.TypeAAAA && ruleHasRecordType(rule, "A") && !ruleHasRecordType(rule, "AAAA") && (!ruleHasRecordType(rule, "DEFAULT") || !hasV6) {
				suppressOppositeAddrFamily = true
			}
		}

		if rule.Match.QType != "" && !strings.EqualFold(rule.Match.QType, qTypeStr) {
			continue
		}
		if !ruleCanAnswerQType(rule, qTypeStr, hasV4, hasV6) {
			continue
		}

		stepIdx := 0
		if rule.Match.HitNumber > 0 || rule.MaxHits > 0 || len(rule.Steps) > 1 {
			hCtx, hCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			counterFamily := ""
			// Key hit counters per address family only for dual-stack DEFAULT/A+AAAA rules so
			// rule-wide contracts (e.g. CNAME max_hits: 1) remain unchanged while dual-stack rebinding stays isolated.
			if (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) && ruleUsesPerFamilyCounter(rule) {
				counterFamily = qTypeStr
			}
			hitNum, hitErr := h.store.IncrementDNSRuleHit(hCtx, parsed.InboxID, store.DNSRuleHitKey(rule.ID, counterFamily))
			hCancel()
			if hitErr != nil {
				continue
			}
			if rule.Match.HitNumber > 0 && hitNum != rule.Match.HitNumber {
				continue
			}
			if rule.MaxHits > 0 && hitNum > rule.MaxHits {
				continue
			}
			stepIdx = (hitNum - 1) % len(rule.Steps)
		}

		step := rule.Steps[stepIdx]
		if len(step) == 0 {
			continue
		}

		ttl := uint32(rule.TTLSeconds)
		if ttl == 0 {
			ttl = 5
		}

		switch step[0].Type {
		case "NXDOMAIN":
			resp.SetRcode(r, dns.RcodeNameError)
			resp.Ns = append(resp.Ns, buildSOA(zoneFQDN))
			return rule.ID, true
		case "NODATA":
			resp.Ns = append(resp.Ns, buildSOA(zoneFQDN))
			return rule.ID, true
		case "DEFAULT":
			switch q.Qtype {
			case dns.TypeA:
				for _, ip := range v4s {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
						A:   ip,
					})
				}
			case dns.TypeAAAA:
				for _, ip := range v6s {
					resp.Answer = append(resp.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
						AAAA: ip,
					})
				}
			}
			if len(resp.Answer) == 0 {
				resp.Ns = append(resp.Ns, buildSOA(zoneFQDN))
			}
			return rule.ID, true
		case "CNAME":
			resp.Answer = append(resp.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
				Target: dns.Fqdn(step[0].Value),
			})
			return rule.ID, true
		}

		for _, rec := range step {
			if rec.Type != qTypeStr {
				continue
			}
			switch rec.Type {
			case "A":
				if ip := net.ParseIP(rec.Value).To4(); ip != nil {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
						A:   ip,
					})
				}
			case "AAAA":
				if ip := net.ParseIP(rec.Value).To16(); ip != nil {
					resp.Answer = append(resp.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
						AAAA: ip,
					})
				}
			case "TXT":
				resp.Answer = append(resp.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
					Txt: splitTXTChunks(rec.Value),
				})
			case "MX":
				pref := rec.Priority
				if pref < 0 || pref > 65535 {
					pref = 10
				}
				resp.Answer = append(resp.Answer, &dns.MX{
					Hdr:        dns.RR_Header{Name: q.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: ttl},
					Preference: uint16(pref),
					Mx:         dns.Fqdn(rec.Value),
				})
			case "CAA":
				if flag, tag, val, err := policy.ParseCAARecordValue(rec.Value); err == nil {
					resp.Answer = append(resp.Answer, &dns.CAA{
						Hdr:   dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: ttl},
						Flag:  flag,
						Tag:   tag,
						Value: val,
					})
				}
			}
		}
		if len(resp.Answer) == 0 {
			resp.Ns = append(resp.Ns, buildSOA(zoneFQDN))
		}
		return rule.ID, true
	}

	if suppressOppositeAddrFamily {
		resp.Ns = append(resp.Ns, buildSOA(zoneFQDN))
		return "", true
	}
	return "", false
}

func ruleUsesPerFamilyCounter(rule policy.NormalizedDNSRule) bool {
	if rule.Match.QType != "" {
		return false
	}
	return ruleHasRecordType(rule, "DEFAULT") || (ruleHasRecordType(rule, "A") && ruleHasRecordType(rule, "AAAA"))
}

func ruleHasRecordType(rule policy.NormalizedDNSRule, recordType string) bool {
	for _, step := range rule.Steps {
		for _, rec := range step {
			if rec.Type == recordType {
				return true
			}
		}
	}
	return false
}

func ruleCanAnswerQType(rule policy.NormalizedDNSRule, qtype string, hasV4, hasV6 bool) bool {
	for _, step := range rule.Steps {
		for _, rec := range step {
			if rec.Type == qtype || rec.Type == "CNAME" || rec.Type == "NXDOMAIN" || rec.Type == "NODATA" {
				return true
			}
			if rec.Type == "DEFAULT" && ((qtype == "A" && hasV4) || (qtype == "AAAA" && hasV6)) {
				return true
			}
		}
	}
	return false
}

func splitTXTChunks(s string) []string {
	if len(s) <= 255 {
		return []string{s}
	}
	chunks := make([]string, 0, (len(s)+254)/255)
	for len(s) > 255 {
		chunks = append(chunks, s[:255])
		s = s[255:]
	}
	if len(s) > 0 {
		chunks = append(chunks, s)
	}
	return chunks
}

func truncateUDPResponse(resp *dns.Msg, maxSize int) {
	resp.Compress = true
	resp.Truncate(maxSize)
	for {
		packed, err := resp.Pack()
		if err != nil || len(packed) <= maxSize {
			return
		}
		resp.Truncated = true
		switch {
		case len(resp.Extra) > 0:
			resp.Extra = resp.Extra[:len(resp.Extra)-1]
		case len(resp.Ns) > 0:
			resp.Ns = resp.Ns[:len(resp.Ns)-1]
		case len(resp.Answer) > 0:
			resp.Answer = resp.Answer[:len(resp.Answer)-1]
		default:
			return
		}
	}
}

func (h *dnsHandler) eventWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-h.events:
			h.persistDNSEvent(ctx, ev)
		}
	}
}

func (h *dnsHandler) persistDNSEvent(ctx context.Context, ev dnsEvent) {
	cCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	meta, err := h.store.GetInbox(cCtx, ev.inboxID)
	if err != nil {
		return
	}

	probeNote := ""
	if ev.label != "" {
		if p, found, err := h.store.GetProbe(cCtx, ev.inboxID, ev.label); err == nil && found {
			probeNote = p.Note
		}
	}

	intID, err := protocol.GenerateInteractionID(ev.now)
	if err != nil {
		intID = fmt.Sprintf("int_%d", ev.now.UnixNano())
	}

	summary := store.InteractionSummary{
		Seq:                 0,
		ID:                  intID,
		InboxID:             ev.inboxID,
		ReceivedAt:          ev.now,
		MsSinceInboxCreated: max(0, ev.now.Sub(meta.CreatedAt).Milliseconds()),
		Protocol:            "dns",
		Label:               ev.label,
		ProbeNote:           probeNote,
		Source:              h.enricher.Source(ev.remoteIP),
		DNS: &store.DNSSummary{
			QName:            ev.qname,
			QType:            ev.qtype,
			RCode:            ev.rcode,
			Transport:        ev.transport,
			EDNSClientSubnet: ev.ecs,
			MatchedRule:      ev.matchedRule,
		},
	}
	blob := store.InteractionBlob{
		Summary:     summary,
		RawDNSQuery: ev.rawQuery,
	}

	seq, err := h.store.AppendInteraction(cCtx, ev.inboxID, summary, blob, h.pol.MaxInteractionsPerInbox)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		h.logger.Warn("failed to persist dns interaction", "inbox_id", ev.inboxID, "err", err)
		return
	}
	if err == nil {
		h.logger.Info("audit_event",
			"audit", true,
			"event_type", "audit.capture_dns",
			"inbox_id", ev.inboxID,
			"interaction_id", intID,
			"seq", seq,
			"protocol", "dns",
			"label", ev.label,
			"probe_note", probeNote,
			"source_ip", summary.Source.IP,
			"source_cloud", summary.Source.Cloud,
			"qname", ev.qname,
			"qtype", ev.qtype,
			"rcode", ev.rcode,
			"transport", ev.transport,
			"edns_client_subnet", ev.ecs,
			"matched_rule", ev.matchedRule,
			"raw_dns_query", ev.rawQuery,
		)
	}
}

func buildSOA(zoneFQDN string) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: zoneFQDN, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:      "ns1." + zoneFQDN,
		Mbox:    "hostmaster." + zoneFQDN,
		Serial:  uint32(time.Now().UTC().Unix()),
		Refresh: 300,
		Retry:   60,
		Expire:  86400,
		Minttl:  5,
	}
}

func extractECS(msg *dns.Msg) string {
	opt := msg.IsEdns0()
	if opt == nil {
		return ""
	}
	for _, o := range opt.Option {
		if sub, ok := o.(*dns.EDNS0_SUBNET); ok && sub.Address != nil {
			return fmt.Sprintf("%s/%d", sub.Address.String(), sub.SourceNetmask)
		}
	}
	return ""
}

func dnsRRLBucket(rawIP string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String()
	}
	return netip.PrefixFrom(addr, 48).Masked().String()
}

func parseIPList(raw []string) []net.IP {
	var out []net.IP
	for _, s := range raw {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

func matchesDNSLabelSuffix(label, suffix string) bool {
	lbl := strings.ToLower(strings.TrimSuffix(label, "."))
	suf := strings.ToLower(strings.Trim(suffix, "."))
	if lbl == "" || suf == "" {
		return false
	}
	return lbl == suf || strings.HasSuffix(lbl, "."+suf)
}
