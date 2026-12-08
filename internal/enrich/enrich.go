package enrich

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/oschwald/maxminddb-golang"

	"github.com/casco-hq/callhome/internal/store"
)

type cloudRange struct {
	prefix netip.Prefix
	label  string
}

// Built-in well-known DNS resolver / CDN / special ranges so enrichment adds signal even without an MMDB file.
var builtinRanges = []cloudRange{
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("10.0.0.0/8"), "private:rfc1918"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private:rfc1918"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private:rfc1918"},
	{netip.MustParsePrefix("1.1.1.0/24"), "cloudflare:dns"},
	{netip.MustParsePrefix("1.0.0.0/24"), "cloudflare:dns"},
	{netip.MustParsePrefix("8.8.8.0/24"), "google:dns"},
	{netip.MustParsePrefix("8.8.4.0/24"), "google:dns"},
	{netip.MustParsePrefix("173.245.48.0/20"), "cloudflare"},
	{netip.MustParsePrefix("103.21.244.0/22"), "cloudflare"},
	{netip.MustParsePrefix("103.22.200.0/22"), "cloudflare"},
	{netip.MustParsePrefix("103.31.4.0/22"), "cloudflare"},
	{netip.MustParsePrefix("141.101.64.0/18"), "cloudflare"},
	{netip.MustParsePrefix("108.162.192.0/18"), "cloudflare"},
	{netip.MustParsePrefix("190.93.240.0/20"), "cloudflare"},
	{netip.MustParsePrefix("188.114.96.0/20"), "cloudflare"},
	{netip.MustParsePrefix("197.234.240.0/22"), "cloudflare"},
	{netip.MustParsePrefix("198.41.128.0/17"), "cloudflare"},
	{netip.MustParsePrefix("162.158.0.0/15"), "cloudflare"},
	{netip.MustParsePrefix("104.16.0.0/13"), "cloudflare"},
	{netip.MustParsePrefix("104.24.0.0/14"), "cloudflare"},
	{netip.MustParsePrefix("172.64.0.0/13"), "cloudflare"},
	{netip.MustParsePrefix("131.0.72.0/22"), "cloudflare"},
}

type asnRecord struct {
	Number uint   `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"`
}

// Enricher annotates source IPs with ASN/organization/cloud tags and classifies HTTP noise.
type Enricher struct {
	asnDB *maxminddb.Reader
}

func New(mmdbPath string) (*Enricher, error) {
	if strings.TrimSpace(mmdbPath) == "" {
		return &Enricher{}, nil
	}
	db, err := maxminddb.Open(mmdbPath)
	if err != nil {
		return nil, fmt.Errorf("open geoip asn mmdb: %w", err)
	}
	return &Enricher{asnDB: db}, nil
}

func (e *Enricher) Close() error {
	if e != nil && e.asnDB != nil {
		return e.asnDB.Close()
	}
	return nil
}

func (e *Enricher) Source(rawIP string) store.SourceInfo {
	info := store.SourceInfo{IP: strings.TrimSpace(rawIP)}
	addr, err := netip.ParseAddr(info.IP)
	if err != nil {
		return info
	}
	addr = addr.Unmap()
	info.IP = addr.String()

	for _, cr := range builtinRanges {
		if cr.prefix.Contains(addr) {
			info.Cloud = cr.label
			break
		}
	}

	if e != nil && e.asnDB != nil {
		var rec asnRecord
		if err := e.asnDB.Lookup(net.IP(addr.AsSlice()), &rec); err == nil && rec.Number > 0 {
			info.ASN = fmt.Sprintf("AS%d", rec.Number)
			info.Org = rec.Org
			if info.Cloud == "" {
				info.Cloud = inferCloudFromOrg(rec.Org)
			}
		}
	}
	return info
}

func inferCloudFromOrg(org string) string {
	lower := strings.ToLower(org)
	switch {
	case strings.Contains(lower, "amazon"):
		return "aws"
	case strings.Contains(lower, "google"):
		return "gcp"
	case strings.Contains(lower, "microsoft"):
		return "azure"
	case strings.Contains(lower, "cloudflare"):
		return "cloudflare"
	case strings.Contains(lower, "fastly"):
		return "fastly"
	case strings.Contains(lower, "digitalocean"):
		return "digitalocean"
	default:
		return ""
	}
}

var scannerUATokens = []string{
	"censys",
	"shodan",
	"zgrab",
	"masscan",
	"internetmeasurement",
	"palo alto",
	"expanse",
	"leakix",
	"binaryedge",
	"onyphe",
}

var noisyPaths = map[string]string{
	"/favicon.ico":                "browser_favicon",
	"/robots.txt":                 "crawler_robots",
	"/sitemap.xml":                "crawler_sitemap",
	"/apple-touch-icon.png":       "browser_favicon",
	"/.well-known/traffic-advice": "browser_prefetch",
}

// ClassifyHTTPNoise flags common automated scanner/browser noise while preserving auditability.
func ClassifyHTTPNoise(path, userAgent string) []string {
	var flags []string
	lowerPath := strings.ToLower(strings.TrimSpace(path))
	if flag, ok := noisyPaths[lowerPath]; ok {
		flags = append(flags, flag)
	}
	lowerUA := strings.ToLower(userAgent)
	for _, tok := range scannerUATokens {
		if strings.Contains(lowerUA, tok) {
			flags = append(flags, "internet_scanner")
			break
		}
	}
	return flags
}
