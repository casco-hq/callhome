package capture

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/miekg/dns"

	"github.com/casco-hq/callhome/internal/config"
	"github.com/casco-hq/callhome/internal/enrich"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

// Server runs the untrusted capture plane: HTTP, HTTPS (with JA4 + ACME/self-signed TLS),
// authoritative DNS (UDP + TCP), and internal health check HTTP endpoint.
type Server struct {
	cfg      config.Config
	store    *store.ValkeyStore
	enricher *enrich.Enricher
	pol      policy.TierPolicy
	logger   *slog.Logger
	webhook  *WebhookSink
	sinkStop context.CancelFunc

	httpLn   net.Listener
	httpsLn  net.Listener
	dnsUDP   *dns.Server
	dnsTCP   *dns.Server
	healthSv *http.Server

	httpBoundAddr  string
	httpsBoundAddr string
	dnsBoundAddr   string
	wg             sync.WaitGroup
}

func NewServer(cfg config.Config, st *store.ValkeyStore, enr *enrich.Enricher, pol policy.TierPolicy, logger *slog.Logger) *Server {
	return &Server{
		cfg:      cfg,
		store:    st,
		enricher: enr,
		pol:      pol,
		logger:   logger,
	}
}

func (s *Server) HTTPAddr() string  { return s.httpBoundAddr }
func (s *Server) HTTPSAddr() string { return s.httpsBoundAddr }
func (s *Server) DNSAddr() string   { return s.dnsBoundAddr }

// Start binds all listeners and launches background accept loops.
func (s *Server) Start(ctx context.Context) error {
	if s.cfg.WebhookURL != "" {
		sinkCtx, cancel := context.WithCancel(context.Background())
		s.sinkStop = cancel
		s.webhook = NewWebhookSink(s.cfg.WebhookURL, s.cfg.WebhookSecret, s.cfg.WebhookFilter, s.cfg.WebhookTimeout, s.logger)
		s.webhook.Start(sinkCtx)
		s.logger.Info("outbound webhook sink enabled", "filter", s.cfg.WebhookFilter, "signed", s.cfg.WebhookSecret != "")
	}

	// 1. Start authoritative DNS FIRST so ACME DNS-01 challenges can be answered immediately.
	dnsH := newDNSHandler(s.store, s.enricher, s.pol, s.cfg.CaptureDomains, s.cfg.CapturePublicIPs, s.cfg.CapturePublicHost, s.cfg.DNSCAA, s.webhook, s.logger)
	dnsH.startWorkers(ctx)

	if s.cfg.DNSAddr != "" && s.cfg.DNSAddr != "off" {
		udpPC, err := net.ListenPacket("udp", s.cfg.DNSAddr)
		if err != nil {
			return fmt.Errorf("listen dns udp %s: %w", s.cfg.DNSAddr, err)
		}
		s.dnsBoundAddr = udpPC.LocalAddr().String()
		// Bind TCP on the exact same port (important when DNSAddr uses ":0" in tests).
		tcpLn, err := net.Listen("tcp", s.dnsBoundAddr)
		if err != nil {
			_ = udpPC.Close()
			return fmt.Errorf("listen dns tcp %s: %w", s.dnsBoundAddr, err)
		}
		s.dnsUDP = &dns.Server{PacketConn: udpPC, Handler: dnsH}
		s.dnsTCP = &dns.Server{Listener: tcpLn, Handler: dnsH}

		s.wg.Add(2)
		go func() {
			defer s.wg.Done()
			if err := s.dnsUDP.ActivateAndServe(); err != nil && ctx.Err() == nil {
				s.logger.Error("dns udp stopped", "err", err)
			}
		}()
		go func() {
			defer s.wg.Done()
			if err := s.dnsTCP.ActivateAndServe(); err != nil && ctx.Err() == nil {
				s.logger.Error("dns tcp stopped", "err", err)
			}
		}()
		s.logger.Info("dns listener started", "addr", s.dnsBoundAddr, "domains", s.cfg.CaptureDomains)
	}

	httpH := newHTTPHandler(s.store, s.enricher, s.pol, s.cfg.CaptureDomains, s.webhook, s.logger)

	// 2. Plain HTTP listener.
	if s.cfg.HTTPAddr != "" && s.cfg.HTTPAddr != "off" {
		ln, err := net.Listen("tcp", s.cfg.HTTPAddr)
		if err != nil {
			return fmt.Errorf("listen http %s: %w", s.cfg.HTTPAddr, err)
		}
		s.httpLn = ln
		s.httpBoundAddr = ln.Addr().String()
		s.wg.Add(1)
		go s.acceptLoop(ctx, ln, nil, httpH)
		s.logger.Info("http capture listener started", "addr", s.httpBoundAddr)
	}

	// 3. HTTPS listener (acme | selfsigned | off).
	if s.cfg.TLSMode != "off" && s.cfg.HTTPSAddr != "" && s.cfg.HTTPSAddr != "off" {
		tlsCfg, err := s.buildTLSConfig(ctx)
		if err != nil {
			return fmt.Errorf("configure tls (%s): %w", s.cfg.TLSMode, err)
		}
		ln, err := net.Listen("tcp", s.cfg.HTTPSAddr)
		if err != nil {
			return fmt.Errorf("listen https %s: %w", s.cfg.HTTPSAddr, err)
		}
		s.httpsLn = ln
		s.httpsBoundAddr = ln.Addr().String()
		s.wg.Add(1)
		go s.acceptLoop(ctx, ln, tlsCfg, httpH)
		s.logger.Info("https capture listener started", "addr", s.httpsBoundAddr, "tls_mode", s.cfg.TLSMode)
	}

	// 4. Health check listener (used by AWS NLB health checks on TCP 8081).
	if s.cfg.HealthAddr != "" && s.cfg.HealthAddr != "off" {
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		})
		mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
			pCtx, cancel := context.WithTimeout(r.Context(), 1*time.Second)
			defer cancel()
			if err := s.store.Ping(pCtx); err != nil {
				http.Error(w, "valkey unavailable", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
		})
		hLn, err := net.Listen("tcp", s.cfg.HealthAddr)
		if err != nil {
			return fmt.Errorf("listen health %s: %w", s.cfg.HealthAddr, err)
		}
		s.healthSv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := s.healthSv.Serve(hLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("health server stopped", "err", err)
			}
		}()
		s.logger.Info("health listener started", "addr", hLn.Addr().String())
	}

	return nil
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener, tlsCfg *tls.Config, h *httpHandler) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("accept error", "err", err)
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					s.logger.Error("panic in capture connection handler", "panic", fmt.Sprint(rec))
					_ = c.Close()
				}
			}()
			h.serveConn(ctx, c, tlsCfg)
		}(conn)
	}
}

func (s *Server) buildTLSConfig(ctx context.Context) (*tls.Config, error) {
	if s.cfg.TLSMode == "selfsigned" {
		cert, err := generateSelfSignedWildcard(s.cfg.CaptureDomains)
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		}, nil
	}

	// ACME DNS-01 mode backed by Valkey storage + our own authoritative DNS listener.
	cmStorage := store.NewValkeyCertStorage(s.store.Client())
	magicCache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return s.newCertMagicConfig(cmStorage), nil
		},
	})
	cmCfg := certmagic.New(magicCache, *s.newCertMagicConfig(cmStorage))

	certNames := make([]string, 0, len(s.cfg.CaptureDomains)*2)
	for _, d := range s.cfg.CaptureDomains {
		certNames = append(certNames, d, "*."+d)
	}
	// ManageAsync lets the health check come up immediately so NLB forwards DNS-01 queries from Let's Encrypt.
	if err := cmCfg.ManageAsync(ctx, certNames); err != nil {
		return nil, fmt.Errorf("certmagic manage async: %w", err)
	}

	tlsCfg := cmCfg.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12
	// Keep HTTP/1.1 on the raw wire capture listener so header order/casing are preserved verbatim.
	tlsCfg.NextProtos = []string{"http/1.1"}
	return tlsCfg, nil
}

func (s *Server) newCertMagicConfig(cmStorage certmagic.Storage) *certmagic.Config {
	ca := certmagic.LetsEncryptProductionCA
	if s.cfg.ACMEStaging {
		ca = certmagic.LetsEncryptStagingCA
	}
	cmCfg := &certmagic.Config{
		Storage: cmStorage,
	}
	issuer := certmagic.NewACMEIssuer(cmCfg, certmagic.ACMEIssuer{
		CA:                      ca,
		Email:                   s.cfg.ACMEEmail,
		Agreed:                  true,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		DNS01Solver:             &store.SelfHostedDNSSolver{Store: s.store},
	})
	cmCfg.Issuers = []certmagic.Issuer{issuer}
	return cmCfg
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpLn != nil {
		_ = s.httpLn.Close()
	}
	if s.httpsLn != nil {
		_ = s.httpsLn.Close()
	}
	if s.dnsUDP != nil {
		_ = s.dnsUDP.ShutdownContext(ctx)
	}
	if s.dnsTCP != nil {
		_ = s.dnsTCP.ShutdownContext(ctx)
	}
	if s.healthSv != nil {
		_ = s.healthSv.Shutdown(ctx)
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		if s.sinkStop != nil {
			s.sinkStop()
		}
		return ctx.Err()
	}
	if s.webhook != nil {
		err := s.webhook.Shutdown(ctx)
		if s.sinkStop != nil {
			s.sinkStop()
		}
		return err
	}
	return nil
}

func generateSelfSignedWildcard(domains []string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	dnsNames := make([]string, 0, len(domains)*2+1)
	dnsNames = append(dnsNames, "localhost")
	for _, d := range domains {
		dnsNames = append(dnsNames, d, "*."+d)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domains[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
