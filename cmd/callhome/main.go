package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/casco-hq/callhome/internal/api"
	"github.com/casco-hq/callhome/internal/audit"
	"github.com/casco-hq/callhome/internal/capture"
	"github.com/casco-hq/callhome/internal/config"
	"github.com/casco-hq/callhome/internal/enrich"
	"github.com/casco-hq/callhome/internal/policy"
	"github.com/casco-hq/callhome/internal/store"
)

func main() {
	baseHandler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	logger := slog.New(baseHandler)
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: callhome <capture-edge|mcp-server|all>\n")
		os.Exit(2)
	}
	mode := os.Args[1]

	cfg, err := config.Load()
	if err != nil {
		logger.Error("config error", "err", err)
		os.Exit(1)
	}
	logger = slog.New(audit.WrapHandler(baseHandler, cfg.AuditLogMode))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	rdb := store.NewValkeyClient(cfg.ValkeyAddr, cfg.ValkeyPassword, cfg.ValkeyTLS, cfg.ValkeyDB)
	defer func() { _ = rdb.Close() }()
	st := store.NewValkeyStore(rdb)

	pol := policy.AnonymousPolicy()
	if cfg.AllowPrivateDNSAnswers {
		pol.AllowPrivateDNSAnswers = true
	}
	if cfg.AllowDNSRebinding {
		pol.AllowDNSRebinding = true
	}

	switch mode {
	case "capture-edge":
		if err := runCaptureEdge(ctx, cfg, st, pol, logger); err != nil {
			logger.Error("capture-edge failed", "err", err)
			os.Exit(1)
		}
	case "mcp-server":
		if err := runMCPServer(ctx, cfg, st, pol, logger); err != nil {
			logger.Error("mcp-server failed", "err", err)
			os.Exit(1)
		}
	case "all":
		if err := runAll(ctx, cfg, st, pol, logger); err != nil {
			logger.Error("callhome failed", "err", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected capture-edge, mcp-server, or all)\n", mode)
		os.Exit(2)
	}
}

func runCaptureEdge(ctx context.Context, cfg config.Config, st *store.ValkeyStore, pol policy.TierPolicy, logger *slog.Logger) error {
	enr, err := enrich.New(cfg.GeoIPASNPath)
	if err != nil {
		return err
	}
	defer func() { _ = enr.Close() }()

	srv := capture.NewServer(cfg, st, enr, pol, logger)
	if err := srv.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	logger.Info("shutting down capture-edge")
	sCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(sCtx)
}

func runMCPServer(ctx context.Context, cfg config.Config, st *store.ValkeyStore, pol policy.TierPolicy, logger *slog.Logger) error {
	svc := api.NewService(st, pol, cfg.DefaultCaptureDomain, logger)
	bridge := api.NewMCPBridge(svc, logger)
	defer bridge.Close()

	handler := api.NewHTTPHandler(
		svc,
		st,
		bridge,
		cfg.TrustProxyHeaders,
		cfg.TrustedProxyHops,
		logger,
		api.WithHostRouting(cfg.MCPHost, cfg.WebOrigin),
	)
	httpSrv := &http.Server{
		Addr:              cfg.MCPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("mcp-server started", "addr", cfg.MCPAddr, "default_capture_domain", cfg.DefaultCaptureDomain)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down mcp-server")
		sCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(sCtx)
	}
}

func runAll(ctx context.Context, cfg config.Config, st *store.ValkeyStore, pol policy.TierPolicy, logger *slog.Logger) error {
	enr, err := enrich.New(cfg.GeoIPASNPath)
	if err != nil {
		return err
	}
	defer func() { _ = enr.Close() }()

	capSrv := capture.NewServer(cfg, st, enr, pol, logger)
	if err := capSrv.Start(ctx); err != nil {
		return err
	}
	defer func() {
		sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = capSrv.Shutdown(sCtx)
	}()
	return runMCPServer(ctx, cfg, st, pol, logger)
}
