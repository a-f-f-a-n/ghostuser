package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/ghostuser/control-plane/internal/canary"
	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/orchestrator"
	"github.com/ghostuser/control-plane/internal/sse"
	"github.com/ghostuser/control-plane/internal/telemetry"
	"github.com/ghostuser/control-plane/internal/web"
)

func runServe() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg := config.Load()
	shutdownOTel, err := telemetry.InitOTel(ctx, "ghostuser-control-plane", cfg.OTLPEndpoint)
	if err != nil {
		log.Printf("otel init warning (continuing without OTLP exporter): %v", err)
	}
	if shutdownOTel != nil {
		defer func() {
			shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shCancel()
			_ = shutdownOTel(shCtx)
		}()
	}

	var store db.Store
	if cfg.DatabaseURL != "" {
		pg, err := db.OpenPostgres(ctx, cfg.DatabaseURL)
		if err != nil {
			log.Fatalf("postgres init failed: %v", err)
		}
		store = pg
		log.Printf("connected to PostgreSQL 17 store")
	} else {
		store = db.NewMemoryStore()
		log.Printf("using in-memory store (DATABASE_URL unset)")
	}
	defer store.Close()

	if reaped, err := store.ReapStaleRuns(ctx, cfg.StaleRunReapAfter, "interrupted by control-plane restart"); err != nil {
		log.Printf("warning: failed to reap stale running runs on startup: %v", err)
	} else if reaped > 0 {
		log.Printf("reaped %d stale running run(s) left over from prior shutdown", reaped)
	}

	_ = os.MkdirAll(cfg.ArtifactsDir, 0o755)
	metrics := telemetry.NewMetrics()
	broker := sse.NewBroker()
	orch := orchestrator.New(cfg, store, metrics, broker)
	sched := canary.NewScheduler(cfg, orch, metrics, broker)

	var wg sync.WaitGroup
	if cfg.CanaryEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sched.Start(ctx)
		}()
		log.Printf("embedded canary scheduler enabled (interval=%s, threshold=%d)", cfg.CanaryInterval, cfg.CanaryFailureThreshold)
	}

	srv := web.NewServer(cfg, store, orch, sched, metrics, broker)
	srv.SetBaseContext(ctx)
	// Do NOT set WriteTimeout because /events SSE streams must stay open indefinitely.
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		broker.Close()
		shCtx, shCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shCancel()
		if err := httpSrv.Shutdown(shCtx); err != nil {
			log.Printf("http server shutdown warning: %v", err)
		}
		wg.Wait()
	}()

	log.Printf("ghostuser control plane listening on %s", cfg.ListenAddr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		cancel()
		<-shutdownDone
		log.Fatalf("http server error: %v", err)
	}
	<-shutdownDone
}
