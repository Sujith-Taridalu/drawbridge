// Command drawbridge-api runs the Drawbridge HTTP API.
//
// Configuration comes from environment variables, so the same binary runs
// unchanged on a laptop, in CI and in a cluster:
//
//	DRAWBRIDGE_DATABASE_URL   Postgres connection string (required)
//	DRAWBRIDGE_API_TOKEN      bearer token, at least 32 characters (required)
//	DRAWBRIDGE_ADDR           listen address (default 127.0.0.1:8080)
//	DRAWBRIDGE_MAX_BODY_MB    largest accepted scan upload in MiB (default 64)
//	DRAWBRIDGE_MAX_RISK       the gate fails on any finding scored above this (default 80)
//	DRAWBRIDGE_MAX_SCAN_AGE   the deploy gate refuses scans older than this (default 168h)
//
// "drawbridge-api healthcheck" asks a running server on this host whether it
// is alive and exits 0 or 1. The container image has no shell or curl, so
// its HEALTHCHECK runs the binary itself.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/api"
	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if err := healthcheck(envOr("DRAWBRIDGE_ADDR", "127.0.0.1:8080"), 3*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
		return
	}

	// JSON logs go to stdout; the platform collects them from there.
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "error", err)
		os.Exit(1)
	}
}

// run holds the real program so that every failure is returned as an error
// and deferred cleanup always executes. (os.Exit skips deferred calls.)
func run(log *slog.Logger) error {
	dsn := os.Getenv("DRAWBRIDGE_DATABASE_URL")
	if dsn == "" {
		return errors.New("DRAWBRIDGE_DATABASE_URL is not set")
	}
	// Loopback by default: reaching the API from another machine has to be
	// a deliberate choice, not an accident.
	addr := envOr("DRAWBRIDGE_ADDR", "127.0.0.1:8080")
	maxBodyMB, err := strconv.ParseInt(envOr("DRAWBRIDGE_MAX_BODY_MB", "64"), 10, 64)
	if err != nil || maxBodyMB < 1 {
		return errors.New("DRAWBRIDGE_MAX_BODY_MB must be a positive integer")
	}
	pol, err := gatePolicy()
	if err != nil {
		return err
	}

	// This context is cancelled on Ctrl-C or SIGTERM, the signal Kubernetes
	// sends before it stops a pod.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := store.Migrate(ctx, st.DB()); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}

	srv, err := api.New(st, api.Config{
		Token:        os.Getenv("DRAWBRIDGE_API_TOKEN"),
		MaxBodyBytes: maxBodyMB << 20,
		Logger:       log,
		Policy:       pol,
	})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:    addr,
		Handler: srv.Handler(),
		// Timeouts bound how long one client can hold a connection. With
		// none, a client that sends its request one byte at a time
		// (a "slowloris") can tie up the server indefinitely.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	// Serve in a goroutine so this function can wait for either a shutdown
	// signal or a server failure, whichever comes first.
	serveErr := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", addr)
		serveErr <- httpSrv.ListenAndServe()
	}()

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}

	// Graceful shutdown: stop accepting new requests and give the ones in
	// flight a moment to finish, so a deploy does not cut off an upload.
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutdownCtx)
}

// healthcheck calls /healthz on the server this host runs at addr (the
// DRAWBRIDGE_ADDR value). A server bound to every interface ("0.0.0.0:8080"
// or ":8080") is reached on loopback. It checks liveness, not readiness: a
// container restarted because the database is down would still have no
// database.
func healthcheck(addr string, timeout time.Duration) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("DRAWBRIDGE_ADDR %q: %w", addr, err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	client := &http.Client{
		Timeout: timeout,
		// The server never redirects; following one would check something else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("/healthz answered %d", resp.StatusCode)
	}
	return nil
}

// gatePolicy reads the gate's numbers. A value that does not parse stops
// the server: guessing a policy is worse than not starting.
func gatePolicy() (policy.Policy, error) {
	p := policy.Default
	if raw := os.Getenv("DRAWBRIDGE_MAX_RISK"); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return p, errors.New("DRAWBRIDGE_MAX_RISK must be a number")
		}
		p.MaxRisk = v
	}
	if raw := os.Getenv("DRAWBRIDGE_MAX_SCAN_AGE"); raw != "" {
		v, err := time.ParseDuration(raw)
		if err != nil {
			return p, errors.New("DRAWBRIDGE_MAX_SCAN_AGE must be a duration such as 168h")
		}
		p.MaxScanAge = v
	}
	if err := p.Validate(); err != nil {
		return p, fmt.Errorf("gate policy: %w", err)
	}
	return p, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
