// Command drawbridge-api runs the Drawbridge HTTP API.
//
// Configuration comes from environment variables, so the same binary runs
// unchanged on a laptop, in CI and in a cluster:
//
//	DRAWBRIDGE_DATABASE_URL   Postgres connection string (required); beyond
//	                          loopback it must use sslmode=verify-full and a
//	                          client certificate (sslcert, sslkey), no password
//	DRAWBRIDGE_SVID_CERT      this server's X.509-SVID, then intermediates (required)
//	DRAWBRIDGE_SVID_KEY       its private key (required)
//	DRAWBRIDGE_SVID_BUNDLE    the trust domain's CA certificates (required)
//	DRAWBRIDGE_TRUST_DOMAIN   callers must have an identity in this trust domain (required)
//	DRAWBRIDGE_IDENTITIES     the identities file, policy/identities.json (required)
//	DRAWBRIDGE_ADDR           listen address (default 127.0.0.1:8443)
//	DRAWBRIDGE_MAX_BODY_MB    largest accepted scan upload in MiB (default 64)
//	DRAWBRIDGE_MAX_RISK       the gate fails on any finding scored above this (default 80)
//	DRAWBRIDGE_MAX_SCAN_AGE   the deploy gate refuses scans older than this (default 168h)
//
// The API speaks only mutually authenticated TLS. The three SVID files are
// written by spiffe-helper in a cluster and by scripts/dev-pki.sh elsewhere,
// and are reloaded when they change. There is no token and no plain-HTTP
// mode to fall back to.
//
// "drawbridge-api migrate" applies the schema and exits. It signs in as the
// schema's owner; the server's own role reads and writes rows and may not
// migrate, so the server waits until the schema it was built for is there.
//
// "drawbridge-api healthcheck" asks a running server on this host whether it
// is alive and exits 0 or 1, authenticating with the server's own identity.
// The container image has no shell or curl, so its HEALTHCHECK and the
// readiness probe run the binary itself.
package main

import (
	"context"
	"database/sql"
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
	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if err := healthcheckFromEnv(3 * time.Second); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
		return
	}

	// JSON logs go to stdout; the platform collects them from there.
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		if err := migrate(log); err != nil {
			log.Error("migrate failed", "error", err)
			os.Exit(1)
		}
		return
	}
	if err := run(log); err != nil {
		log.Error("fatal", "error", err)
		os.Exit(1)
	}
}

// run holds the real program so that every failure is returned as an error
// and deferred cleanup always executes. (os.Exit skips deferred calls.)
func run(log *slog.Logger) error {
	// A token left in the environment is a sign of a deployment that has
	// not been migrated, and of a secret still lying around. Saying so beats
	// ignoring it, which would look as if it still worked.
	if os.Getenv("DRAWBRIDGE_API_TOKEN") != "" {
		return errors.New("DRAWBRIDGE_API_TOKEN is set, but the API no longer accepts tokens: callers use mutual TLS; unset it")
	}
	dsn := os.Getenv("DRAWBRIDGE_DATABASE_URL")
	if dsn == "" {
		return errors.New("DRAWBRIDGE_DATABASE_URL is not set")
	}
	// Loopback by default: reaching the API from another machine has to be
	// a deliberate choice, not an accident.
	addr := envOr("DRAWBRIDGE_ADDR", "127.0.0.1:8443")
	maxBodyMB, err := strconv.ParseInt(envOr("DRAWBRIDGE_MAX_BODY_MB", "64"), 10, 64)
	if err != nil || maxBodyMB < 1 {
		return errors.New("DRAWBRIDGE_MAX_BODY_MB must be a positive integer")
	}
	pol, err := gatePolicy()
	if err != nil {
		return err
	}
	id, err := identityFromEnv()
	if err != nil {
		return err
	}
	ids, err := identities(os.Getenv("DRAWBRIDGE_IDENTITIES"))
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
	pending := func(ctx context.Context) ([]string, error) { return store.Pending(ctx, st.DB()) }
	if err := waitForSchema(ctx, pending, log, 5*time.Second); err != nil {
		return err
	}

	id.Watch(ctx, reloadEvery, log)

	reg := metrics.NewRegistry()
	registerProcessMetrics(reg, st.DB(), id)

	srv, err := api.New(st, api.Config{
		Peers:        id,
		Identities:   ids,
		MaxBodyBytes: maxBodyMB << 20,
		Logger:       log,
		Policy:       pol,
		Metrics:      reg,
	})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:      addr,
		Handler:   srv.Handler(),
		TLSConfig: id.ServerConfig(),
		// Failed handshakes (no certificate, wrong CA, expired) are logged
		// by the standard library; send them to the JSON log.
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		// Timeouts bound how long one client can hold a connection. With
		// none, a client that sends its request one byte at a time
		// (a "slowloris") can tie up the server indefinitely.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      api.RequestTimeout, // the handlers' own deadline, too

		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
	}

	// Serve in a goroutine so this function can wait for either a shutdown
	// signal or a server failure, whichever comes first.
	serveErr := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", addr, "id", id.ID(), "identities", len(ids))
		// The certificate comes from TLSConfig, so no file names here.
		serveErr <- httpSrv.ListenAndServeTLS("", "")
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

// migrate applies every migration this binary carries, then returns. In a
// cluster it runs as a Job with its own identity, which Postgres maps to
// the schema's owner; nothing else signs in as that role.
func migrate(log *slog.Logger) error {
	dsn := os.Getenv("DRAWBRIDGE_DATABASE_URL")
	if dsn == "" {
		return errors.New("DRAWBRIDGE_DATABASE_URL is not set")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	todo, err := store.Pending(ctx, st.DB())
	if err != nil {
		return err
	}
	if err := store.Migrate(ctx, st.DB()); err != nil {
		return err
	}
	log.Info("schema is current", "applied", todo)
	return nil
}

// waitForSchema returns once the database has every migration this binary
// carries. The server's role may not migrate, and on an older schema it
// would fail request by request instead; until then it does not listen, so
// its readiness probe fails, and it says in the log what it waits for.
func waitForSchema(ctx context.Context, pending func(context.Context) ([]string, error), log *slog.Logger, every time.Duration) error {
	for {
		names, err := pending(ctx)
		switch {
		case err == nil && len(names) == 0:
			return nil
		case err != nil:
			log.Warn("cannot read the schema version", "error", err)
		default:
			log.Info("waiting for migrations: run drawbridge-api migrate", "pending", names)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}

// registerProcessMetrics adds what is kept outside the API package: the
// database pool, which shows whether requests are queueing for a
// connection, and when this process's certificate expires, which shows
// rotation has stopped long before callers start being refused.
func registerProcessMetrics(reg *metrics.Registry, db *sql.DB, id *mtls.Source) {
	reg.GaugeFunc("drawbridge_db_connections_open", "Open database connections, idle or in use.",
		func() float64 { return float64(db.Stats().OpenConnections) })
	reg.GaugeFunc("drawbridge_db_connections_in_use", "Database connections in use.",
		func() float64 { return float64(db.Stats().InUse) })
	reg.GaugeFunc("drawbridge_db_connections_max", "The pool's limit on open connections.",
		func() float64 { return float64(db.Stats().MaxOpenConnections) })
	reg.CounterFunc("drawbridge_db_waits_total", "Times a request waited for a free database connection.",
		func() float64 { return float64(db.Stats().WaitCount) })
	reg.CounterFunc("drawbridge_db_wait_seconds_total", "Total time requests waited for a free database connection.",
		func() float64 { return db.Stats().WaitDuration.Seconds() })
	metrics.RegisterProcess(reg, id.Certificate)
}

// reloadEvery is how often the SVID files are checked for a new
// certificate. SPIRE renews at half the lifetime (30 minutes for the
// default hour, one minute in the rotation test), so a few seconds is ample.
const reloadEvery = 5 * time.Second

// identityFromEnv loads this server's SVID and the trust domain its
// callers must belong to.
func identityFromEnv() (*mtls.Source, error) {
	files, err := mtls.FilesFromEnv()
	if err != nil {
		return nil, err
	}
	td := os.Getenv("DRAWBRIDGE_TRUST_DOMAIN")
	if td == "" {
		return nil, errors.New("DRAWBRIDGE_TRUST_DOMAIN is not set")
	}
	return mtls.NewSource(files, td)
}

// identities loads the reviewed identities file. It is read once: changing
// who may do what is a reviewed change and a restart, not a file edit on a
// running server.
func identities(path string) (api.Identities, error) {
	if path == "" {
		return nil, errors.New("DRAWBRIDGE_IDENTITIES is not set")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return api.LoadIdentities(f)
}

func healthcheckFromEnv(timeout time.Duration) error {
	id, err := identityFromEnv()
	if err != nil {
		return err
	}
	return healthcheck(envOr("DRAWBRIDGE_ADDR", "127.0.0.1:8443"), id, timeout)
}

// healthcheck calls /healthz on the server this host runs at addr (the
// DRAWBRIDGE_ADDR value), over mutual TLS with the server's own identity:
// it expects the server to present that same identity under its own DNS
// name. A server bound to every interface ("0.0.0.0:8443" or ":8443") is
// reached on loopback. It checks liveness, not readiness: a container
// restarted because the database is down would still have no database.
func healthcheck(addr string, id *mtls.Source, timeout time.Duration) error {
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
	names := id.Certificate().DNSNames
	if len(names) == 0 {
		return errors.New("this server's certificate has no DNS name to check it by")
	}
	client := id.HTTPClient(names[0], id.ID(), timeout)
	resp, err := client.Get("https://" + net.JoinHostPort(host, port) + "/healthz")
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
