// Command drawbridge-webhook is the deploy gate's Kubernetes validating
// admission webhook. For every pod it is sent, it refuses images referenced
// by tag and asks the Drawbridge API for a verdict on each image digest.
// Image signatures are checked separately, by sigstore policy-controller.
//
// Configuration comes from the environment:
//
//	DRAWBRIDGE_API_URL         the API, e.g. https://drawbridge-api.drawbridge-system.svc:8443 (required)
//	DRAWBRIDGE_API_ID          the SPIFFE ID the API must present (required)
//	DRAWBRIDGE_SVID_CERT       the webhook's own X.509-SVID, for calling the API (required)
//	DRAWBRIDGE_SVID_KEY        its private key (required)
//	DRAWBRIDGE_SVID_BUNDLE     the trust domain's CA certificates (required)
//	DRAWBRIDGE_TRUST_DOMAIN    the trust domain the API is in (required)
//	DRAWBRIDGE_WEBHOOK_MODE    enforce or audit (required: there is no safe default to guess)
//	DRAWBRIDGE_WEBHOOK_ADDR    listen address (default :8443)
//	DRAWBRIDGE_TLS_CERT        serving certificate, for the kube-apiserver (default /tls/tls.crt)
//	DRAWBRIDGE_TLS_KEY         its private key (default /tls/tls.key)
//	DRAWBRIDGE_METRICS_CLIENTS SPIFFE IDs allowed to read /metrics, comma-separated (unset: no metrics listener)
//	DRAWBRIDGE_METRICS_ADDR    the metrics listener's address (default :9443)
//	DRAWBRIDGE_VERDICT_CACHE_TTL how long a verdict may be used when the API cannot answer
//	                           (default 1m, at most 1m; 0 turns the cache off)
//
// Two certificates, for two different peers: the kube-apiserver calls the
// webhook and checks the serving certificate against the caBundle in the
// webhook configuration; the webhook calls the API with its SPIFFE identity.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/admission"
	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
)

// apiTimeout must leave room inside the webhook configuration's
// timeoutSeconds (5), so the API server hears "could not decide" from us
// rather than timing out on its own.
const apiTimeout = 3 * time.Second

// reloadEvery is how often the SVID files are checked for a new
// certificate; SPIRE renews at half the lifetime.
const reloadEvery = 5 * time.Second

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, log); err != nil {
		log.Error("fatal", "error", err)
		os.Exit(1)
	}
}

// run serves until ctx is cancelled (SIGTERM, in main), then shuts down
// gracefully.
func run(ctx context.Context, log *slog.Logger) error {
	mode := admission.Mode(os.Getenv("DRAWBRIDGE_WEBHOOK_MODE"))
	if mode != admission.Enforce && mode != admission.Audit {
		return errors.New("DRAWBRIDGE_WEBHOOK_MODE must be enforce or audit")
	}
	if os.Getenv("DRAWBRIDGE_API_TOKEN") != "" {
		return errors.New("DRAWBRIDGE_API_TOKEN is set, but the API no longer accepts tokens; unset it")
	}
	files, err := mtls.FilesFromEnv()
	if err != nil {
		return err
	}
	id, err := mtls.NewSource(files, os.Getenv("DRAWBRIDGE_TRUST_DOMAIN"))
	if err != nil {
		return fmt.Errorf("webhook identity: %w", err)
	}
	client, err := admission.NewAPIClient(os.Getenv("DRAWBRIDGE_API_URL"), os.Getenv("DRAWBRIDGE_API_ID"), id, apiTimeout)
	if err != nil {
		return err
	}
	// Each reload closes the client's idle connections, so the next
	// admission is sent with the new certificate.
	id.Watch(ctx, reloadEvery, log)
	addr := envOr("DRAWBRIDGE_WEBHOOK_ADDR", ":8443")
	certFile := envOr("DRAWBRIDGE_TLS_CERT", "/tls/tls.crt")
	keyFile := envOr("DRAWBRIDGE_TLS_KEY", "/tls/tls.key")
	// Loaded once at startup. Rotating the certificate means restarting the
	// pods, which two replicas and a disruption budget make safe.
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}

	ttl, err := cacheTTL(os.Getenv("DRAWBRIDGE_VERDICT_CACHE_TTL"))
	if err != nil {
		return err
	}

	reg := metrics.NewRegistry()
	m := admission.NewMetrics(reg)
	verdicts := verdictSource(client, m, ttl)
	metrics.RegisterProcess(reg, id.Certificate)
	metricsSrv, err := metricsServer(id, reg)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("POST /validate", &admission.Handler{Verdicts: verdicts, Mode: mode,
		Timeout: apiTimeout, Log: log, Metrics: m})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{
		Addr:    addr,
		Handler: mux,
		// The only client is the kube-apiserver, which speaks TLS 1.3.
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	serveErr := make(chan error, 2)
	go func() {
		log.Info("listening", "addr", addr, "mode", mode, "id", id.ID(), "verdict_cache_ttl", ttl.String())
		// The certificate is already in TLSConfig, so no file names here.
		serveErr <- srv.ListenAndServeTLS("", "")
	}()
	if metricsSrv != nil {
		go func() {
			log.Info("metrics listening", "addr", metricsSrv.Addr)
			serveErr <- metricsSrv.ListenAndServeTLS("", "")
		}()
	} else {
		log.Info("no metrics listener: DRAWBRIDGE_METRICS_CLIENTS is not set")
	}
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	// ctx is already cancelled here; WithoutCancel keeps its values but
	// gives in-flight admissions up to 10 seconds to finish.
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
	return srv.Shutdown(shutdownCtx)
}

// metricsServer is a second listener, for the scraper only. The admission
// port cannot carry it: the kube-apiserver connects there with no client
// certificate, so that port cannot ask for one. This one speaks mutual TLS
// with the webhook's SPIFFE identity and lets in only the listed IDs.
func metricsServer(id *mtls.Source, reg *metrics.Registry) (*http.Server, error) {
	list := os.Getenv("DRAWBRIDGE_METRICS_CLIENTS")
	if list == "" {
		return nil, nil
	}
	ids, err := mtls.ParseIDList(list, id.TrustDomain())
	if err != nil {
		return nil, fmt.Errorf("DRAWBRIDGE_METRICS_CLIENTS: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", id.AllowOnly(ids, reg.Handler()))
	return &http.Server{
		Addr:              envOr("DRAWBRIDGE_METRICS_ADDR", ":9443"),
		Handler:           mux,
		TLSConfig:         id.ServerConfig(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}, nil
}

// verdictSource puts the cache outside Instrument, so that a failed call
// to the API is still counted as one, against the availability objective,
// even when the cache decides the pod.
func verdictSource(api admission.Verdicts, m *admission.Metrics, ttl time.Duration) admission.Verdicts {
	v := m.Instrument(api)
	if ttl > 0 {
		v = admission.NewCache(v, ttl)
	}
	return v
}

// cacheTTL reads DRAWBRIDGE_VERDICT_CACHE_TTL. Unset means the longest
// allowed; a longer one is refused rather than cut, so a typo cannot
// quietly change how stale an allow may be.
func cacheTTL(s string) (time.Duration, error) {
	if s == "" {
		return admission.MaxCacheTTL, nil
	}
	ttl, err := time.ParseDuration(s)
	if err != nil || ttl < 0 || ttl > admission.MaxCacheTTL {
		return 0, fmt.Errorf("DRAWBRIDGE_VERDICT_CACHE_TTL must be a duration from 0 to %s, got %q", admission.MaxCacheTTL, s)
	}
	return ttl, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
