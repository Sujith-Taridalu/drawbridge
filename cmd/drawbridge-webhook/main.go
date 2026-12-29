// Command drawbridge-webhook is the deploy gate's Kubernetes validating
// admission webhook. For every pod it is sent, it refuses images referenced
// by tag and asks the Drawbridge API for a verdict on each image digest.
// Image signatures are checked separately, by sigstore policy-controller.
//
// Configuration comes from the environment:
//
//	DRAWBRIDGE_API_URL         the API, e.g. http://drawbridge-api.drawbridge-system.svc:8080 (required)
//	DRAWBRIDGE_API_TOKEN       the API's bearer token (required)
//	DRAWBRIDGE_WEBHOOK_MODE    enforce or audit (required: there is no safe default to guess)
//	DRAWBRIDGE_WEBHOOK_ADDR    listen address (default :8443)
//	DRAWBRIDGE_TLS_CERT        serving certificate (default /tls/tls.crt)
//	DRAWBRIDGE_TLS_KEY         its private key (default /tls/tls.key)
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
)

// apiTimeout must leave room inside the webhook configuration's
// timeoutSeconds (5), so the API server hears "could not decide" from us
// rather than timing out on its own.
const apiTimeout = 3 * time.Second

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
	client, err := admission.NewAPIClient(os.Getenv("DRAWBRIDGE_API_URL"), os.Getenv("DRAWBRIDGE_API_TOKEN"), apiTimeout)
	if err != nil {
		return err
	}
	addr := envOr("DRAWBRIDGE_WEBHOOK_ADDR", ":8443")
	certFile := envOr("DRAWBRIDGE_TLS_CERT", "/tls/tls.crt")
	keyFile := envOr("DRAWBRIDGE_TLS_KEY", "/tls/tls.key")
	// Loaded once at startup. Rotating the certificate means restarting the
	// pods, which two replicas and a disruption budget make safe.
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}

	mux := http.NewServeMux()
	mux.Handle("POST /validate", &admission.Handler{Verdicts: client, Mode: mode, Timeout: apiTimeout, Log: log})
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

	serveErr := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", addr, "mode", mode)
		// The certificate is already in TLSConfig, so no file names here.
		serveErr <- srv.ListenAndServeTLS("", "")
	}()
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
	return srv.Shutdown(shutdownCtx)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
