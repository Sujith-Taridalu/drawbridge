// Package api is the HTTP front door of Drawbridge. It is the only way in:
// every other component, including the prioritizer, is a client of this API
// and none of them touches the database directly.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

// Store is what the API needs from persistence. Declaring the interface
// here, next to the code that uses it, means the API depends on a small set
// of behaviors rather than on Postgres, and tests can substitute a fake.
type Store interface {
	Ping(ctx context.Context) error
	IngestScan(ctx context.Context, in store.ScanInput) (store.ScanSummary, error)
	ListFindings(ctx context.Context, f store.Filter) ([]store.StoredFinding, int, error)
	GetFinding(ctx context.Context, id int64) (store.StoredFinding, error)
	ApplyEnrichment(ctx context.Context, items []store.Enrichment, at time.Time) (int, error)
	Summary(ctx context.Context, now time.Time, currentSince *time.Time) (store.Summary, error)
}

// Config holds everything the server needs besides the store.
type Config struct {
	Token        string       // bearer token clients must present
	MaxBodyBytes int64        // largest accepted scan upload
	Logger       *slog.Logger // structured logs
	Now          func() time.Time
}

// Server wires the routes to the store.
type Server struct {
	store   Store
	token   string
	maxBody int64
	log     *slog.Logger
	now     func() time.Time
}

// MinTokenLength is the shortest API token the server will start with.
const MinTokenLength = 32

// New validates the configuration and builds a Server. It refuses to start
// without a strong token: failing closed at startup beats running open.
func New(st Store, cfg Config) (*Server, error) {
	if len(cfg.Token) < MinTokenLength {
		return nil, errors.New("api token must be at least 32 characters")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 64 << 20 // 64 MiB
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{store: st, token: cfg.Token, maxBody: cfg.MaxBodyBytes, log: cfg.Logger, now: cfg.Now}, nil
}

// Handler returns the full HTTP handler: routes wrapped in middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Probes carry no data and need no credentials, so the platform can
	// check health without holding a secret.
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)

	// Everything under /v1 requires the token.
	mux.Handle("POST /v1/scans", s.requireToken(s.handleIngest))
	mux.Handle("GET /v1/findings", s.requireToken(s.handleListFindings))
	mux.Handle("GET /v1/findings/{id}", s.requireToken(s.handleGetFinding))
	mux.Handle("POST /v1/enrichments", s.requireToken(s.handleEnrich))
	mux.Handle("GET /v1/summary", s.requireToken(s.handleSummary))

	// Outermost first: a request ID is assigned, then the request is logged,
	// then panics are caught, then the route runs.
	return s.withRequestID(s.withLogging(s.withRecovery(mux)))
}

// writeJSON sends v as a JSON response.
func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.log.Error("write response", "error", err)
	}
}

// writeError sends a client-facing error message.
func (s *Server) writeError(w http.ResponseWriter, status int, msg string) {
	s.writeJSON(w, status, map[string]string{"error": msg})
}

// internalError logs the real cause and tells the client nothing about it.
// Database errors can contain hostnames, usernames and query text; those
// belong in our logs, not in a response.
func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("internal error", "error", err, "request_id", requestID(r.Context()), "path", r.URL.Path)
	s.writeError(w, http.StatusInternalServerError, "internal error")
}
