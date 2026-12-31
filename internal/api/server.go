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

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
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
	ApplyEnrichment(ctx context.Context, items []store.Enrichment, at time.Time, by store.Actor) (int, error)
	Summary(ctx context.Context, now time.Time, currentSince *time.Time) (store.Summary, error)
	GetScan(ctx context.Context, id int64) (store.ScanSummary, error)

	OpenFindings(ctx context.Context) ([]policy.Finding, error)
	ImageEvidence(ctx context.Context, digests []string) (map[string]policy.ImageEvidence, error)
	ActiveWaivers(ctx context.Context, now time.Time) ([]policy.Waiver, error)
	ListWaivers(ctx context.Context, all bool, now time.Time) ([]store.StoredWaiver, error)
	CreateWaiver(ctx context.Context, in store.WaiverInput, by store.Actor, now time.Time) (store.StoredWaiver, error)
	RevokeWaiver(ctx context.Context, id int64, by store.Actor, now time.Time) (store.StoredWaiver, error)
	SyncWaiverFile(ctx context.Context, entries []store.WaiverInput, src store.WaiverFileSource, now time.Time) (store.WaiverSync, error)

	// The audit log. Actions above record their own events; these are for
	// events that go with an answer, and for reading the chain.
	AppendAudit(ctx context.Context, ev store.Event) error
	AuditEvents(ctx context.Context, after int64, limit int) ([]store.AuditEvent, error)
	AuditHead(ctx context.Context) (store.AuditHead, error)
}

// Config holds everything the server needs besides the store.
type Config struct {
	Peers        PeerVerifier // re-checks each caller's certificate (required)
	Identities   Identities   // who holds which roles (required; may be empty)
	MaxBodyBytes int64        // largest accepted scan upload
	Logger       *slog.Logger // structured logs
	Now          func() time.Time
	Policy       policy.Policy // the gate's numbers; the zero value means policy.Default
	// Metrics is where the server's metrics go, and what GET /metrics
	// serves; the caller adds its own (database pool, certificate expiry).
	// Nil means a registry of the server's own.
	Metrics *metrics.Registry
}

// Server wires the routes to the store.
type Server struct {
	store      Store
	peers      PeerVerifier
	identities Identities
	maxBody    int64
	log        *slog.Logger
	now        func() time.Time
	policy     policy.Policy
	registry   *metrics.Registry
	metrics    *apiMetrics
}

// New validates the configuration and builds a Server. It refuses to start
// without a way to check callers: failing closed at startup beats running
// open.
func New(st Store, cfg Config) (*Server, error) {
	if cfg.Peers == nil || cfg.Identities == nil {
		return nil, errors.New("the API needs a peer verifier and an identities list")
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
	if cfg.Policy == (policy.Policy{}) {
		cfg.Policy = policy.Default
	}
	if err := cfg.Policy.Validate(); err != nil {
		return nil, err
	}
	if cfg.Metrics == nil {
		cfg.Metrics = metrics.NewRegistry()
	}
	return &Server{store: st, peers: cfg.Peers, identities: cfg.Identities, maxBody: cfg.MaxBodyBytes,
		log: cfg.Logger, now: cfg.Now, policy: cfg.Policy,
		registry: cfg.Metrics, metrics: newAPIMetrics(cfg.Metrics)}, nil
}

// Handler returns the full HTTP handler: routes wrapped in middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		mux.Handle(rt.pattern, s.authorize(rt))
	}
	// Outermost first: a request ID is assigned, the caller is
	// authenticated, the request is counted, logged with both, then panics
	// are caught, then the route checks the caller's roles and runs.
	return s.withRequestID(s.withAuthentication(s.withMetrics(s.withLogging(s.withRecovery(mux)))))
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
