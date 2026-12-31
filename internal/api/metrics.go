package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
)

// smallIngest is the size the ingest objective covers: 99% of ingests of
// at most this many findings succeed within 5 seconds (DESIGN.md, "Service
// level objectives"). Larger reports are measured but promised nothing.
const smallIngest = 10_000

// ingestBuckets include 5 seconds, the ingest objective's threshold.
var ingestBuckets = []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120}

// apiMetrics are what the objectives are measured by, plus what an
// operator needs to tell why one is being missed. Every label value comes
// from this code (a route pattern, a status code, a fixed word), never
// from a caller, so a caller cannot create series.
type apiMetrics struct {
	requests *metrics.Counter   // route, code
	duration *metrics.Histogram // route
	refused  *metrics.Counter   // reason; refused before routing, so no route
	verdicts *metrics.Counter   // result, one per image judged
	ingests  *metrics.Histogram // size, result
	// kind: audit events lost beside an answer (admission.denied,
	// admission.would_deny, authz.denied). An action's own event never
	// lands here: if it fails, so does the action.
	auditFailures *metrics.Counter
}

func newAPIMetrics(reg *metrics.Registry) *apiMetrics {
	m := &apiMetrics{
		requests: reg.Counter("drawbridge_http_requests_total",
			"Requests answered, by route pattern and status code.", "route", "code"),
		duration: reg.Histogram("drawbridge_http_request_duration_seconds",
			"Time to answer a request, by route pattern.", metrics.LatencyBuckets, "route"),
		refused: reg.Counter("drawbridge_http_refused_total",
			"Requests refused before routing because the caller's certificate was missing or had gone stale.", "reason"),
		verdicts: reg.Counter("drawbridge_verdicts_total",
			"Images judged for the deploy gate, by result.", "result"),
		ingests: reg.Histogram("drawbridge_ingest_duration_seconds",
			"Time to ingest a parsed report, by size class (le_10k, gt_10k) and result (ok, error).",
			ingestBuckets, "size", "result"),
		auditFailures: reg.Counter("drawbridge_audit_write_failures_total",
			"Audit events that could not be written beside an answer (a deploy denial, a refused request), by kind. Each is a denial missing from the audit chain.", "kind"),
	}
	// Every kind starts at zero. A series that first appears at 1 has no
	// earlier sample to rise from, so increase() would not see the first
	// loss, and the alert on this counter would miss it.
	for _, kind := range []string{"admission.denied", "admission.would_deny", "authz.denied"} {
		m.auditFailures.Add(0, kind)
	}
	return m
}

// withMetrics counts every routed request and times it. It sits inside the
// mux's caller, so by the time the handler returns, the mux has filled in
// r.Pattern: the route, not the path, which would carry IDs and give every
// finding its own series.
func (s *Server) withMetrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		s.metrics.requests.Inc(route, strconv.Itoa(rec.status))
		s.metrics.duration.Observe(time.Since(start).Seconds(), route)
	})
}

// observeIngest records one ingest of a report that parsed. Reports the
// API refuses (malformed, too large) are the caller's failure, not the
// service's, and stay out of the objective; they are in the request count.
func (s *Server) observeIngest(start time.Time, findings int, err error) {
	size := "le_10k"
	if findings > smallIngest {
		size = "gt_10k"
	}
	result := "ok"
	if err != nil {
		result = "error"
	}
	s.metrics.ingests.Observe(time.Since(start).Seconds(), size, result)
}
