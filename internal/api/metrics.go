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
	abandoned     *metrics.Counter // route: the client left before the answer
	ingestsShed   *metrics.Counter // uploads refused for want of a slot
	// When this replica last accepted an inventory report. Each report
	// reaches one replica; the alert takes the latest over all of them.
	inventoryAt *metrics.Gauge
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
			"Time to ingest a parsed report, by size class (le_10k, gt_10k) and result (ok, error, abandoned).",
			ingestBuckets, "size", "result"),
		abandoned: reg.Counter("drawbridge_http_abandoned_total",
			"Requests the client gave up on before the answer (logged as 499), by route pattern. Not in drawbridge_http_requests_total, which counts answers.", "route"),
		ingestsShed: reg.Counter("drawbridge_ingests_shed_total",
			"Uploads refused with 503 because every ingest slot stayed busy for the queue time. Each counts against the ingest objective."),
		inventoryAt: reg.Gauge("drawbridge_inventory_reported_timestamp_seconds",
			"When this replica last accepted a report of the digests the cluster runs, as a Unix time. Absent until the first."),
		auditFailures: reg.Counter("drawbridge_audit_write_failures_total",
			"Audit events that could not be written beside an answer (a deploy denial, a refused request), by kind. Each is a denial missing from the audit chain.", "kind"),
	}
	// Every kind starts at zero. A series that first appears at 1 has no
	// earlier sample to rise from, so increase() would not see the first
	// loss, and the alert on this counter would miss it.
	for _, kind := range []string{"admission.denied", "admission.would_deny", "authz.denied"} {
		m.auditFailures.Add(0, kind)
	}
	m.ingestsShed.Add(0) // the ingest objective adds it; it must exist from the start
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
		// An abandoned request has no outcome, so it is neither a success
		// nor a failure; its time still counts, so the latency objective
		// sees a server slow enough to make clients give up.
		if status := outcome(r, rec.status); status == statusAbandoned {
			s.metrics.abandoned.Inc(route)
		} else {
			s.metrics.requests.Inc(route, strconv.Itoa(status))
		}
		s.metrics.duration.Observe(time.Since(start).Seconds(), route)
	})
}

// observeIngest records one ingest of a report that parsed. Reports the
// API refuses (malformed, too large) are the caller's failure, not the
// service's, and stay out of the objective; they are in the request count.
// An ingest the client gave up on is "abandoned": the objective leaves it
// out if it ended within 5 s, and counts it as slow if it had already
// taken longer (deploy/prometheus/rules.yml).
func (s *Server) observeIngest(r *http.Request, start time.Time, findings int, err error) {
	size := "le_10k"
	if findings > smallIngest {
		size = "gt_10k"
	}
	result := "ok"
	switch {
	case err != nil && clientGone(r):
		result = "abandoned"
	case err != nil:
		result = "error"
	}
	s.metrics.ingests.Observe(time.Since(start).Seconds(), size, result)
}
