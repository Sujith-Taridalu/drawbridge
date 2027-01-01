package admission

import (
	"context"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
)

// Metrics counts what the webhook decides and how its calls to the API go.
// The verdict availability objective is measured here, where a failure is
// felt, rather than at the API: an API that is down records nothing.
type Metrics struct {
	decisions *metrics.Counter   // decision, mode
	fromCache *metrics.Counter   // decision, mode
	calls     *metrics.Counter   // result: ok, error
	duration  *metrics.Histogram // of each call to the API
}

// NewMetrics registers the webhook's metrics.
func NewMetrics(reg *metrics.Registry) *Metrics {
	return &Metrics{
		decisions: reg.Counter("drawbridge_webhook_admissions_total",
			"Admission requests answered, by decision (allow, deny, would-deny, not-judged) and mode.", "decision", "mode"),
		fromCache: reg.Counter("drawbridge_webhook_admissions_from_cache_total",
			"Admissions decided from cached verdicts because the Drawbridge API could not answer, by decision and mode. Also counted in drawbridge_webhook_admissions_total.", "decision", "mode"),
		calls: reg.Counter("drawbridge_webhook_verdict_requests_total",
			"Verdict requests to the Drawbridge API, by result (ok, error). An error is a pod the gate could not decide.", "result"),
		duration: reg.Histogram("drawbridge_webhook_verdict_request_duration_seconds",
			"Time for one verdict request to the Drawbridge API, including retries.", metrics.LatencyBuckets),
	}
}

// decided counts one answered admission. A request the webhook does not
// judge (not a pod, a delete) has no decision annotation.
func (m *Metrics) decided(d Decision, mode Mode) {
	if m == nil {
		return
	}
	decision := d.Response.AuditAnnotations["decision"]
	if decision == "" {
		decision = "not-judged"
	}
	m.decisions.Inc(decision, string(mode))
	if d.Cached > 0 {
		m.fromCache.Inc(decision, string(mode))
	}
}

// Instrument wraps src so that each verdict request is timed and counted.
func (m *Metrics) Instrument(src Verdicts) Verdicts {
	return instrumented{src, m}
}

type instrumented struct {
	next Verdicts
	m    *Metrics
}

func (i instrumented) Verdicts(ctx context.Context, digests []string, about Admission) (map[string]Verdict, error) {
	start := time.Now()
	v, err := i.next.Verdicts(ctx, digests, about)
	i.m.duration.Observe(time.Since(start).Seconds())
	if err != nil {
		i.m.calls.Inc("error")
	} else {
		i.m.calls.Inc("ok")
	}
	return v, err
}
