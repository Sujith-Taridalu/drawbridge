package admission

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
)

func TestWebhookMetrics(t *testing.T) {
	reg := metrics.NewRegistry()
	m := NewMetrics(reg)
	src := allow(d1, d2)
	h := &Handler{Verdicts: m.Instrument(src), Mode: Enforce, Timeout: time.Second,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: m}
	body, _ := os.ReadFile("testdata/pod-create.json")
	send := func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/validate", bytes.NewReader(body)))
	}
	send()
	src.err = errors.New("Drawbridge API unreachable")
	send()
	h.Mode = Audit
	send()

	var b strings.Builder
	reg.WriteTo(&b)
	for _, want := range []string{
		`drawbridge_webhook_admissions_total{decision="allow",mode="enforce"} 1`,
		`drawbridge_webhook_admissions_total{decision="deny",mode="enforce"} 1`,
		`drawbridge_webhook_admissions_total{decision="would-deny",mode="audit"} 1`,
		`drawbridge_webhook_verdict_requests_total{result="ok"} 1`,
		`drawbridge_webhook_verdict_requests_total{result="error"} 2`,
		`drawbridge_webhook_verdict_request_duration_seconds_count 3`,
	} {
		if !strings.Contains(b.String(), want+"\n") {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}

// hanging is an API that never answers: the call ends when its context does.
type hanging struct{}

func (hanging) Verdicts(ctx context.Context, _ []string, _ Admission) (map[string]Verdict, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// When the webhook is the client that gives up, the API counts the request
// as abandoned (internal/api), so the webhook must count it: here, as a
// failed verdict request, which the availability objective is made of,
// and the pod is denied.
func TestWhenTheWebhookGivesUpItCountsTheFailureAndDenies(t *testing.T) {
	reg := metrics.NewRegistry()
	m := NewMetrics(reg)
	h := &Handler{Verdicts: m.Instrument(hanging{}), Mode: Enforce, Timeout: 20 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: m}
	body, _ := os.ReadFile("testdata/pod-create.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/validate", bytes.NewReader(body)))
	if !strings.Contains(rec.Body.String(), `"allowed":false`) || !strings.Contains(rec.Body.String(), "could not decide") {
		t.Errorf("a verdict the webhook gave up on must deny: %s", rec.Body.String())
	}
	var b strings.Builder
	reg.WriteTo(&b)
	for _, want := range []string{
		`drawbridge_webhook_verdict_requests_total{result="error"} 1`,
		`drawbridge_webhook_admissions_total{decision="deny",mode="enforce"} 1`,
	} {
		if !strings.Contains(b.String(), want+"\n") {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}

func TestRequestsNotJudgedAreCountedAsSuch(t *testing.T) {
	reg := metrics.NewRegistry()
	m := NewMetrics(reg)
	req := fixture(t, "pod-create.json")
	req.Operation = "DELETE"
	m.decided(Decide(context.Background(), req, allow(), Enforce), Enforce)
	var nilMetrics *Metrics // a Handler without metrics must still work
	nilMetrics.decided(Decision{}, Enforce)
	var b strings.Builder
	reg.WriteTo(&b)
	if !strings.Contains(b.String(), `drawbridge_webhook_admissions_total{decision="not-judged",mode="enforce"} 1`) {
		t.Errorf("got:\n%s", b.String())
	}
}
