package api

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
)

const scraper = "spiffe://test.internal/prometheus"

// metricsServer is a test server with its registry, a caller holding
// every other role, a scraper, and a stale identity.
func metricsServer(t *testing.T, st *fakeStore) http.Handler {
	t.Helper()
	ids := Identities{scraper: {RoleMetrics}}
	for id, roles := range testIdentities {
		ids[id] = roles
	}
	srv, err := New(st, Config{
		Peers:      fakePeers{stale: map[string]bool{"spiffe://test.internal/stale": true}},
		Identities: ids, Metrics: metrics.NewRegistry(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return gateNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func scrape(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, as(httptest.NewRequest("GET", "/metrics", nil), scraper))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != metrics.ContentType {
		t.Fatalf("GET /metrics: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	return rec.Body.String()
}

func wantLines(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w+"\n") {
			t.Errorf("missing %q", w)
		}
	}
}

// Requests are counted by route pattern: a path would put finding IDs, and
// anything a caller cares to send, into label values.
func TestRequestsAreCountedByRouteNotPath(t *testing.T) {
	h := metricsServer(t, &fakeStore{})
	do(h, "GET", "/v1/findings/1", nil)
	do(h, "GET", "/v1/findings/2", nil)
	do(h, "GET", "/v1/no-such-thing-"+strings.Repeat("x", 20), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, as(httptest.NewRequest("GET", "/metrics", nil), testCaller)) // not the scraper
	if rec.Code != http.StatusForbidden {
		t.Errorf("metrics as a reader: %d, want 403", rec.Code)
	}
	got := scrape(t, h)
	wantLines(t, got,
		`drawbridge_http_requests_total{route="GET /v1/findings/{id}",code="404"} 1`,
		`drawbridge_http_requests_total{route="GET /v1/findings/{id}",code="200"} 1`,
		`drawbridge_http_requests_total{route="unmatched",code="404"} 1`,
		`drawbridge_http_requests_total{route="GET /metrics",code="403"} 1`,
		`drawbridge_http_request_duration_seconds_count{route="GET /v1/findings/{id}"} 2`,
	)
	if strings.Contains(got, "no-such-thing") || strings.Contains(got, "/v1/findings/1") {
		t.Error("a request path reached a label value")
	}
}

func TestRefusedCertificatesAreCounted(t *testing.T) {
	h := metricsServer(t, &fakeStore{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/summary", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, as(httptest.NewRequest("GET", "/v1/summary", nil), "spiffe://test.internal/stale"))
	wantLines(t, scrape(t, h),
		`drawbridge_http_refused_total{reason="no_certificate"} 1`,
		`drawbridge_http_refused_total{reason="stale_certificate"} 1`,
	)
}

func TestVerdictsAreCountedPerImage(t *testing.T) {
	st := &fakeStore{evidence: map[string]policy.ImageEvidence{
		dg("a"): {Digest: dg("a"), Asset: "ghcr.io/acme/web@" + dg("a"), ScannedAt: gateNow.Add(-time.Hour),
			Covered: []string{"secret", "vulnerability"}, Findings: []policy.Finding{}},
	}}
	h := metricsServer(t, st)
	body := fmt.Sprintf(`{"digests": [%q, %q, %q]}`, dg("a"), dg("b"), dg("c"))
	if rec := do(h, "POST", "/v1/verdicts", strings.NewReader(body)); rec.Code != http.StatusOK {
		t.Fatalf("verdicts: %d %s", rec.Code, rec.Body)
	}
	wantLines(t, scrape(t, h),
		`drawbridge_verdicts_total{result="allow"} 1`,
		`drawbridge_verdicts_total{result="deny"} 2`,
		`drawbridge_http_requests_total{route="POST /v1/verdicts",code="200"} 1`,
	)
}

// The ingest objective counts the service's failures, not the caller's:
// a report the API refuses is not an ingest.
func TestIngestsAreTimedBySizeAndResult(t *testing.T) {
	st := &fakeStore{}
	h := metricsServer(t, st)
	report := sample(t, "trivy-nginx.json")
	ingest := func() int {
		return do(h, "POST", "/v1/scans?source=trivy&scanners=vuln,misconfig,secret", strings.NewReader(string(report))).Code
	}
	if code := ingest(); code != http.StatusCreated {
		t.Fatalf("ingest: %d", code)
	}
	st.err = fmt.Errorf("database is down")
	if code := ingest(); code != http.StatusInternalServerError {
		t.Fatalf("failing ingest: %d", code)
	}
	if code := do(h, "POST", "/v1/scans?source=trivy", strings.NewReader("not json")).Code; code != http.StatusBadRequest {
		t.Fatalf("malformed report: %d", code)
	}
	got := scrape(t, h)
	wantLines(t, got,
		`drawbridge_ingest_duration_seconds_count{size="le_10k",result="ok"} 1`,
		`drawbridge_ingest_duration_seconds_count{size="le_10k",result="error"} 1`,
		`drawbridge_http_requests_total{route="POST /v1/scans",code="400"} 1`,
	)
	if strings.Count(got, "drawbridge_ingest_duration_seconds_count") != 2 {
		t.Errorf("a refused report was counted as an ingest:\n%s", got)
	}
}

func TestIngestSizeClass(t *testing.T) {
	srv, err := New(&fakeStore{}, Config{Peers: fakePeers{}, Identities: Identities{}, Metrics: metrics.NewRegistry()})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/scans", nil)
	srv.observeIngest(r, time.Now(), smallIngest, nil)
	srv.observeIngest(r, time.Now(), smallIngest+1, nil)
	var b strings.Builder
	srv.registry.WriteTo(&b)
	wantLines(t, b.String(),
		`drawbridge_ingest_duration_seconds_count{size="le_10k",result="ok"} 1`,
		`drawbridge_ingest_duration_seconds_count{size="gt_10k",result="ok"} 1`,
	)
}
