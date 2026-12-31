package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
)

const (
	limitReader   = "spiffe://test.internal/reader"
	limitReader2  = "spiffe://test.internal/reader2"
	limitGate     = "spiffe://test.internal/webhook"
	limitStranger = "spiffe://test.internal/stranger"
)

// limitServer has a clock the test moves, and a log the test can read.
func limitServer(t *testing.T, st *fakeStore, clock *time.Time, log io.Writer, timeout time.Duration) (*Server, http.Handler) {
	t.Helper()
	srv, err := New(st, Config{
		Peers: fakePeers{},
		Identities: Identities{
			limitReader: {RoleReader}, limitReader2: {RoleReader},
			limitGate: {RoleReader, RoleGate}, scraper: {RoleMetrics},
			testCaller: testIdentities[testCaller],
		},
		Metrics: metrics.NewRegistry(), Logger: slog.New(slog.NewTextHandler(log, nil)),
		Now: func() time.Time { return *clock }, RequestTimeout: timeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, srv.Handler()
}

func call(h http.Handler, id, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, as(httptest.NewRequest(method, target, nil), id))
	return rec
}

// count sends n requests and returns how many got each status.
func count(h http.Handler, id, method, target string, n int) map[int]int {
	got := map[int]int{}
	for range n {
		got[call(h, id, method, target).Code]++
	}
	return got
}

func TestBudgets(t *testing.T) {
	now := time.Now()
	st := &fakeStore{}
	_, h := limitServer(t, st, &now, io.Discard, 0)

	// A reader may burst 40, then waits for tokens at 20 a second.
	if got := count(h, limitReader, "GET", "/v1/summary", 40); got[http.StatusOK] != 40 {
		t.Fatalf("the reader's burst: %v", got)
	}
	rec := call(h, limitReader, "GET", "/v1/summary")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("over budget: %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	// Budgets are per identity: another reader still has its own.
	if code := call(h, limitReader2, "GET", "/v1/summary").Code; code != http.StatusOK {
		t.Errorf("another reader was limited: %d", code)
	}
	now = now.Add(time.Second)
	if got := count(h, limitReader, "GET", "/v1/summary", 21); got[http.StatusOK] != 20 || got[http.StatusTooManyRequests] != 1 {
		t.Errorf("after a second, 20 more: %v", got)
	}

	// The largest of a caller's budgets applies: the gate's, not the reader's.
	if got := count(h, limitGate, "POST", "/v1/verdicts", 1000); got[http.StatusTooManyRequests] != 0 {
		t.Errorf("the gate was limited within its burst: %v", got)
	}
	if code := call(h, limitGate, "POST", "/v1/verdicts").Code; code != http.StatusTooManyRequests {
		t.Errorf("the gate past its burst: %d", code)
	}

	// Health probes have no budget.
	if got := count(h, limitStranger, "GET", "/healthz", 100); got[http.StatusOK] != 100 {
		t.Errorf("health probes were limited: %v", got)
	}
}

// Identities not in the file share one bucket, and a refusal for want of
// budget comes before the role check, so it writes no audit event.
func TestStrangersShareOneBucketAndCannotFloodTheAuditLog(t *testing.T) {
	now := time.Now()
	st := &fakeStore{}
	_, h := limitServer(t, st, &now, io.Discard, 0)
	got := map[int]int{}
	for i := range 50 {
		id := limitStranger + string(rune('a'+i%26)) // many names, one bucket
		got[call(h, id, "GET", "/v1/summary").Code]++
	}
	if got[http.StatusForbidden] != 10 || got[http.StatusTooManyRequests] != 40 {
		t.Errorf("50 requests from strangers: %v, want 10 refused by role and 40 by budget", got)
	}
	if len(st.audited) != 10 {
		t.Errorf("%d authz.denied events, want 10: one per request that reached the role check", len(st.audited))
	}
}

func TestRetryAfterIsTheWaitRoundedUp(t *testing.T) {
	now := time.Now()
	l := &limiter{now: func() time.Time { return now }, buckets: map[string]*bucket{}}
	slow := budget{rate: 0.4, burst: 1}
	if wait := l.take("x", slow); wait != 0 {
		t.Fatalf("first take waited %v", wait)
	}
	if wait := l.take("x", slow); wait != 2500*time.Millisecond {
		t.Errorf("an empty bucket at 0.4/s: wait %v, want 2.5s", wait)
	}
	now = now.Add(2500 * time.Millisecond)
	if wait := l.take("x", slow); wait != 0 {
		t.Errorf("after the wait: %v", wait)
	}
	now = now.Add(-time.Hour) // a clock that went back refills nothing, and breaks nothing
	if wait := l.take("x", slow); wait == 0 {
		t.Error("a clock going backwards refilled the bucket")
	}
}

func TestIngestsWaitForASlotThenAreShed(t *testing.T) {
	now := time.Now()
	st := &fakeStore{ingesting: make(chan struct{}), release: make(chan struct{})}
	srv, h := limitServer(t, st, &now, io.Discard, 0)
	srv.ingestWait = 50 * time.Millisecond
	report := string(sample(t, "trivy-nginx.json"))
	upload := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/scans?source=trivy&scanners=vuln,misconfig,secret", strings.NewReader(report))
		h.ServeHTTP(rec, as(req, testCaller))
		return rec
	}
	var wg sync.WaitGroup
	codes := make(chan int, ingestSlots)
	for range ingestSlots {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- upload().Code }()
		<-st.ingesting // each one holds its slot inside the store
	}
	fifth := make(chan *httptest.ResponseRecorder, 1)
	go func() { fifth <- upload() }()
	select {
	case rec := <-fifth:
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != ingestRetryAfter {
			t.Errorf("a fifth upload: %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
		}
	case <-st.ingesting:
		close(st.release)
		t.Fatalf("a fifth upload reached the database while %d were in progress", ingestSlots)
	}
	// A client that gives up while waiting is abandoned, not shed.
	gone := httptest.NewRecorder()
	h.ServeHTTP(gone, canceled("POST", "/v1/scans?source=trivy&scanners=vuln,misconfig,secret", report, testCaller))
	close(st.release)
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusCreated {
			t.Errorf("an upload holding a slot: %d", code)
		}
	}
	// The slots came back.
	st.ingesting = nil
	if code := upload().Code; code != http.StatusCreated {
		t.Errorf("after the others finished: %d", code)
	}
	wantLines(t, scrape(t, h), `drawbridge_ingests_shed_total 1`,
		`drawbridge_http_abandoned_total{route="POST /v1/scans"} 1`)
}

// canceled is a request whose client has already hung up.
func canceled(method, target, body, id string) *http.Request {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return as(httptest.NewRequest(method, target, strings.NewReader(body)).WithContext(ctx), id)
}

func TestAnAbandonedRequestIsNotAServerError(t *testing.T) {
	now := time.Now()
	var log strings.Builder
	st := &fakeStore{hang: true}
	_, h := limitServer(t, st, &now, &log, 0)

	// The webhook gave up on a verdict; the query was canceled with it.
	h.ServeHTTP(httptest.NewRecorder(), canceled("POST", "/v1/verdicts",
		`{"digests":["sha256:`+strings.Repeat("a", 64)+`"]}`, limitGate))
	// An upload the client gave up on during the ingest.
	h.ServeHTTP(httptest.NewRecorder(), canceled("POST", "/v1/scans?source=trivy&scanners=vuln,misconfig,secret",
		string(sample(t, "trivy-nginx.json")), testCaller))
	// A request answered without the database keeps its status.
	h.ServeHTTP(httptest.NewRecorder(), canceled("GET", "/v1/findings/2", "", testCaller))

	got := scrape(t, h)
	wantLines(t, got,
		`drawbridge_http_abandoned_total{route="POST /v1/verdicts"} 1`,
		`drawbridge_http_abandoned_total{route="POST /v1/scans"} 1`,
		`drawbridge_http_requests_total{route="GET /v1/findings/{id}",code="404"} 1`,
		// Its time still counts towards latency.
		`drawbridge_http_request_duration_seconds_count{route="POST /v1/verdicts"} 1`,
		`drawbridge_ingest_duration_seconds_count{size="le_10k",result="abandoned"} 1`,
	)
	if strings.Contains(got, `code="500"`) {
		t.Errorf("an abandoned request was counted as a server error:\n%s", got)
	}
	if strings.Contains(log.String(), "level=ERROR") || strings.Count(log.String(), "status=499") != 2 ||
		strings.Count(log.String(), "abandoned by the client") != 2 {
		t.Errorf("abandoned requests are logged at info, as 499:\n%s", log.String())
	}
}

// brokenPipe is a connection the client has closed.
type brokenPipe struct{ httptest.ResponseRecorder }

func (b *brokenPipe) Write([]byte) (int, error) { return 0, errors.New("write: broken pipe") }

func TestAnswerWriteFailures(t *testing.T) {
	var log strings.Builder
	now := time.Now()
	srv, _ := limitServer(t, &fakeStore{}, &now, &log, 0)

	// The client left while the answer was being written: not our fault.
	srv.writeJSON(&brokenPipe{*httptest.NewRecorder()}, http.StatusOK, map[string]int{"open": 1})
	if strings.Contains(log.String(), "level=ERROR") || !strings.Contains(log.String(), "went away") {
		t.Errorf("a failed write is the client leaving:\n%s", log.String())
	}

	// A value that cannot be encoded is ours: a 500, logged as an error,
	// and not a 200 with half a body.
	log.Reset()
	rec := httptest.NewRecorder()
	srv.writeJSON(rec, http.StatusOK, map[string]any{"bad": make(chan int)})
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "internal error") ||
		!strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("an unencodable answer: %d %q\n%s", rec.Code, rec.Body.String(), log.String())
	}
}

// When the server's own deadline passes, the request is a real failure:
// counted, and logged as an error.
func TestTheServersDeadlineIsAFailure(t *testing.T) {
	now := time.Now()
	var log strings.Builder
	st := &fakeStore{hang: true}
	_, h := limitServer(t, st, &now, &log, 20*time.Millisecond)
	rec := call(h, limitReader, "GET", "/v1/summary")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("past the deadline: %d", rec.Code)
	}
	wantLines(t, scrape(t, h), `drawbridge_http_requests_total{route="GET /v1/summary",code="500"} 1`)
	if !strings.Contains(log.String(), "level=ERROR") || strings.Contains(log.String(), "status=499") {
		t.Errorf("a timeout is an error, not an abandoned request:\n%s", log.String())
	}
}
