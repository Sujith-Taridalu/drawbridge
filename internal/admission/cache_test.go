package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
)

var errDown = unavailableError{errors.New("Drawbridge API unreachable: connection refused")}

// cacheAt is a cache over src whose clock is *now.
func cacheAt(src Verdicts, now *time.Time) *Cache {
	c := NewCache(src, time.Minute)
	c.now = func() time.Time { return *now }
	return c
}

func TestTheCacheAnswersOnlyWhenTheAPICannot(t *testing.T) {
	now := time.Now()
	src := allow(d1)
	c := cacheAt(src, &now)
	ask := func() (Verdict, error) {
		v, err := c.Verdicts(context.Background(), []string{d1}, Admission{})
		return v[d1], err
	}

	if v, err := ask(); err != nil || !v.Allowed || v.Cached {
		t.Fatalf("with the API up: %+v, %v", v, err)
	}
	src.err = errDown
	now = now.Add(30 * time.Second)
	v, err := ask()
	if err != nil || !v.Allowed || !v.Cached || v.Age != 30*time.Second {
		t.Errorf("30 s into an outage: %+v, %v", v, err)
	}
	if len(src.asked) != 2 {
		t.Errorf("the API was asked %d times; the cache must never answer instead of asking", len(src.asked))
	}

	// Using a verdict does not renew it: 60 s after the API gave it, it
	// is gone, however often it was used.
	now = now.Add(30 * time.Second)
	if _, err := ask(); !errors.Is(err, errDown) {
		t.Errorf("60 s after the API's answer: err = %v, want the API's error", err)
	}

	// Once the API answers again, its answer is used and kept afresh.
	src.err = nil
	if v, err := ask(); err != nil || v.Cached {
		t.Errorf("with the API back: %+v, %v", v, err)
	}
}

func TestTheCacheKeepsDenialsToo(t *testing.T) {
	now := time.Now()
	src := &fakeVerdicts{verdicts: map[string]Verdict{d1: {Digest: d1, Reasons: []string{"known exploited (KEV)"}}}}
	c := cacheAt(src, &now)
	req := fixture(t, "pod-create.json")
	req.Object = []byte(`{"spec": {"containers": [{"image": "r@` + d1 + `"}]}}`)
	Decide(context.Background(), req, c, Enforce)
	src.err = errDown
	d := Decide(context.Background(), req, c, Enforce)
	if d.Response.Allowed || !strings.Contains(d.Response.Status.Message, "known exploited (KEV)") {
		t.Errorf("a cached denial must deny with its reasons: %+v", d.Response)
	}
}

func TestTheCacheNeverOverrulesTheAPIsAnswer(t *testing.T) {
	now := time.Now()
	src := allow(d1)
	c := cacheAt(src, &now)
	_, _ = c.Verdicts(context.Background(), []string{d1}, Admission{})

	// The API answered, and refused: say, the webhook lost its role.
	src.err = errors.New("Drawbridge API answered 403: may not call POST /v1/verdicts")
	if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); err == nil {
		t.Error("a refusal from the API was overruled by the cache")
	}

	// A pod partly covered is not decided from the cache.
	src.err = errDown
	if _, err := c.Verdicts(context.Background(), []string{d1, d2}, Admission{}); !errors.Is(err, errDown) {
		t.Errorf("one image cached, one not: err = %v", err)
	}

	// A clock that went backwards does not make a verdict live longer.
	now = now.Add(-time.Second)
	if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); !errors.Is(err, errDown) {
		t.Errorf("a verdict from the future was used: err = %v", err)
	}
}

func TestTheCacheIsBounded(t *testing.T) {
	now := time.Now()
	src := &fakeVerdicts{verdicts: map[string]Verdict{}}
	for i := 0; i < maxCached; i++ {
		d := fmt.Sprintf("sha256:%064x", i)
		src.verdicts[d] = Verdict{Digest: d, Allowed: true}
	}
	c := cacheAt(src, &now)
	_, _ = c.Verdicts(context.Background(), nil, Admission{})

	src.verdicts = map[string]Verdict{d1: {Digest: d1, Allowed: true}}
	_, _ = c.Verdicts(context.Background(), []string{d1}, Admission{})
	if len(c.entries) != maxCached || c.entries[d1].at != (time.Time{}) {
		t.Errorf("a full cache took a new verdict: %d entries", len(c.entries))
	}

	// Once the old verdicts have expired they make room.
	now = now.Add(time.Minute)
	_, _ = c.Verdicts(context.Background(), []string{d1}, Admission{})
	if len(c.entries) != 1 || c.entries[d1].at != now {
		t.Errorf("expired verdicts were not cleared: %d entries", len(c.entries))
	}

	// A verdict with thousands of reasons keeps what a message can show.
	many := make([]string, 5000)
	for i := range many {
		many[i] = fmt.Sprintf("CVE-2024-%05d in some-package-name: risk 95.0 > 80", i)
	}
	src.verdicts = map[string]Verdict{d2: {Digest: d2, Reasons: many}}
	_, _ = c.Verdicts(context.Background(), []string{d2}, Admission{})
	kept := c.entries[d2].verdict.Reasons
	if n := len(strings.Join(kept, "; ")); n > maxMessageLen+100 || !strings.HasPrefix(kept[len(kept)-1], "and ") {
		t.Errorf("kept %d bytes of reasons, ending %q", n, kept[len(kept)-1])
	}
}

// A pod decided from the cache says so: to the deployer, in the API
// server's audit log (the API recorded nothing), in the webhook's metrics
// and its log; and the failed call still counts against availability.
func TestAPodDecidedFromTheCacheSaysSo(t *testing.T) {
	reg := metrics.NewRegistry()
	m := NewMetrics(reg)
	now := time.Now()
	src := allow(d1, d2)
	var log strings.Builder
	h := &Handler{Verdicts: cacheAt(m.Instrument(src), &now), Mode: Enforce, Timeout: time.Second,
		Log: slog.New(slog.NewJSONHandler(&log, nil)), Metrics: m}
	body, _ := os.ReadFile("testdata/pod-create.json")
	send := func() string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/validate", bytes.NewReader(body)))
		return rec.Body.String()
	}
	if out := send(); strings.Contains(out, "verdicts") || strings.Contains(out, "warnings") {
		t.Errorf("an answer from the API was marked: %s", out)
	}
	src.err = errDown
	now = now.Add(42 * time.Second)
	out := send()
	for _, want := range []string{`"allowed":true`, `"verdicts":"cache"`,
		"could not answer; 3 image(s) decided from verdicts up to 42s old"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if !strings.Contains(log.String(), `"cached":3`) {
		t.Errorf("the decision log does not say the cache was used:\n%s", log.String())
	}
	var b strings.Builder
	reg.WriteTo(&b)
	for _, want := range []string{
		`drawbridge_webhook_admissions_from_cache_total{decision="allow",mode="enforce"} 1`,
		`drawbridge_webhook_admissions_total{decision="allow",mode="enforce"} 2`,
		`drawbridge_webhook_verdict_requests_total{result="error"} 1`,
	} {
		if !strings.Contains(b.String(), want+"\n") {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}
