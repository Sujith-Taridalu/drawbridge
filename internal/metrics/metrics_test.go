package metrics

import (
	"crypto/x509"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func render(t *testing.T, r *Registry) string {
	t.Helper()
	var b strings.Builder
	if _, err := r.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestExposition(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("demo_requests_total", "Requests.", "route", "code")
	c.Inc("GET /v1/x", "200")
	c.Inc("GET /v1/x", "200")
	c.Add(3, "POST /v1/y", "403")
	g := r.Gauge("demo_in_flight", "In flight.")
	g.Set(2)
	g.Add(-1)
	h := r.Histogram("demo_seconds", "Durations.", []float64{0.1, 1}, "route")
	h.Observe(0.05, "a")
	h.Observe(0.1, "a") // a bound is inclusive: this lands in le="0.1"
	h.Observe(5, "a")
	r.GaugeFunc("demo_expiry_seconds", "Expiry.", func() float64 { return 42.5 })

	want := `# HELP demo_expiry_seconds Expiry.
# TYPE demo_expiry_seconds gauge
demo_expiry_seconds 42.5
# HELP demo_in_flight In flight.
# TYPE demo_in_flight gauge
demo_in_flight 1
# HELP demo_requests_total Requests.
# TYPE demo_requests_total counter
demo_requests_total{route="GET /v1/x",code="200"} 2
demo_requests_total{route="POST /v1/y",code="403"} 3
# HELP demo_seconds Durations.
# TYPE demo_seconds histogram
demo_seconds_bucket{route="a",le="0.1"} 2
demo_seconds_bucket{route="a",le="1"} 2
demo_seconds_bucket{route="a",le="+Inf"} 3
demo_seconds_sum{route="a"} 5.15
demo_seconds_count{route="a"} 3
`
	if got := render(t, r); got != want {
		t.Errorf("exposition:\n%s\nwant:\n%s", got, want)
	}
}

func TestUnlabelledHistogramAndSpecialValues(t *testing.T) {
	r := NewRegistry()
	r.Histogram("demo_seconds", "x", []float64{1}).Observe(math.Inf(1))
	r.CounterFunc("demo_total", "x", func() float64 { return 3 })
	g := r.Gauge("demo_gauge", "x", "v")
	g.Set(math.NaN(), "nan")
	g.Set(math.Inf(-1), "neg")
	got := render(t, r)
	for _, want := range []string{
		`demo_seconds_bucket{le="1"} 0`, `demo_seconds_bucket{le="+Inf"} 1`, "demo_seconds_sum +Inf", "demo_seconds_count 1",
		"# TYPE demo_total counter\ndemo_total 3", `demo_gauge{v="nan"} NaN`, `demo_gauge{v="neg"} -Inf`,
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestEscaping(t *testing.T) {
	r := NewRegistry()
	r.Counter("demo_total", "Help with \\ and\na newline.", "v").Inc("quote \" back \\ nl \n")
	got := render(t, r)
	for _, want := range []string{
		`# HELP demo_total Help with \\ and\na newline.`,
		`demo_total{v="quote \" back \\ nl \n"} 1`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestSeriesAreBounded(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("demo_total", "x", "path")
	for i := 0; i < maxSeries+50; i++ {
		c.Inc(strings.Repeat("p", i+1))
	}
	got := render(t, r)
	if n := strings.Count(got, "demo_total{"); n != maxSeries+1 {
		t.Errorf("%d series, want %d (the cap plus one overflow series)", n, maxSeries+1)
	}
	if !strings.Contains(got, `demo_total{path="overflow"} 50`) {
		t.Error("the series past the cap were not counted under overflow")
	}
}

func TestMisuseIsCaughtAtRegistration(t *testing.T) {
	for name, f := range map[string]func(r *Registry){
		"bad name":        func(r *Registry) { r.Counter("bad-name", "x") },
		"bad label":       func(r *Registry) { r.Counter("x_total", "x", "bad-label") },
		"reserved le":     func(r *Registry) { r.Histogram("x", "x", []float64{1}, "le") },
		"duplicate":       func(r *Registry) { r.Counter("x_total", "x"); r.Gauge("x_total", "x") },
		"unsorted bounds": func(r *Registry) { r.Histogram("x", "x", []float64{1, 0.5}) },
		"repeated bound":  func(r *Registry) { r.Histogram("x", "x", []float64{1, 1}) },
		"label count":     func(r *Registry) { r.Counter("x_total", "x", "a").Inc() },
		"negative count":  func(r *Registry) { r.Counter("x_total", "x").Add(-1) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			f(NewRegistry())
		}()
	}
}

func TestConcurrentUse(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("demo_total", "x", "k")
	h := r.Histogram("demo_seconds", "x", LatencyBuckets, "k")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.Inc("a")
				h.Observe(0.02, "a")
				_ = render(t, r)
			}
		}()
	}
	wg.Wait()
	if got := render(t, r); !strings.Contains(got, `demo_total{k="a"} 8000`) || !strings.Contains(got, `demo_seconds_count{k="a"} 8000`) {
		t.Errorf("lost updates:\n%s", got)
	}
}

func TestRegisterProcess(t *testing.T) {
	r := NewRegistry()
	cert := &x509.Certificate{NotBefore: time.Unix(1000, 0), NotAfter: time.Unix(4600, 0)}
	RegisterProcess(r, func() *x509.Certificate { return cert })
	got := render(t, r)
	for _, want := range []string{"drawbridge_svid_issued_timestamp_seconds 1000\n", "drawbridge_svid_expiry_timestamp_seconds 4600\n", "drawbridge_goroutines "} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	cert = &x509.Certificate{NotBefore: time.Unix(2000, 0), NotAfter: time.Unix(5600, 0)} // renewed
	if !strings.Contains(render(t, r), "drawbridge_svid_expiry_timestamp_seconds 5600\n") {
		t.Error("expiry is not read at scrape time")
	}
}

func TestHandler(t *testing.T) {
	r := NewRegistry()
	r.Counter("demo_total", "x").Inc()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Header().Get("Content-Type") != ContentType || !strings.Contains(rec.Body.String(), "demo_total 1") {
		t.Errorf("%q %q", rec.Header().Get("Content-Type"), rec.Body.String())
	}
}
