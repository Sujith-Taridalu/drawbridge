// Package metrics is a small Prometheus exposition: counters, gauges and
// histograms with fixed buckets, written in the text format (version 0.0.4)
// that Prometheus scrapes. It exists instead of the official client library
// to keep the service at one dependency; see DESIGN.md, "Metrics".
//
// Metric and label names are fixed when a metric is registered, and label
// values come from the code (route patterns, status codes, results), never
// from callers, so the number of series stays small. A metric still stops
// adding series past maxSeries and counts the rest under "overflow".
package metrics

import (
	"bufio"
	"crypto/x509"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// maxSeries bounds each metric's label combinations. Ours stay far below
// it; it is there so a mistake (a raw path as a label value, say) costs
// one overflow series instead of unbounded memory.
const maxSeries = 500

var (
	nameRE  = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// Registry holds metrics and writes them out.
type Registry struct {
	mu       sync.Mutex
	families map[string]family
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{families: map[string]family{}} }

type family interface {
	write(w *bufio.Writer)
}

// register panics on a bad or duplicate name: that is a programming error,
// found by the first test that builds the metrics.
func (r *Registry) register(name string, labels []string, f family) {
	if !nameRE.MatchString(name) {
		panic("metrics: invalid metric name " + strconv.Quote(name))
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) || l == "le" {
			panic("metrics: invalid label name " + strconv.Quote(l))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.families[name]; dup {
		panic("metrics: " + name + " registered twice")
	}
	r.families[name] = f
}

// WriteTo writes every metric, sorted by name, in the text format.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	names := make([]string, 0, len(r.families))
	for n := range r.families {
		names = append(names, n)
	}
	fams := make([]family, 0, len(names))
	sort.Strings(names)
	for _, n := range names {
		fams = append(fams, r.families[n])
	}
	r.mu.Unlock()

	cw := &countingWriter{w: w}
	bw := bufio.NewWriter(cw)
	for _, f := range fams {
		f.write(bw)
	}
	err := bw.Flush()
	return cw.n, err
}

// ContentType is what Prometheus expects for the text format.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Handler serves the registry. Who may read it is decided by the caller's
// middleware, not here.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = r.WriteTo(w)
	})
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// vec is the label handling shared by counters, gauges and histograms.
type vec[S any] struct {
	name, help, kind string
	labels           []string
	newSeries        func() *S

	mu     sync.Mutex
	series map[string]*S // keyed by the rendered label set
}

func (v *vec[S]) get(values []string) *S {
	if len(values) != len(v.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", v.name, len(v.labels), len(values)))
	}
	key := renderLabels(v.labels, values)
	v.mu.Lock()
	defer v.mu.Unlock()
	if s, ok := v.series[key]; ok {
		return s
	}
	if len(v.series) >= maxSeries {
		over := make([]string, len(values))
		for i := range over {
			over[i] = "overflow"
		}
		key = renderLabels(v.labels, over)
		if s, ok := v.series[key]; ok {
			return s
		}
	}
	s := v.newSeries()
	v.series[key] = s
	return s
}

// each calls f for every series, sorted by label set, under the lock.
func (v *vec[S]) each(f func(labels string, s *S)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	keys := make([]string, 0, len(v.series))
	for k := range v.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f(k, v.series[k])
	}
}

func (v *vec[S]) header(w *bufio.Writer) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", v.name, escapeHelp(v.help), v.name, v.kind)
}

// Counter only goes up. Add panics on a negative value.
type Counter struct{ vec[float64] }

// Counter registers a counter. Names end in _total by convention.
func (r *Registry) Counter(name, help string, labels ...string) *Counter {
	c := &Counter{vec[float64]{name: name, help: help, kind: "counter", labels: labels,
		newSeries: func() *float64 { return new(float64) }, series: map[string]*float64{}}}
	r.register(name, labels, c)
	return c
}

// Inc adds one to the series with these label values.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Add adds v to the series with these label values.
func (c *Counter) Add(v float64, values ...string) {
	if v < 0 || math.IsNaN(v) {
		panic("metrics: counters only go up")
	}
	s := c.get(values)
	c.mu.Lock()
	*s += v
	c.mu.Unlock()
}

func (c *Counter) write(w *bufio.Writer) {
	c.header(w)
	c.each(func(labels string, s *float64) { writeSample(w, c.name, labels, *s) })
}

// Gauge goes up and down.
type Gauge struct{ vec[float64] }

// Gauge registers a gauge.
func (r *Registry) Gauge(name, help string, labels ...string) *Gauge {
	g := &Gauge{vec[float64]{name: name, help: help, kind: "gauge", labels: labels,
		newSeries: func() *float64 { return new(float64) }, series: map[string]*float64{}}}
	r.register(name, labels, g)
	return g
}

// Set sets the series with these label values.
func (g *Gauge) Set(v float64, values ...string) {
	s := g.get(values)
	g.mu.Lock()
	*s = v
	g.mu.Unlock()
}

// Add adds v (which may be negative) to the series with these label values.
func (g *Gauge) Add(v float64, values ...string) {
	s := g.get(values)
	g.mu.Lock()
	*s += v
	g.mu.Unlock()
}

func (g *Gauge) write(w *bufio.Writer) {
	g.header(w)
	g.each(func(labels string, s *float64) { writeSample(w, g.name, labels, *s) })
}

// funcMetric is a value read when the registry is written: database pool
// state and certificate expiry are already kept elsewhere, so copying them
// into a gauge on a timer would only make them stale.
type funcMetric struct {
	name, help, kind string
	read             func() float64
}

// GaugeFunc registers a gauge whose value read returns at scrape time.
func (r *Registry) GaugeFunc(name, help string, read func() float64) {
	r.register(name, nil, &funcMetric{name, help, "gauge", read})
}

// CounterFunc registers a counter kept elsewhere; read must never decrease.
func (r *Registry) CounterFunc(name, help string, read func() float64) {
	r.register(name, nil, &funcMetric{name, help, "counter", read})
}

func (f *funcMetric) write(w *bufio.Writer) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.name, escapeHelp(f.help), f.name, f.kind)
	writeSample(w, f.name, "", f.read())
}

// Histogram counts observations into fixed buckets.
type Histogram struct {
	vec[histSeries]
	bounds []float64
}

type histSeries struct {
	counts []uint64 // per bucket, not cumulative; the last is +Inf
	sum    float64
	count  uint64
}

// Histogram registers a histogram with these bucket upper bounds, which
// must increase. A +Inf bucket is always added.
func (r *Registry) Histogram(name, help string, bounds []float64, labels ...string) *Histogram {
	if len(bounds) == 0 || !sort.Float64sAreSorted(bounds) {
		panic("metrics: " + name + " needs increasing bucket bounds")
	}
	for i := 1; i < len(bounds); i++ {
		if bounds[i] == bounds[i-1] {
			panic("metrics: " + name + " has a repeated bucket bound")
		}
	}
	h := &Histogram{bounds: bounds}
	h.vec = vec[histSeries]{name: name, help: help, kind: "histogram", labels: labels,
		newSeries: func() *histSeries { return &histSeries{counts: make([]uint64, len(bounds)+1)} },
		series:    map[string]*histSeries{}}
	r.register(name, labels, h)
	return h
}

// Observe records v in the series with these label values.
func (h *Histogram) Observe(v float64, values ...string) {
	s := h.get(values)
	i := sort.SearchFloat64s(h.bounds, v) // first bound >= v: "le" is inclusive
	h.mu.Lock()
	s.counts[i]++
	s.sum += v
	s.count++
	h.mu.Unlock()
}

func (h *Histogram) write(w *bufio.Writer) {
	h.header(w)
	h.each(func(labels string, s *histSeries) {
		var cum uint64
		for i, b := range h.bounds {
			cum += s.counts[i]
			writeSample(w, h.name+"_bucket", withLabel(labels, "le", formatFloat(b)), float64(cum))
		}
		writeSample(w, h.name+"_bucket", withLabel(labels, "le", "+Inf"), float64(s.count))
		writeSample(w, h.name+"_sum", labels, s.sum)
		writeSample(w, h.name+"_count", labels, float64(s.count))
	})
}

// RegisterProcess adds the metrics both binaries share: when the current
// certificate expires, and the number of goroutines, which grows without
// bound if something leaks or every request is stuck.
func RegisterProcess(reg *Registry, cert func() *x509.Certificate) {
	reg.GaugeFunc("drawbridge_svid_expiry_timestamp_seconds",
		"When this process's current X.509-SVID expires, in seconds since the Unix epoch.",
		func() float64 { return float64(cert().NotAfter.Unix()) })
	// With both ends, an alert can say "renewal is overdue" whatever the
	// lifetime: SPIRE renews at half of it.
	reg.GaugeFunc("drawbridge_svid_issued_timestamp_seconds",
		"When this process's current X.509-SVID became valid, in seconds since the Unix epoch.",
		func() float64 { return float64(cert().NotBefore.Unix()) })
	reg.GaugeFunc("drawbridge_goroutines", "Goroutines in this process.",
		func() float64 { return float64(runtime.NumGoroutine()) })
}

// LatencyBuckets suit request durations in seconds. 0.3 is there for the
// verdict latency objective (DESIGN.md, "Service level objectives").
var LatencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.3, 1, 3, 10, 30}

// renderLabels turns names and values into the {a="x",b="y"} form.
func renderLabels(names, values []string) string {
	if len(names) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n)
		b.WriteString(`="`)
		b.WriteString(escapeLabel(values[i]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// withLabel adds one more label to an already rendered set.
func withLabel(labels, name, value string) string {
	extra := name + `="` + escapeLabel(value) + `"`
	if labels == "" {
		return "{" + extra + "}"
	}
	return labels[:len(labels)-1] + "," + extra + "}"
}

func writeSample(w *bufio.Writer, name, labels string, v float64) {
	w.WriteString(name)
	w.WriteString(labels)
	w.WriteByte(' ')
	w.WriteString(formatFloat(v))
	w.WriteByte('\n')
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// The text format escapes backslash and newline in help text, and also the
// double quote in label values.
var (
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)

func escapeHelp(s string) string  { return helpEscaper.Replace(s) }
func escapeLabel(s string) string { return labelEscaper.Replace(s) }
