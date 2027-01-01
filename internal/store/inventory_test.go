package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

const (
	reporterA = "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-inventory"
	reporterB = "spiffe://other.internal/ns/drawbridge-system/sa/drawbridge-inventory"
)

func running(digests ...string) InventoryReport {
	rep := InventoryReport{Pods: 10, Unpinned: 2}
	for _, d := range digests {
		rep.Images = append(rep.Images, RunningImage{Digest: d, Repositories: []string{"ghcr.io/acme/web"},
			Namespaces: []string{"shop"}, NamespaceCount: 1, Pods: 1})
	}
	return rep
}

func replace(t *testing.T, p *Postgres, reporter string, rep InventoryReport, at time.Time) InventoryChange {
	t.Helper()
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	ch, err := p.ReplaceInventory(context.Background(), reporter, rep, Actor{ID: reporter, RequestID: "r"}, at)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

// everything is a view that counts every inventory and every scan.
var everything = Current{ScannedSince: t0.AddDate(-1, 0, 0), ReportedSince: t0.AddDate(-1, 0, 0)}

func digestsOf(t *testing.T, p *Postgres, cur Current, state string) []string {
	t.Helper()
	es, total, err := p.Inventory(context.Background(), cur, state, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != len(es) {
		t.Fatalf("total %d, listed %d", total, len(es))
	}
	out := []string{}
	for _, e := range es {
		out = append(out, e.Digest)
	}
	return out
}

func TestAReportReplacesItsReportersList(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	a, b, c := digestOf("a"), digestOf("b"), digestOf("c")

	if ch := replace(t, p, reporterA, running(a, b), t0); ch != (InventoryChange{Running: 2, Added: 2}) {
		t.Errorf("first report: %+v", ch)
	}
	replace(t, p, reporterB, running(c), t0)
	// b keeps running and c starts: a stops. Reporter B's list is its own.
	if ch := replace(t, p, reporterA, running(b, c), t0.Add(time.Minute)); ch != (InventoryChange{Running: 2, Added: 1, Removed: 1}) {
		t.Errorf("second report: %+v", ch)
	}
	es, _, err := p.Inventory(ctx, everything, "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	type row struct{ reporter, digest string }
	got := map[row]InventoryEntry{}
	for _, e := range es {
		got[row{e.Reporter, e.Digest}] = e
	}
	if len(got) != 3 {
		t.Fatalf("inventory = %+v, want b and c from A, c from B", es)
	}
	if e := got[row{reporterA, b}]; !e.FirstSeen.Equal(t0) || !e.ReportedAt.Equal(t0.Add(time.Minute)) {
		t.Errorf("b: first seen %v, reported %v; want it first seen at the first report", e.FirstSeen, e.ReportedAt)
	}
	if e := got[row{reporterA, c}]; !e.FirstSeen.Equal(t0.Add(time.Minute)) || e.Repositories[0] != "ghcr.io/acme/web" ||
		!slices.Equal(e.Namespaces, []string{"shop"}) {
		t.Errorf("c from A = %+v", e)
	}
	if _, ok := got[row{reporterB, c}]; !ok {
		t.Error("reporter A's report removed reporter B's row")
	}

	// Nothing running is a report too.
	if ch := replace(t, p, reporterA, InventoryReport{}, t0.Add(2*time.Minute)); ch != (InventoryChange{Removed: 2}) {
		t.Errorf("empty report: %+v", ch)
	}
	if ds := digestsOf(t, p, everything, ""); !slices.Equal(ds, []string{c}) {
		t.Errorf("after the empty report: %v, want only B's", ds)
	}
}

// A report that changes nothing is a heartbeat, not an event; one that
// starts or stops a digest is recorded, with who said so.
func TestOnlyAChangedInventoryIsAudited(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	head, err := p.AuditHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a, b := digestOf("a"), digestOf("b")
	replace(t, p, reporterA, running(a), t0)
	replace(t, p, reporterA, running(a), t0.Add(time.Minute))
	replace(t, p, reporterA, running(a), t0.Add(2*time.Minute))
	replace(t, p, reporterA, running(b), t0.Add(3*time.Minute))

	evs, err := p.AuditEvents(ctx, head.Seq, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("%d events, want 2 (the first report and the change): %+v", len(evs), evs)
	}
	var d struct {
		Running, Added, Removed int
		AddedDigests            []string `json:"added_digests"`
		RemovedDigests          []string `json:"removed_digests"`
	}
	if err := json.Unmarshal([]byte(evs[1].Details), &d); err != nil {
		t.Fatal(err)
	}
	if evs[1].Kind != "inventory.changed" || evs[1].Actor != reporterA || d.Running != 1 || d.Added != 1 || d.Removed != 1 ||
		!slices.Equal(d.AddedDigests, []string{b}) || !slices.Equal(d.RemovedDigests, []string{a}) {
		t.Errorf("event = %+v, details %+v", evs[1], d)
	}

	// The event names at most maxEventDigests digests; the counts are whole.
	many := []string{}
	for i := range maxEventDigests + 5 {
		many = append(many, fmt.Sprintf("sha256:%064x", i))
	}
	replace(t, p, reporterA, running(many...), t0.Add(4*time.Minute))
	evs, _ = p.AuditEvents(ctx, head.Seq, 100)
	if err := json.Unmarshal([]byte(evs[len(evs)-1].Details), &d); err != nil || d.Added != len(many) || len(d.AddedDigests) != maxEventDigests {
		t.Errorf("large change: %+v (%v)", d, err)
	}
}

// Two reports from one reporter at once must not mix: the list is always
// one of them, whole.
func TestConcurrentReportsDoNotMix(t *testing.T) {
	p := testStore(t)
	sets := [][]string{{digestOf("a"), digestOf("b")}, {digestOf("c"), digestOf("d"), digestOf("e")}}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep := running(sets[i%2]...)
			if _, err := p.ReplaceInventory(context.Background(), reporterA, rep, Actor{ID: reporterA}, t0.Add(time.Duration(i)*time.Second)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	got := digestsOf(t, p, everything, "")
	if !slices.Equal(got, sets[0]) && !slices.Equal(got, sets[1]) {
		t.Errorf("inventory = %v, want one report whole", got)
	}
}

// The blind spot the inventory closes: a release that still runs but has
// not been rescanned used to drop out of the default view.
func TestARunningImageStaysInView(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	old, gone := release("a"), release("b")
	unscanned := digestOf("c")
	ingest(t, p, "trivy", t0, old, vuln(old, "CVE-2023-4911", "libc6", finding.High))
	ingest(t, p, "trivy", t0, gone, vuln(gone, "CVE-2023-4911", "libc6", finding.High))
	now := t0.AddDate(0, 0, 10)
	view := Current{ScannedSince: now.AddDate(0, 0, -7), ReportedSince: now.Add(-10 * time.Minute)}
	list := func() int {
		t.Helper()
		_, total, err := p.ListFindings(ctx, Filter{Status: "open", Limit: 10, Current: &view})
		if err != nil {
			t.Fatal(err)
		}
		return total
	}
	if n := list(); n != 0 {
		t.Fatalf("before any inventory: %d findings in view, want 0 (both releases are stale)", n)
	}

	replace(t, p, reporterA, running(old.Digest, unscanned), now.Add(-time.Minute))
	if n := list(); n != 1 {
		t.Errorf("with the old release running: %d findings in view, want 1", n)
	}
	sum, err := p.Summary(ctx, now, &view)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Open != 1 || sum.StaleImageAssets != 1 || sum.RunningImages != 2 || sum.RunningStale != 1 ||
		sum.RunningUnscanned != 1 || sum.InventoryReportedAt == nil || !sum.InventoryReportedAt.Equal(now.Add(-time.Minute)) {
		t.Errorf("summary = %+v; want 1 open (the running release), 1 stale image (the gone one), 2 running, 1 stale, 1 unscanned", sum)
	}
	if ds := digestsOf(t, p, view, "unscanned"); !slices.Equal(ds, []string{unscanned}) {
		t.Errorf("unscanned = %v", ds)
	}
	if ds := digestsOf(t, p, view, "stale"); !slices.Equal(ds, []string{old.Digest}) {
		t.Errorf("stale = %v", ds)
	}
	// Unscanned first, then stale: the order to rescan in.
	if ds := digestsOf(t, p, view, ""); !slices.Equal(ds, []string{unscanned, old.Digest}) {
		t.Errorf("all = %v", ds)
	}

	// A rescan makes it current by scan age.
	ingest(t, p, "trivy", now, old, vuln(old, "CVE-2023-4911", "libc6", finding.High))
	if ds := digestsOf(t, p, view, "current"); !slices.Equal(ds, []string{old.Digest}) {
		t.Errorf("after a rescan, current = %v", ds)
	}
	es, _, _ := p.Inventory(ctx, view, "current", 10, 0)
	if len(es) != 1 || es[0].ScannedAt == nil || !es[0].ScannedAt.Equal(now) {
		t.Errorf("after a rescan: %+v", es)
	}

	// An inventory nobody has renewed counts for nothing: the reporter may
	// be gone, and what it last said is no longer known to be true.
	later := Current{ScannedSince: view.ScannedSince.AddDate(0, 0, 8), ReportedSince: now.Add(time.Hour)}
	if ds := digestsOf(t, p, later, ""); len(ds) != 0 {
		t.Errorf("a lapsed inventory still lists %v", ds)
	}
	view = later
	if n := list(); n != 0 {
		t.Errorf("with a lapsed inventory: %d findings in view, want 0", n)
	}
	if sum, _ := p.Summary(ctx, now.AddDate(0, 0, 8), &later); sum.Open != 0 || sum.RunningImages != 0 || sum.StaleImageAssets != 2 {
		t.Errorf("summary with a lapsed inventory = %+v", sum)
	}
}

func TestTheInventoryIsPaged(t *testing.T) {
	p := testStore(t)
	var ds []string
	for i := range 5 {
		ds = append(ds, fmt.Sprintf("sha256:%064x", i))
	}
	replace(t, p, reporterA, running(ds...), t0)
	es, total, err := p.Inventory(context.Background(), everything, "", 2, 2)
	if err != nil || total != 5 || len(es) != 2 || es[0].Digest != ds[2] {
		t.Errorf("page = %+v, total %d, %v", es, total, err)
	}
	if es, total, _ := p.Inventory(context.Background(), everything, "", 2, 10); total != 5 || len(es) != 0 {
		t.Errorf("past the end: %d listed, total %d", len(es), total)
	}
	// The total counts what the pages list, state filter included.
	for _, state := range InventoryStates {
		es, total, err := p.Inventory(context.Background(), everything, state, 10, 0)
		if err != nil || total != len(es) {
			t.Errorf("%s: %d listed, total %d, %v", state, len(es), total, err)
		}
	}
}

// The table's own checks hold even if a caller skips Validate.
func TestTheInventoryTablesRefuseBadRows(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	for name, img := range map[string]RunningImage{
		"bad digest":   {Digest: "sha256:x", Namespaces: []string{"a"}, NamespaceCount: 1, Pods: 1},
		"no namespace": {Digest: digestOf("a"), Namespaces: []string{}, NamespaceCount: 0, Pods: 1},
		"no pods":      {Digest: digestOf("a"), Namespaces: []string{"a"}, NamespaceCount: 1, Pods: 0},
	} {
		rep := InventoryReport{Pods: 1, Images: []RunningImage{img}}
		if _, err := p.ReplaceInventory(ctx, reporterA, rep, Actor{ID: reporterA}, t0); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
}
