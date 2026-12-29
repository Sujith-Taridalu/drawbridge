package store

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// These are integration tests: they run against a real Postgres so that the
// SQL itself is tested, not a stand-in for it. Point DRAWBRIDGE_TEST_DSN at
// an empty throwaway database to run them; without it they are skipped.
//
//	DRAWBRIDGE_TEST_DSN='postgres://drawbridge@127.0.0.1:5432/drawbridge_test?sslmode=disable' go test ./internal/store/

func testStore(t *testing.T) *Postgres {
	t.Helper()
	dsn := os.Getenv("DRAWBRIDGE_TEST_DSN")
	if dsn == "" {
		t.Skip("DRAWBRIDGE_TEST_DSN not set; skipping Postgres integration test")
	}
	ctx := context.Background()
	p, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if err := Migrate(ctx, p.DB()); err != nil {
		t.Fatal(err)
	}
	// Every test starts from empty tables.
	if _, err := p.DB().ExecContext(ctx, `TRUNCATE scans, findings RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	return p
}

var (
	t0    = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	image = finding.Asset{Type: finding.AssetImage, Name: "registry.example.com/web/nginx:stable", Digest: "sha256:aaa"}
)

func vuln(asset finding.Asset, cve, pkg string, sev finding.Severity) finding.Finding {
	f := finding.Finding{
		Kind: finding.KindVulnerability, AssetType: asset.Type, Asset: asset.Name,
		VulnID: cve, CVEs: []string{cve}, Component: pkg, Title: cve + " in " + pkg, Severity: sev,
	}
	f.Normalize()
	return f
}

// ingest is a shorthand that fails the test on error.
func ingest(t *testing.T, p *Postgres, source string, at time.Time, asset finding.Asset, fs ...finding.Finding) ScanSummary {
	t.Helper()
	sum, err := p.IngestScan(context.Background(), ScanInput{
		Source: source, PayloadSHA256: "test", ReceivedAt: at,
		Assets: []finding.Asset{asset}, Findings: fs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func openCount(t *testing.T, p *Postgres) int {
	t.Helper()
	_, total, err := p.ListFindings(context.Background(), Filter{Status: "open", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	return total
}

func TestIngestLifecycle(t *testing.T) {
	p := testStore(t)
	glibc := vuln(image, "CVE-2023-4911", "libc6", finding.High)
	curl := vuln(image, "CVE-2023-38545", "libcurl4", finding.Critical)
	apt := vuln(image, "CVE-2011-3374", "apt", finding.Low)

	// First scan: everything is new.
	sum := ingest(t, p, "trivy", t0, image, glibc, curl, apt)
	if sum.New != 3 || sum.Reopened != 0 || sum.Resolved != 0 {
		t.Fatalf("first scan: %+v", sum)
	}

	// Same scan again: nothing changes. Ingestion is idempotent by content.
	sum = ingest(t, p, "trivy", t0.Add(time.Hour), image, glibc, curl, apt)
	if sum.New != 0 || sum.Reopened != 0 || sum.Resolved != 0 {
		t.Fatalf("repeat scan: %+v", sum)
	}
	if n := openCount(t, p); n != 3 {
		t.Fatalf("open = %d, want 3 (no duplicates)", n)
	}

	// Image rebuilt with patches: two findings disappear and are resolved.
	sum = ingest(t, p, "trivy", t0.Add(2*time.Hour), image, apt)
	if sum.Resolved != 2 || sum.New != 0 {
		t.Fatalf("patched scan: %+v", sum)
	}
	if n := openCount(t, p); n != 1 {
		t.Fatalf("open = %d, want 1", n)
	}

	// A bad rollback brings them back: reopened, not new.
	sum = ingest(t, p, "trivy", t0.Add(3*time.Hour), image, glibc, curl, apt)
	if sum.Reopened != 2 || sum.New != 0 || sum.Resolved != 0 {
		t.Fatalf("rollback scan: %+v", sum)
	}

	// first_seen survives the whole history; last_seen follows the latest scan.
	fs, _, err := p.ListFindings(context.Background(), Filter{CVE: "cve-2023-4911", Limit: 10})
	if err != nil || len(fs) != 1 {
		t.Fatalf("lookup by CVE: %v, %d rows", err, len(fs))
	}
	if !fs[0].FirstSeen.Equal(t0) || !fs[0].LastSeen.Equal(t0.Add(3*time.Hour)) {
		t.Errorf("first_seen = %v, last_seen = %v", fs[0].FirstSeen, fs[0].LastSeen)
	}
	if fs[0].Status != "open" || fs[0].ResolvedAt != nil {
		t.Errorf("reopened finding should be open with no resolved_at: %+v", fs[0])
	}
}

func TestCleanScanResolvesEverything(t *testing.T) {
	p := testStore(t)
	ingest(t, p, "trivy", t0, image,
		vuln(image, "CVE-2023-4911", "libc6", finding.High),
		vuln(image, "CVE-2023-38545", "libcurl4", finding.Critical))

	// The asset is listed but has no findings.
	sum := ingest(t, p, "trivy", t0.Add(time.Hour), image)
	if sum.Resolved != 2 {
		t.Fatalf("clean scan: %+v", sum)
	}
	if n := openCount(t, p); n != 0 {
		t.Fatalf("open = %d, want 0", n)
	}
}

func TestScanOnlyAffectsItsOwnAssets(t *testing.T) {
	p := testStore(t)
	other := finding.Asset{Type: finding.AssetImage, Name: "registry.example.com/api/server:stable"}
	ingest(t, p, "trivy", t0, image, vuln(image, "CVE-2023-4911", "libc6", finding.High))
	ingest(t, p, "trivy", t0, other, vuln(other, "CVE-2023-4911", "libc6", finding.High))

	// A clean scan of one image must not resolve the other image's finding.
	sum := ingest(t, p, "trivy", t0.Add(time.Hour), image)
	if sum.Resolved != 1 {
		t.Fatalf("resolved = %d, want 1", sum.Resolved)
	}
	fs, _, _ := p.ListFindings(context.Background(), Filter{Status: "open", Limit: 10})
	if len(fs) != 1 || fs[0].Asset != other.Name {
		t.Fatalf("open findings = %+v, want only the other image's", fs)
	}
}

func TestFindingStaysOpenWhileAnyScannerReportsIt(t *testing.T) {
	p := testStore(t)
	glibc := vuln(image, "CVE-2023-4911", "libc6", finding.High)

	// Two scanners report the same problem: one finding, two sources.
	ingest(t, p, "trivy", t0, image, glibc)
	sum := ingest(t, p, "nessus", t0.Add(time.Minute), image, glibc)
	if sum.New != 0 {
		t.Fatalf("second scanner created a duplicate: %+v", sum)
	}
	fs, total, _ := p.ListFindings(context.Background(), Filter{Status: "open", Limit: 10})
	if total != 1 || len(fs[0].Sources) != 2 {
		t.Fatalf("total = %d, sources = %v; want 1 finding from 2 sources", total, fs[0].Sources)
	}

	// The first scanner stops reporting it; the second still does.
	sum = ingest(t, p, "trivy", t0.Add(time.Hour), image)
	if sum.Resolved != 0 {
		t.Fatalf("resolved while another scanner still reports it: %+v", sum)
	}
	fs, _, _ = p.ListFindings(context.Background(), Filter{Status: "open", Limit: 10})
	if len(fs) != 1 || len(fs[0].Sources) != 1 || fs[0].Sources[0] != "nessus" {
		t.Fatalf("sources = %+v, want [nessus]", fs)
	}

	// Now the second scanner stops too.
	sum = ingest(t, p, "nessus", t0.Add(2*time.Hour), image)
	if sum.Resolved != 1 {
		t.Fatalf("resolved = %d, want 1", sum.Resolved)
	}
}

func TestIdempotencyKey(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	in := ScanInput{
		Source: "trivy", IdempotencyKey: "ci-run-4711", PayloadSHA256: "abc", ReceivedAt: t0,
		Assets:   []finding.Asset{image},
		Findings: []finding.Finding{vuln(image, "CVE-2023-4911", "libc6", finding.High)},
	}
	first, err := p.IngestScan(ctx, in)
	if err != nil || first.Duplicate {
		t.Fatalf("first: %+v, %v", first, err)
	}

	// A retry with the same key, even with a different body, changes nothing
	// and returns the original result.
	in.Findings = nil
	second, err := p.IngestScan(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Duplicate || second.ScanID != first.ScanID || second.New != 1 {
		t.Fatalf("retry: %+v, want duplicate of scan %d", second, first.ScanID)
	}
	if n := openCount(t, p); n != 1 {
		t.Fatalf("open = %d: the retry must not have resolved the finding", n)
	}
	var scans int
	p.DB().QueryRow(`SELECT count(*) FROM scans`).Scan(&scans)
	if scans != 1 {
		t.Fatalf("scans = %d, want 1", scans)
	}
}

// Eight uploads of the same scan arrive at once. Without the per-asset lock
// each transaction would see an empty table and report 3 new findings.
func TestConcurrentScansOfOneAsset(t *testing.T) {
	p := testStore(t)
	fs := []finding.Finding{
		vuln(image, "CVE-2023-4911", "libc6", finding.High),
		vuln(image, "CVE-2023-38545", "libcurl4", finding.Critical),
		vuln(image, "CVE-2011-3374", "apt", finding.Low),
	}

	const workers = 8
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		totalNew int
		firstErr error
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sum, err := p.IngestScan(context.Background(), ScanInput{
				Source: "trivy", PayloadSHA256: "x", ReceivedAt: t0,
				Assets: []finding.Asset{image}, Findings: fs,
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil && firstErr == nil {
				firstErr = err
			}
			totalNew += sum.New
		}()
	}
	wg.Wait()

	if firstErr != nil {
		t.Fatal(firstErr)
	}
	if totalNew != 3 {
		t.Fatalf("new findings counted across %d concurrent scans = %d, want exactly 3", workers, totalNew)
	}
	if n := openCount(t, p); n != 3 {
		t.Fatalf("open = %d, want 3", n)
	}
}

func TestEnrichmentListingAndSummary(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	ingest(t, p, "trivy", t0, image,
		vuln(image, "CVE-2023-4911", "libc6", finding.High),
		vuln(image, "CVE-2023-38545", "libcurl4", finding.Critical),
		vuln(image, "CVE-2011-3374", "apt", finding.Low))

	byCVE := make(map[string]int64)
	fs, _, _ := p.ListFindings(ctx, Filter{Limit: 10})
	for _, f := range fs {
		byCVE[f.VulnID] = f.ID
	}

	epss, pct, due := 0.71, 0.98, "2023-12-12"
	now := t0.Add(24 * time.Hour)
	n, err := p.ApplyEnrichment(ctx, []Enrichment{
		{ID: byCVE["CVE-2023-4911"], EPSS: &epss, EPSSPercentile: &pct, KEV: true, KEVDueDate: &due,
			RiskScore: 95, SLADue: t0.Add(7 * 24 * time.Hour)},
		{ID: byCVE["CVE-2023-38545"], RiskScore: 40, SLADue: t0.Add(time.Hour)}, // already overdue at "now"
		{ID: 999_999, RiskScore: 1, SLADue: now},                                // no such finding: skipped
	}, now)
	if err != nil || n != 2 {
		t.Fatalf("ApplyEnrichment = %d, %v; want 2 rows", n, err)
	}

	// Riskiest first; the unenriched finding sorts last.
	fs, total, err := p.ListFindings(ctx, Filter{Status: "open", Limit: 10})
	if err != nil || total != 3 {
		t.Fatalf("list: total = %d, %v", total, err)
	}
	if fs[0].VulnID != "CVE-2023-4911" || fs[1].VulnID != "CVE-2023-38545" || fs[2].VulnID != "CVE-2011-3374" {
		t.Fatalf("order = %s, %s, %s", fs[0].VulnID, fs[1].VulnID, fs[2].VulnID)
	}
	top := fs[0]
	if !top.KEV || top.KEVDueDate != due || top.EPSS == nil || *top.RiskScore != 95 || top.EnrichedAt == nil {
		t.Errorf("enrichment not stored: %+v", top)
	}
	if fs[2].RiskScore != nil || fs[2].EnrichedAt != nil {
		t.Errorf("unenriched finding should have no risk score: %+v", fs[2])
	}

	// Filters.
	min := 50.0
	checks := map[string]struct {
		filter Filter
		want   int
	}{
		"kev only":       {Filter{KEVOnly: true}, 1},
		"min risk":       {Filter{MinRisk: &min}, 1},
		"severity list":  {Filter{Severities: []string{"critical", "low"}}, 2},
		"by source":      {Filter{Source: "trivy"}, 3},
		"unknown source": {Filter{Source: "nessus"}, 0},
		"by asset":       {Filter{Asset: image.Name}, 3},
		"resolved":       {Filter{Status: "resolved"}, 0},
	}
	for name, c := range checks {
		c.filter.Limit = 10
		_, total, err := p.ListFindings(ctx, c.filter)
		if err != nil || total != c.want {
			t.Errorf("%s: total = %d, %v; want %d", name, total, err, c.want)
		}
	}

	// Paging: total counts every match, the page holds only limit rows.
	page, total, _ := p.ListFindings(ctx, Filter{Limit: 2, Offset: 2})
	if total != 3 || len(page) != 1 {
		t.Errorf("page 2: %d rows of %d", len(page), total)
	}

	s, err := p.Summary(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Open != 3 || s.OpenKEV != 1 || s.Overdue != 1 || s.Unenriched != 1 || s.AffectedAssets != 1 ||
		s.OpenBySeverity["critical"] != 1 || s.OpenBySeverity["high"] != 1 || s.OpenBySeverity["low"] != 1 {
		t.Errorf("summary = %+v", s)
	}
}

func TestGetFinding(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	ingest(t, p, "trivy", t0, image, vuln(image, "CVE-2023-4911", "libc6", finding.High))

	f, err := p.GetFinding(ctx, 1)
	if err != nil || f.VulnID != "CVE-2023-4911" || len(f.Sources) != 1 {
		t.Fatalf("GetFinding(1) = %+v, %v", f, err)
	}
	if _, err := p.GetFinding(ctx, 42); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetFinding(42) err = %v, want ErrNotFound", err)
	}
}

func TestMigrateIsRepeatable(t *testing.T) {
	p := testStore(t)
	for i := 0; i < 2; i++ {
		if err := Migrate(context.Background(), p.DB()); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}
}
