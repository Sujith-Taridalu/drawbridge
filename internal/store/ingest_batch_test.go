package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// smallBatches makes IngestScan cut a scan into batches of n for one test,
// so a handful of findings crosses several batch edges.
func smallBatches(t *testing.T, n int) {
	t.Helper()
	old := ingestBatch
	ingestBatch = n
	t.Cleanup(func() { ingestBatch = old })
}

// The lifecycle across batch edges: every finding of a scan is upserted
// and sighted whichever batch it falls in, resolved when it disappears,
// and reopened when it returns.
func TestIngestAcrossBatches(t *testing.T) {
	p := testStore(t)
	smallBatches(t, 3)
	fs := make([]finding.Finding, 11)
	for i := range fs {
		fs[i] = vuln(image, fmt.Sprintf("CVE-2026-%04d", 1000+i), fmt.Sprintf("pkg%d", i), finding.Medium)
	}

	if s := ingest(t, p, "trivy", t0, image, fs[:10]...); s.New != 10 || s.Resolved != 0 {
		t.Fatalf("first scan: %+v", s)
	}
	if s := ingest(t, p, "trivy", t0.Add(time.Hour), image, fs[:7]...); s.New != 0 || s.Resolved != 3 {
		t.Fatalf("second scan: %+v", s)
	}
	last := ingest(t, p, "trivy", t0.Add(2*time.Hour), image, fs...)
	if last.New != 1 || last.Reopened != 3 || last.Resolved != 0 {
		t.Fatalf("third scan: %+v", last)
	}
	if n := openCount(t, p); n != 11 {
		t.Errorf("open = %d, want 11", n)
	}
	var sighted, stale int
	err := p.DB().QueryRow(`SELECT count(*), count(*) FILTER (WHERE scan_id <> $1) FROM sightings`, last.ScanID).Scan(&sighted, &stale)
	if err != nil || sighted != 11 || stale != 0 {
		t.Errorf("sightings = %d, %d from older scans (%v); want 11, 0", sighted, stale, err)
	}
}

// Every column survives the trip through JSON, including text that would
// need quoting in SQL, a missing score and a missing CVE list.
func TestIngestBatchKeepsEveryField(t *testing.T) {
	p := testStore(t)
	score := 7.5
	f := finding.Finding{
		Kind: finding.KindVulnerability, AssetType: image.Type, Asset: image.Name,
		VulnID: "CVE-2026-0042", CVEs: []string{"CVE-2026-0042", "CVE-2026-0043"}, Component: "libfoo",
		Location: "/usr/lib/libfoo.so", InstalledVersion: "1.0", FixedVersion: "1.1",
		Title: `it's "quoted" \ and ünïcödé, 漢字`, Description: "'); DROP TABLE findings; --",
		Severity: finding.High, CVSS: &score,
	}
	f.Normalize()
	noCVE := secret(image, "aws-key", "/app/.env", "3") // no CVEs, no score
	ingestCovering(t, p, "trivy", t0, image, []finding.Kind{finding.KindVulnerability, finding.KindSecret}, f, noCVE)

	got, err := p.GetFinding(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != f.Title || got.Description != f.Description || got.Location != f.Location ||
		got.InstalledVersion != "1.0" || got.FixedVersion != "1.1" || got.Severity != finding.High ||
		got.CVSS == nil || *got.CVSS != 7.5 || strings.Join(got.CVEs, ",") != "CVE-2026-0042,CVE-2026-0043" ||
		got.Kind != finding.KindVulnerability || got.Asset != image.Name || got.Status != "open" ||
		strings.Join(got.Sources, ",") != "trivy" || !got.FirstSeen.Equal(t0) {
		t.Errorf("stored finding = %+v", got)
	}
	s, err := p.GetFinding(context.Background(), 2)
	if err != nil || s.CVSS != nil || len(s.CVEs) != 0 || s.Kind != finding.KindSecret {
		t.Errorf("secret = %+v, %v", s, err)
	}

	// A later scan without a score keeps the score it had.
	f.CVSS = nil
	ingest(t, p, "trivy", t0.Add(time.Hour), image, f)
	if got, _ := p.GetFinding(context.Background(), 1); got.CVSS == nil || *got.CVSS != 7.5 || !got.LastSeen.Equal(t0.Add(time.Hour)) {
		t.Errorf("after a scan with no score: cvss %v, last seen %v", got.CVSS, got.LastSeen)
	}
}

// A scan holding the same finding twice is a caller's bug (the API merges
// duplicates); it is refused whole, and nothing is written.
func TestIngestRefusesADuplicateFinding(t *testing.T) {
	p := testStore(t)
	f := vuln(image, "CVE-2026-0001", "openssl", finding.High)
	_, err := p.IngestScan(context.Background(), ScanInput{
		Source: "trivy", PayloadSHA256: "test", ReceivedAt: t0,
		Assets: []finding.Asset{image}, Findings: []finding.Finding{f, f}, Covered: vulnsOnly,
	})
	if err == nil || !strings.Contains(err.Error(), "appears twice") {
		t.Fatalf("err = %v", err)
	}
	var scans int
	if err := p.DB().QueryRow(`SELECT count(*) FROM scans`).Scan(&scans); err != nil || scans != 0 || openCount(t, p) != 0 {
		t.Errorf("after a refused scan: %d scans, %d findings", scans, openCount(t, p))
	}
}
