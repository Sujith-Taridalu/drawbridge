package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

func digestOf(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// release is one image digest of ghcr.io/acme/web, named as the parser
// names it.
func release(c string) finding.Asset {
	return finding.Asset{Type: finding.AssetImage, Name: "ghcr.io/acme/web@" + digestOf(c), Digest: digestOf(c)}
}

var imageScan = []finding.Kind{finding.KindVulnerability, finding.KindSecret}

func TestImageEvidence(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	a, b := release("a"), release("b")
	ingestCovering(t, p, "trivy", t0, a, imageScan, vuln(a, "CVE-2023-4911", "libc6", finding.High))
	// A later, clean scan of another release must not touch release a.
	ingestCovering(t, p, "trivy", t0.Add(time.Hour), b, imageScan)
	// A newer scan of a, which found something else.
	ingestCovering(t, p, "trivy", t0.Add(2*time.Hour), a, imageScan, vuln(a, "CVE-2023-38545", "libcurl4", finding.Critical))

	ev, err := p.ImageEvidence(ctx, []string{digestOf("a"), digestOf("b"), digestOf("c")})
	if err != nil {
		t.Fatal(err)
	}
	ea := ev[digestOf("a")]
	if ea.Asset != a.Name || !ea.ScannedAt.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("a: asset %q scanned %v, want the newest scan", ea.Asset, ea.ScannedAt)
	}
	if len(ea.Findings) != 1 || ea.Findings[0].VulnID != "CVE-2023-38545" {
		t.Errorf("a: findings = %+v, want only the open one", ea.Findings)
	}
	if !slices.Contains(ea.Covered, "secret") || !slices.Contains(ea.Covered, "vulnerability") {
		t.Errorf("a: covered = %v", ea.Covered)
	}
	if eb := ev[digestOf("b")]; eb.Asset != b.Name || len(eb.Findings) != 0 {
		t.Errorf("b: %+v, want scanned and clean", eb)
	}
	if ec, ok := ev[digestOf("c")]; !ok || ec.Asset != "" || ec.Findings == nil {
		t.Errorf("c: %+v, want present, never scanned, with an empty finding list", ec)
	}
}

func TestOpenFindingsForTheCIGate(t *testing.T) {
	p := testStore(t)
	a := release("a")
	ingest(t, p, "trivy", t0, a, vuln(a, "CVE-2023-4911", "libc6", finding.High), vuln(a, "CVE-2011-3374", "apt", finding.Low))
	ingest(t, p, "trivy", t0.Add(time.Hour), a, vuln(a, "CVE-2011-3374", "apt", finding.Low))
	fs, err := p.OpenFindings(context.Background())
	if err != nil || len(fs) != 1 || fs[0].VulnID != "CVE-2011-3374" || fs[0].RiskScore != nil {
		t.Fatalf("open findings = %+v, %v", fs, err)
	}
}

// An old release that is no longer scanned keeps its findings open, and
// without the filter they would fill every listing and count.
func TestCurrentImageFilter(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	old, cur := release("a"), release("b")
	byName := finding.Asset{Type: finding.AssetImage, Name: "ghcr.io/acme/legacy:1"} // no digest known
	repo := finding.Asset{Type: finding.AssetRepository, Name: "github.com/acme/web"}
	ingest(t, p, "trivy", t0, old, vuln(old, "CVE-2023-4911", "libc6", finding.High))
	ingest(t, p, "trivy", t0, byName, vuln(byName, "CVE-2023-4911", "libc6", finding.High))
	ingest(t, p, "trivy", t0, repo, vuln(repo, "CVE-2023-32681", "requests", finding.Medium))
	ingest(t, p, "trivy", t0.AddDate(0, 0, 10), cur, vuln(cur, "CVE-2023-4911", "libc6", finding.High))

	cutoff := t0.AddDate(0, 0, 3)
	view := Current{ScannedSince: cutoff, ReportedSince: cutoff}
	fs, total, err := p.ListFindings(ctx, Filter{Status: "open", Limit: 10, Current: &view})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 {
		t.Fatalf("current open = %d, want 3 (all but the old release)", total)
	}
	for _, f := range fs {
		if f.Asset == old.Name {
			t.Error("the old release's finding is still listed")
		}
	}
	if _, all, _ := p.ListFindings(ctx, Filter{Status: "open", Limit: 10}); all != 4 {
		t.Errorf("without the filter: %d, want 4", all)
	}

	sum, err := p.Summary(ctx, t0.AddDate(0, 0, 10), &view)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Open != 3 || sum.StaleImageAssets != 1 || sum.AffectedAssets != 3 {
		t.Errorf("summary = %+v, want 3 open, 3 assets, 1 stale image", sum)
	}
	if sum, _ := p.Summary(ctx, t0.AddDate(0, 0, 10), nil); sum.Open != 4 || sum.StaleImageAssets != 0 {
		t.Errorf("summary without the filter = %+v", sum)
	}

	// Rescanning the old release makes it current again.
	ingest(t, p, "trivy", t0.AddDate(0, 0, 11), old, vuln(old, "CVE-2023-4911", "libc6", finding.High))
	if _, total, _ := p.ListFindings(ctx, Filter{Status: "open", Limit: 10, Current: &view}); total != 4 {
		t.Errorf("after a rescan: %d, want 4", total)
	}
}

func adhoc() WaiverInput {
	return WaiverInput{Repository: "ghcr.io/acme/web", Kind: "vulnerability", VulnID: "CVE-2023-4911",
		Component: "libc6", Owner: "sujith", Reason: "no fixed version yet",
		Granted: t0, Expires: t0.AddDate(0, 0, 30)}
}

func TestWaiverLifecycle(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	w, err := p.CreateWaiver(ctx, adhoc(), Actor{ID: operator}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if w.ID == 0 || w.Source != "api" || !w.Active || !w.CreatedAt.Equal(t0) || w.CreatedBy != operator {
		t.Fatalf("created = %+v", w)
	}
	if ws, _ := p.ActiveWaivers(ctx, t0.Add(time.Hour)); len(ws) != 1 || ws[0].VulnID != "CVE-2023-4911" {
		t.Fatalf("active = %+v", ws)
	}
	// Expired waivers are no longer active, but still listed with --all.
	if ws, _ := p.ActiveWaivers(ctx, t0.AddDate(0, 0, 31)); len(ws) != 0 {
		t.Errorf("an expired waiver is active: %+v", ws)
	}

	r, err := p.RevokeWaiver(ctx, w.ID, Actor{ID: operator}, t0.Add(2*time.Hour))
	if err != nil || r.RevokedAt == nil || r.Active || r.RevokedBy != operator {
		t.Fatalf("revoke = %+v, %v", r, err)
	}
	again, _ := p.RevokeWaiver(ctx, w.ID, Actor{ID: "spiffe://td/someone-else"}, t0.Add(3*time.Hour))
	if !again.RevokedAt.Equal(*r.RevokedAt) || again.RevokedBy != operator {
		t.Errorf("revoking twice changed the record: %v by %s", again.RevokedAt, again.RevokedBy)
	}
	if _, err := p.RevokeWaiver(ctx, 999, Actor{ID: operator}, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoke unknown = %v", err)
	}
	if ws, _ := p.ListWaivers(ctx, false, t0.Add(4*time.Hour)); len(ws) != 0 {
		t.Errorf("revoked waiver listed as active")
	}
	if ws, _ := p.ListWaivers(ctx, true, t0.Add(4*time.Hour)); len(ws) != 1 {
		t.Errorf("all = %d, want 1: waivers are never deleted", len(ws))
	}
}

// The schema refuses what the policy never applies, so a bug in validation
// cannot record one.
func TestWaiverTableConstraints(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	secret := adhoc()
	secret.Kind = "secret"
	long := adhoc()
	long.Expires = long.Granted.AddDate(0, 0, 91)
	for name, in := range map[string]WaiverInput{"secret": secret, "91 days": long} {
		if _, err := p.CreateWaiver(ctx, in, Actor{ID: operator}, t0); err == nil {
			t.Errorf("%s: the database accepted it", name)
		}
	}
}

const (
	operator = "spiffe://drawbridge.internal/operator/kubernetes-admin"
	loader   = "spiffe://ci.drawbridge.internal/gate-job"
)

var (
	commitA = strings.Repeat("a", 40)
	commitB = strings.Repeat("b", 40)
)

func loadedFrom(commit string) WaiverFileSource {
	return WaiverFileSource{By: Actor{ID: loader}, Commit: commit}
}

func TestWaiverFileProvenance(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	w1, w2 := fileWaiver("W-0001", "CVE-2023-4911"), fileWaiver("W-0002", "CVE-2023-38545")
	if _, err := p.SyncWaiverFile(ctx, []WaiverInput{w1}, loadedFrom(commitA), t0); err != nil {
		t.Fatal(err)
	}
	// A later commit adds W-0002 and keeps W-0001 as it was.
	if _, err := p.SyncWaiverFile(ctx, []WaiverInput{w1, w2}, loadedFrom(commitB), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ws, _ := p.ListWaivers(ctx, true, t0.Add(time.Hour))
	got := map[string]string{}
	for _, w := range ws {
		if w.CreatedBy != loader {
			t.Errorf("%s created_by = %q, want the loader", w.Key, w.CreatedBy)
		}
		got[w.Key] = w.SourceCommit
	}
	// Each waiver traces to the commit it arrived in, not the latest load.
	if got["W-0001"] != commitA || got["W-0002"] != commitB {
		t.Errorf("source commits = %v", got)
	}

	// Dropping W-0001 from the file revokes it, recorded against the loader.
	other := WaiverFileSource{By: Actor{ID: "spiffe://drawbridge.internal/operator/someone"}, Commit: ""}
	if _, err := p.SyncWaiverFile(ctx, []WaiverInput{w2}, other, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	ws, _ = p.ListWaivers(ctx, true, t0.Add(2*time.Hour))
	if ws[0].Key != "W-0001" || ws[0].RevokedBy != other.By.ID {
		t.Errorf("revoked waiver = %+v", ws[0])
	}

	// The database refuses anything that is not a commit hash.
	bad := WaiverFileSource{By: Actor{ID: loader}, Commit: "main; DROP TABLE waivers"}
	if _, err := p.SyncWaiverFile(ctx, []WaiverInput{w2, fileWaiver("W-0003", "CVE-2024-1")}, bad, t0.Add(3*time.Hour)); err == nil {
		t.Error("a non-hash source commit was stored")
	}
}

func fileWaiver(key, vulnID string) WaiverInput {
	w := adhoc()
	w.Key, w.VulnID = key, vulnID
	return w
}

func TestSyncWaiverFile(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	file := []WaiverInput{fileWaiver("W-0001", "CVE-2023-4911"), fileWaiver("W-0002", "CVE-2023-38545")}

	res, err := p.SyncWaiverFile(ctx, file, loadedFrom(commitA), t0)
	if err != nil || res != (WaiverSync{Created: 2}) {
		t.Fatalf("first load = %+v, %v", res, err)
	}
	// Loading the same file again changes nothing: CI and the cluster load
	// it on every run.
	if res, err := p.SyncWaiverFile(ctx, file, loadedFrom(commitA), t0.Add(time.Hour)); err != nil || res != (WaiverSync{Unchanged: 2}) {
		t.Fatalf("reload = %+v, %v", res, err)
	}

	// Editing a recorded waiver is refused, and nothing is applied.
	edited := append([]WaiverInput{}, file...)
	edited[1].Expires = edited[1].Expires.AddDate(0, 0, 30)
	edited = append(edited, fileWaiver("W-0003", "CVE-2011-3374"))
	if _, err := p.SyncWaiverFile(ctx, edited, loadedFrom(commitA), t0.Add(2*time.Hour)); !errors.Is(err, ErrConflict) {
		t.Fatalf("edited waiver: err = %v, want a conflict", err)
	}
	if ws, _ := p.ListWaivers(ctx, true, t0); len(ws) != 2 {
		t.Fatalf("a refused load wrote %d waivers, want the original 2", len(ws))
	}

	// Removing an entry revokes it.
	res, err = p.SyncWaiverFile(ctx, file[:1], loadedFrom(commitA), t0.Add(3*time.Hour))
	if err != nil || res != (WaiverSync{Unchanged: 1, Revoked: 1}) {
		t.Fatalf("removal = %+v, %v", res, err)
	}
	// Ad-hoc waivers are not the file's to revoke.
	if _, err := p.CreateWaiver(ctx, adhoc(), Actor{ID: operator}, t0); err != nil {
		t.Fatal(err)
	}
	if res, _ := p.SyncWaiverFile(ctx, file[:1], loadedFrom(commitA), t0.Add(4*time.Hour)); res.Revoked != 0 {
		t.Error("loading the file revoked an ad-hoc waiver")
	}
	// A revoked key cannot come back.
	if _, err := p.SyncWaiverFile(ctx, file, loadedFrom(commitA), t0.Add(5*time.Hour)); !errors.Is(err, ErrConflict) {
		t.Errorf("re-added revoked key: err = %v, want a conflict", err)
	}
}

func TestWaiverInputValidate(t *testing.T) {
	now := t0.Add(time.Hour)
	if err := adhoc().Validate(now); err != nil {
		t.Fatalf("a good waiver was refused: %v", err)
	}
	cases := map[string]func(*WaiverInput){
		"digest in repository": func(w *WaiverInput) { w.Repository += "@" + digestOf("a") },
		"secret":               func(w *WaiverInput) { w.Kind = "secret" },
		"unknown kind":         func(w *WaiverInput) { w.Kind = "license" },
		"no owner":             func(w *WaiverInput) { w.Owner = "" },
		"no reason":            func(w *WaiverInput) { w.Reason = "" },
		"NUL in reason":        func(w *WaiverInput) { w.Reason = "a\x00b" },
		"bad key":              func(w *WaiverInput) { w.Key = "W 1" },
		"granted in future":    func(w *WaiverInput) { w.Granted = now.Add(time.Hour); w.Expires = now.AddDate(0, 0, 1) },
		"expires before grant": func(w *WaiverInput) { w.Expires = w.Granted },
		"91 days":              func(w *WaiverInput) { w.Expires = w.Granted.AddDate(0, 0, 91) },
		"no expiry":            func(w *WaiverInput) { w.Expires = time.Time{} },
	}
	for name, change := range cases {
		w := adhoc()
		change(&w)
		if w.Validate(now) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
