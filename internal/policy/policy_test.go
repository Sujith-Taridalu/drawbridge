package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func score(v float64) *float64 { return &v }

func vuln(id int64, risk *float64) Finding {
	return Finding{ID: id, Kind: "vulnerability", Asset: "ghcr.io/acme/web@sha256:" + strings.Repeat("a", 64),
		VulnID: fmt.Sprintf("CVE-2026-%04d", id), Component: "openssl", Severity: "high", RiskScore: risk,
		EnrichedAt: &now}
}

// The first five cases are the Python gate's tests from phase 2, ported:
// the rules did not change when they moved into the API.

func TestScoresAtOrBelowTheLimitPass(t *testing.T) {
	v := Evaluate(Default, []Finding{vuln(1, score(79.9)), vuln(2, score(80.0))}, nil, now)
	if !v.Allowed || v.Checked != 2 || len(v.Violations) != 0 {
		t.Fatalf("verdict = %+v, want allowed: the comparison is strict", v)
	}
}

func TestRiskAboveTheLimitFailsAndNamesTheFinding(t *testing.T) {
	v := Evaluate(Default, []Finding{vuln(1, score(12)), vuln(2, score(80.1))}, nil, now)
	if v.Allowed || len(v.Violations) != 1 || v.Violations[0].VulnID != "CVE-2026-0002" {
		t.Fatalf("verdict = %+v", v)
	}
	if got := strings.Join(v.Reasons, "|"); got != "CVE-2026-0002 in openssl: risk 80.1 > 80" {
		t.Errorf("reasons = %q", got)
	}
}

func TestKnownExploitedAlwaysFails(t *testing.T) {
	f := vuln(1, score(50))
	f.KEV = true
	if v := Evaluate(Default, []Finding{f}, nil, now); v.Allowed {
		t.Fatal("a KEV finding must fail whatever its score")
	}
}

func TestASecretFailsWhateverItsScore(t *testing.T) {
	// A high-severity secret scores exactly 80.0, which passes a limit of 80.
	f := vuln(1, score(80))
	f.Kind = "secret"
	v := Evaluate(Default, []Finding{f}, nil, now)
	if v.Allowed || !strings.Contains(v.Reasons[0], "leaked secret") {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestAnUnscoredFindingFailsClosed(t *testing.T) {
	v := Evaluate(Policy{MaxRisk: 100, MaxScanAge: time.Hour}, []Finding{vuln(1, nil)}, nil, now)
	if v.Allowed || !strings.Contains(v.Reasons[0], "not scored") {
		t.Fatalf("verdict = %+v", v)
	}
}

func waiver(f Finding) Waiver {
	return Waiver{ID: 7, Key: "W-0001", Repository: "ghcr.io/acme/web", Kind: f.Kind, VulnID: f.VulnID,
		Component: f.Component, GrantedAt: now.AddDate(0, 0, -1), ExpiresAt: now.AddDate(0, 0, 29)}
}

func TestAWaiverExcusesAScoreAboveTheLimitAndIsReported(t *testing.T) {
	f := vuln(1, score(91))
	v := Evaluate(Default, []Finding{f}, []Waiver{waiver(f)}, now)
	if !v.Allowed || len(v.Waived) != 1 || v.Waived[0].Waiver != "W-0001" {
		t.Fatalf("verdict = %+v, want allowed with the waiver listed", v)
	}
}

func TestWhatAWaiverCannotExcuse(t *testing.T) {
	kev := vuln(1, score(95))
	kev.KEV = true
	sec := vuln(2, score(95))
	sec.Kind = "secret"
	unscored := vuln(3, nil)
	for name, f := range map[string]Finding{"kev": kev, "secret": sec, "unscored": unscored} {
		if v := Evaluate(Default, []Finding{f}, []Waiver{waiver(f)}, now); v.Allowed || len(v.Waived) != 0 {
			t.Errorf("%s: verdict = %+v, want denied with nothing waived", name, v)
		}
	}
}

func TestAWaiverMustMatchExactlyAndBeActive(t *testing.T) {
	f := vuln(1, score(91))
	revoked := now.Add(-time.Hour)
	cases := map[string]func(*Waiver){
		"expired":          func(w *Waiver) { w.ExpiresAt = now },
		"revoked":          func(w *Waiver) { w.RevokedAt = &revoked },
		"other component":  func(w *Waiver) { w.Component = "libssl3" },
		"other CVE":        func(w *Waiver) { w.VulnID = "CVE-2026-9999" },
		"other kind":       func(w *Waiver) { w.Kind = "misconfiguration" },
		"other repository": func(w *Waiver) { w.Repository = "ghcr.io/acme/api" },
		// A prefix of the repository name is a different repository.
		"name prefix": func(w *Waiver) { w.Repository = "ghcr.io/acme/we" },
	}
	for name, change := range cases {
		w := waiver(f)
		change(&w)
		if v := Evaluate(Default, []Finding{f}, []Waiver{w}, now); v.Allowed {
			t.Errorf("%s: the waiver applied", name)
		}
	}
	// The CVE ID is compared without regard to case, like everywhere else.
	w := waiver(f)
	w.VulnID = strings.ToLower(w.VulnID)
	if v := Evaluate(Default, []Finding{f}, []Waiver{w}, now); !v.Allowed {
		t.Error("a lower-case CVE ID did not match")
	}
}

func TestACriticalFindingNeedsAShortWaiver(t *testing.T) {
	f := vuln(1, score(96))
	f.Severity = "critical"
	long := waiver(f)
	long.GrantedAt = now.AddDate(0, 0, -1)
	long.ExpiresAt = now.AddDate(0, 0, 45)
	v := Evaluate(Default, []Finding{f}, []Waiver{long}, now)
	if v.Allowed || !strings.Contains(v.Reasons[0], "W-0001 runs longer than the 30 days") {
		t.Fatalf("verdict = %+v", v)
	}
	short := waiver(f) // 30 days from grant to expiry
	if v := Evaluate(Default, []Finding{f}, []Waiver{short}, now); !v.Allowed {
		t.Fatalf("a 30-day waiver should cover a critical finding: %+v", v)
	}
}

func TestReasonsAreCapped(t *testing.T) {
	var fs []Finding
	for i := int64(1); i <= 50; i++ {
		fs = append(fs, vuln(i, score(99)))
	}
	v := Evaluate(Default, fs, nil, now)
	if len(v.Reasons) != maxReasons || v.Reasons[maxReasons-1] != "and 31 more" || len(v.Violations) != 50 {
		t.Fatalf("reasons = %d, last %q, violations = %d", len(v.Reasons), v.Reasons[len(v.Reasons)-1], len(v.Violations))
	}
}

func TestBriefListsAFewAndCountsAll(t *testing.T) {
	var fs []Finding
	var ws []Waiver
	for i := int64(1); i <= 30; i++ {
		fs = append(fs, vuln(i, score(99)))
		if i > 25 { // five waived, 25 violations
			ws = append(ws, Waiver{Repository: "ghcr.io/acme/web", Kind: "vulnerability", VulnID: fmt.Sprintf("CVE-2026-%04d", i),
				Component: "openssl", Key: fmt.Sprintf("W-%d", i), GrantedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour)})
		}
	}
	full := Evaluate(Default, fs, ws, now)
	b := full.Brief(3)
	if len(b.Violations) != 3 || len(b.Waived) != 3 || b.ViolationCount != 25 || b.WaivedCount != 5 {
		t.Fatalf("brief lists %d and %d, counts %d and %d", len(b.Violations), len(b.Waived), b.ViolationCount, b.WaivedCount)
	}
	// The decision and its reasons do not depend on how many are listed.
	if b.Allowed || strings.Join(b.Reasons, "|") != strings.Join(full.Reasons, "|") || b.Checked != 30 {
		t.Errorf("brief = %+v", b)
	}
	if b.Violations[0].FindingID != full.Violations[0].FindingID || len(full.Violations) != 25 {
		t.Errorf("brief changed the full verdict or its order")
	}
	if short := Evaluate(Default, fs[:2], nil, now).Brief(3); len(short.Violations) != 2 || short.ViolationCount != 2 {
		t.Errorf("a short list is kept whole: %+v", short)
	}
}

func evidence(fs ...Finding) ImageEvidence {
	return ImageEvidence{Digest: "sha256:" + strings.Repeat("a", 64), Asset: "ghcr.io/acme/web@sha256:" + strings.Repeat("a", 64),
		ScannedAt: now.Add(-time.Hour), Covered: []string{"secret", "vulnerability"}, Findings: fs}
}

func TestACleanRecentlyScannedImageIsAllowed(t *testing.T) {
	v := EvaluateImage(Default, evidence(vuln(1, score(30))), nil, now)
	if !v.Allowed || v.ScannedAt == nil || v.Digest == "" {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestImageEvidenceThatIsNotGoodEnough(t *testing.T) {
	old := now.AddDate(0, 0, -8)
	cases := map[string]struct {
		change func(*ImageEvidence)
		want   string
	}{
		"never scanned": {func(e *ImageEvidence) { e.Asset = "" }, "never scanned by Drawbridge"},
		"stale scan":    {func(e *ImageEvidence) { e.ScannedAt = old }, "last scanned 8 days ago; the limit is 7 days"},
		"no secrets":    {func(e *ImageEvidence) { e.Covered = []string{"vulnerability"} }, "did not look for secret findings"},
		"no vulns":      {func(e *ImageEvidence) { e.Covered = []string{"secret"} }, "did not look for vulnerability findings"},
		"stale scores":  {func(e *ImageEvidence) { e.Findings[0].EnrichedAt = &old }, "scores are 8 days old"},
	}
	for name, c := range cases {
		ev := evidence(vuln(1, score(30)))
		c.change(&ev)
		v := EvaluateImage(Default, ev, nil, now)
		if v.Allowed || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], c.want) {
			t.Errorf("%s: verdict = %+v, want a first reason containing %q", name, v, c.want)
		}
	}
}

func TestImageReasonsComeBeforeFindingReasons(t *testing.T) {
	ev := evidence(vuln(1, score(99)))
	ev.ScannedAt = now.AddDate(0, 0, -9)
	v := EvaluateImage(Default, ev, nil, now)
	if len(v.Reasons) != 2 || !strings.HasPrefix(v.Reasons[0], "last scanned") || !strings.HasPrefix(v.Reasons[1], "CVE-2026-0001") {
		t.Fatalf("reasons = %q", v.Reasons)
	}
}

func TestPolicyValidate(t *testing.T) {
	bad := []Policy{{MaxRisk: -1, MaxScanAge: time.Hour}, {MaxRisk: 101, MaxScanAge: time.Hour},
		{MaxRisk: 80}, {MaxRisk: 80, MaxScanAge: MaxScanAgeLimit + time.Hour}}
	for _, p := range bad {
		if p.Validate() == nil {
			t.Errorf("%+v was accepted", p)
		}
	}
	if err := Default.Validate(); err != nil {
		t.Error(err)
	}
}

func TestValidDigest(t *testing.T) {
	good := "sha256:" + strings.Repeat("0a", 32)
	for _, d := range []string{"", "sha256:abc", strings.ToUpper(good), "sha512:" + strings.Repeat("a", 64), good + "\n"} {
		if ValidDigest(d) {
			t.Errorf("%q was accepted", d)
		}
	}
	if !ValidDigest(good) {
		t.Error("a valid digest was refused")
	}
}
