// Package policy decides whether findings are acceptable. It is the one
// place the gate's rules live. The CI gate (every open finding in one run's
// database) and the deploy gate (the findings of one image digest) both call
// it, so the two cannot drift apart.
//
// Nothing here does I/O: the API gathers findings and waivers, and this
// package only judges them, which keeps every rule easy to test.
package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Policy holds the numbers an operator may tune. KEV, secrets and unscored
// findings always break policy; there is no switch to turn those off.
type Policy struct {
	MaxRisk    float64       `json:"max_risk"`     // a finding scored above this breaks policy
	MaxScanAge time.Duration `json:"max_scan_age"` // deploy gate: how old an image's scan and scores may be
}

// Default is the policy CI has used since phase 2, plus a week for scans.
var Default = Policy{MaxRisk: 80, MaxScanAge: 7 * 24 * time.Hour}

// MaxScanAgeLimit is the longest MaxScanAge the server accepts. A month-old
// scan knows nothing about this month's CVEs.
const MaxScanAgeLimit = 30 * 24 * time.Hour

// Validate reports why a policy cannot be used.
func (p Policy) Validate() error {
	switch {
	case p.MaxRisk < 0 || p.MaxRisk > 100:
		return errors.New("max risk must be between 0 and 100")
	case p.MaxScanAge <= 0 || p.MaxScanAge > MaxScanAgeLimit:
		return fmt.Errorf("max scan age must be more than 0 and at most %s", MaxScanAgeLimit)
	}
	return nil
}

// CriticalWaiverLimit is the longest a waiver may run and still cover a
// critical finding. Other findings may be waived for up to 90 days, which
// the database enforces.
const CriticalWaiverLimit = 30 * 24 * time.Hour

// Finding is what the policy needs to know about one open finding.
type Finding struct {
	ID         int64
	Kind       string
	Asset      string
	VulnID     string
	Component  string
	Severity   string
	RiskScore  *float64 // nil: not scored yet
	KEV        bool
	EnrichedAt *time.Time
}

// Waiver accepts one risk: a finding with this kind, ID and component on
// any image of one repository, until it expires. Waivers match on these
// fields rather than on a finding's fingerprint, because the fingerprint
// includes the digest and every build has a new one.
type Waiver struct {
	ID         int64
	Key        string // set for waivers loaded from the waiver file
	Repository string
	Kind       string
	VulnID     string
	Component  string
	GrantedAt  time.Time
	ExpiresAt  time.Time
	RevokedAt  *time.Time
}

// Active reports whether the waiver applies at all at time now.
func (w Waiver) Active(now time.Time) bool {
	return w.RevokedAt == nil && now.Before(w.ExpiresAt)
}

// matches reports whether the waiver is about this finding. The asset must
// be the repository itself or one of its digests: "ghcr.io/acme/web" must
// not match "ghcr.io/acme/web-admin@sha256:...".
func (w Waiver) matches(f Finding) bool {
	return w.Kind == f.Kind &&
		strings.EqualFold(w.VulnID, f.VulnID) &&
		w.Component == f.Component &&
		(f.Asset == w.Repository || strings.HasPrefix(f.Asset, w.Repository+"@"))
}

// Label names a waiver in messages: its file key when it has one.
func (w Waiver) Label() string {
	if w.Key != "" {
		return w.Key
	}
	return fmt.Sprintf("waiver %d", w.ID)
}

// Violation is one finding that breaks policy, and why.
type Violation struct {
	FindingID int64    `json:"finding_id"`
	VulnID    string   `json:"vuln_id"`
	Component string   `json:"component"`
	Asset     string   `json:"asset"`
	Severity  string   `json:"severity"`
	RiskScore *float64 `json:"risk_score"`
	Reasons   []string `json:"reasons"`
}

// Waived is a finding that would break policy but for a waiver. Verdicts
// list these instead of hiding them.
type Waived struct {
	FindingID int64     `json:"finding_id"`
	VulnID    string    `json:"vuln_id"`
	Component string    `json:"component"`
	Asset     string    `json:"asset"`
	RiskScore *float64  `json:"risk_score"`
	Waiver    string    `json:"waiver"`
	Expires   time.Time `json:"expires"`
}

// Verdict is the answer: allowed or not, and every reason.
type Verdict struct {
	Allowed    bool        `json:"allowed"`
	Reasons    []string    `json:"reasons"` // one line each, for people and admission messages
	Violations []Violation `json:"violations"`
	Waived     []Waived    `json:"waived"`
	Checked    int         `json:"checked"` // open findings looked at
	// Every violation and waived finding, whether or not the lists above
	// hold them all (see Brief).
	ViolationCount int `json:"violation_count"`
	WaivedCount    int `json:"waived_count"`

	// Set for image verdicts only.
	Digest    string     `json:"digest,omitempty"`
	ScannedAt *time.Time `json:"scanned_at,omitempty"`
}

// maxReasons bounds the reason list. A message naming 300 CVEs is no more
// useful than one naming 20, and admission messages have size limits.
const maxReasons = 20

// Evaluate judges a set of open findings. This is the CI gate's question:
// does anything in this run break policy?
func Evaluate(p Policy, findings []Finding, waivers []Waiver, now time.Time) Verdict {
	v := Verdict{Checked: len(findings), Violations: []Violation{}, Waived: []Waived{}, Reasons: []string{}}
	for _, f := range findings {
		reasons, waivable := findingReasons(p, f)
		if len(reasons) == 0 {
			continue
		}
		if waivable {
			if w, ok := applicableWaiver(f, waivers, now); ok {
				v.Waived = append(v.Waived, Waived{
					FindingID: f.ID, VulnID: f.VulnID, Component: f.Component, Asset: f.Asset,
					RiskScore: f.RiskScore, Waiver: w.Label(), Expires: w.ExpiresAt,
				})
				continue
			} else if w, ok := tooLongForCritical(f, waivers, now); ok {
				reasons = append(reasons, fmt.Sprintf("%s runs longer than the %d days allowed for a critical finding",
					w.Label(), int(CriticalWaiverLimit.Hours()/24)))
			}
		}
		v.Violations = append(v.Violations, Violation{
			FindingID: f.ID, VulnID: f.VulnID, Component: f.Component, Asset: f.Asset,
			Severity: f.Severity, RiskScore: f.RiskScore, Reasons: reasons,
		})
	}
	for _, vi := range v.Violations {
		v.Reasons = append(v.Reasons, fmt.Sprintf("%s in %s: %s", vi.VulnID, orDash(vi.Component), strings.Join(vi.Reasons, ", ")))
	}
	v.Reasons = capReasons(v.Reasons)
	v.Allowed = len(v.Violations) == 0
	v.ViolationCount, v.WaivedCount = len(v.Violations), len(v.Waived)
	return v
}

// Brief returns the verdict with at most n violations and n waived
// findings listed; the counts still say how many there are. The decision
// and its reasons (already capped) are unchanged. An image with thousands
// of findings would otherwise make an answer of megabytes, more than its
// reader accepts.
func (v Verdict) Brief(n int) Verdict {
	if len(v.Violations) > n {
		v.Violations = v.Violations[:n:n]
	}
	if len(v.Waived) > n {
		v.Waived = v.Waived[:n:n]
	}
	return v
}

// findingReasons says why one finding breaks policy, and whether a waiver
// could excuse it. Only a score above the limit can be waived: a known
// exploited CVE is being used against someone right now, a leaked secret
// needs rotating rather than accepting, and an unscored finding has not
// been judged at all.
func findingReasons(p Policy, f Finding) (reasons []string, waivable bool) {
	waivable = true
	if f.RiskScore == nil {
		// Fail closed: a gate that passed unscored findings would pass
		// whenever the prioritizer had not run.
		reasons = append(reasons, "not scored")
		waivable = false
	} else if *f.RiskScore > p.MaxRisk {
		reasons = append(reasons, fmt.Sprintf("risk %.1f > %g", *f.RiskScore, p.MaxRisk))
	}
	if f.KEV {
		reasons = append(reasons, "known exploited (KEV), which no waiver covers")
		waivable = false
	}
	// A high-severity secret scores exactly 80 and would pass a limit of
	// 80, but a leaked credential needs no exploit.
	if f.Kind == "secret" {
		reasons = append(reasons, "leaked secret, which no waiver covers")
		waivable = false
	}
	return reasons, waivable
}

func applicableWaiver(f Finding, waivers []Waiver, now time.Time) (Waiver, bool) {
	for _, w := range waivers {
		if !w.Active(now) || !w.matches(f) {
			continue
		}
		if f.Severity == "critical" && w.ExpiresAt.Sub(w.GrantedAt) > CriticalWaiverLimit {
			continue
		}
		return w, true
	}
	return Waiver{}, false
}

// tooLongForCritical finds a waiver that would have applied but for the
// critical limit, so the reason can say so instead of looking unwaived.
func tooLongForCritical(f Finding, waivers []Waiver, now time.Time) (Waiver, bool) {
	if f.Severity != "critical" {
		return Waiver{}, false
	}
	for _, w := range waivers {
		if w.Active(now) && w.matches(f) {
			return w, true
		}
	}
	return Waiver{}, false
}

// ImageEvidence is everything Drawbridge knows about one image digest.
type ImageEvidence struct {
	Digest    string
	Asset     string // the asset its latest scan recorded; empty if never scanned
	ScannedAt time.Time
	Covered   []string // kinds of finding that scan looked for
	Findings  []Finding
}

// requiredCoverage is what an image's latest scan must have looked for. A
// scan that skipped secrets cannot say the image has none.
var requiredCoverage = []string{"vulnerability", "secret"}

// EvaluateImage judges one image digest. This is the deploy gate's
// question: may a pod run this image?
func EvaluateImage(p Policy, ev ImageEvidence, waivers []Waiver, now time.Time) Verdict {
	if ev.Asset == "" {
		return Verdict{Digest: ev.Digest, Reasons: []string{"never scanned by Drawbridge"},
			Violations: []Violation{}, Waived: []Waived{}}
	}
	v := Evaluate(p, ev.Findings, waivers, now)
	v.Digest = ev.Digest
	scanned := ev.ScannedAt
	v.ScannedAt = &scanned

	// Image-level reasons go first: they say the evidence itself is not
	// good enough, which matters more than any one finding.
	var image []string
	if age := now.Sub(ev.ScannedAt); age > p.MaxScanAge {
		image = append(image, fmt.Sprintf("last scanned %s ago; the limit is %s", days(age), days(p.MaxScanAge)))
	}
	for _, k := range requiredCoverage {
		if !slices.Contains(ev.Covered, k) {
			image = append(image, fmt.Sprintf("the latest scan did not look for %s findings", k))
		}
	}
	// Scores carry KEV and EPSS. Old scores would miss a CVE added to KEV
	// since, which is exactly what should block.
	for _, f := range ev.Findings {
		if f.EnrichedAt != nil && now.Sub(*f.EnrichedAt) > p.MaxScanAge {
			image = append(image, fmt.Sprintf("scores are %s old; the limit is %s", days(now.Sub(*f.EnrichedAt)), days(p.MaxScanAge)))
			break
		}
	}
	if len(image) > 0 {
		// Rebuilt from the violations so the cap counts every reason.
		all := image
		for _, vi := range v.Violations {
			all = append(all, fmt.Sprintf("%s in %s: %s", vi.VulnID, orDash(vi.Component), strings.Join(vi.Reasons, ", ")))
		}
		v.Reasons = capReasons(all)
	}
	v.Allowed = len(v.Reasons) == 0
	return v
}

// capReasons keeps the first reasons and counts the rest.
func capReasons(rs []string) []string {
	if len(rs) <= maxReasons {
		return rs
	}
	return append(rs[:maxReasons-1:maxReasons-1], fmt.Sprintf("and %d more", len(rs)-(maxReasons-1)))
}

// days formats a duration in whole days, or hours under two days.
func days(d time.Duration) string {
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// digestPattern is an OCI manifest digest. Lower-case hex only: digests
// are compared as strings, so "ABC" and "abc" must not both pass.
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidDigest reports whether s is a sha256 manifest digest.
func ValidDigest(s string) bool { return digestPattern.MatchString(s) }
