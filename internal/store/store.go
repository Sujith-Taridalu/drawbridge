// Package store persists scans and findings in Postgres.
//
// This is the only package that contains SQL. Everything above it works with
// the plain Go types defined in this file.
package store

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// ErrNotFound is returned when a requested row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a request contradicts what is stored. The
// wrapped message says what, and is safe to show the caller.
var ErrConflict = errors.New("conflict")

// ScanInput is one parsed report, ready to be written.
type ScanInput struct {
	Source         string
	IdempotencyKey string // optional; a repeated key makes the upload a no-op
	PayloadSHA256  string
	ReceivedAt     time.Time
	Assets         []finding.Asset
	Findings       []finding.Finding // normalized, validated, one per fingerprint
	Covered        []finding.Kind    // kinds the scan looked for; only these are resolved
	UploadedBy     string            // the caller's SPIFFE ID
	RequestID      string            // for the audit log
}

// ScanSummary reports what ingesting a scan changed.
type ScanSummary struct {
	ScanID     int64     `json:"scan_id"`
	Source     string    `json:"source"`
	ReceivedAt time.Time `json:"received_at"`
	Assets     int       `json:"assets"`
	Findings   int       `json:"findings"`
	Covered    []string  `json:"covered"`   // kinds of finding the scan looked for
	New        int       `json:"new"`       // never seen before
	Reopened   int       `json:"reopened"`  // was resolved, is back
	Resolved   int       `json:"resolved"`  // no scanner reports it any more
	Duplicate  bool      `json:"duplicate"` // true when the idempotency key was already used
	// The SPIFFE ID that uploaded it; "" for scans from before phase 4.
	UploadedBy string `json:"uploaded_by"`
}

// StoredFinding is a finding plus everything the system has learned about it.
type StoredFinding struct {
	ID          int64  `json:"id"`
	Fingerprint string `json:"fingerprint"`
	// Embedding copies Finding's fields into this struct, so the JSON is flat.
	finding.Finding
	Status     string     `json:"status"`
	Sources    []string   `json:"sources"` // scanners that currently report it
	FirstSeen  time.Time  `json:"first_seen"`
	LastSeen   time.Time  `json:"last_seen"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`

	EPSS           *float64   `json:"epss,omitempty"`
	EPSSPercentile *float64   `json:"epss_percentile,omitempty"`
	KEV            bool       `json:"kev"`
	KEVDueDate     string     `json:"kev_due_date,omitempty"`
	RiskScore      *float64   `json:"risk_score,omitempty"`
	SLADue         *time.Time `json:"sla_due,omitempty"`
	EnrichedAt     *time.Time `json:"enriched_at,omitempty"`
}

// Filter narrows a findings listing. Zero values mean "no restriction".
type Filter struct {
	Status     string // "open" or "resolved"
	Severities []string
	Asset      string
	Source     string
	CVE        string
	KEVOnly    bool
	MinRisk    *float64
	Limit      int
	Offset     int
	// Current, when set, hides findings on image digests that are neither
	// scanned since Current.ScannedSince nor running. Nothing rescans a
	// release that no longer runs, so without it every old release's
	// findings stay open forever.
	Current *Current
}

// Enrichment is the threat context the prioritizer attaches to one finding.
type Enrichment struct {
	ID             int64     `json:"id"`
	EPSS           *float64  `json:"epss"`
	EPSSPercentile *float64  `json:"epss_percentile"`
	KEV            bool      `json:"kev"`
	KEVDueDate     *string   `json:"kev_due_date"`
	RiskScore      float64   `json:"risk_score"`
	SLADue         time.Time `json:"sla_due"`
}

// Validate checks an enrichment before it is written. The database has the
// same range checks as constraints; validating here turns a violation into a
// clear client error instead of a failed transaction.
func (e Enrichment) Validate() error {
	inUnit := func(p *float64) bool { return p == nil || (*p >= 0 && *p <= 1) }
	switch {
	case e.ID <= 0:
		return errors.New("id must be positive")
	case !inUnit(e.EPSS):
		return errors.New("epss must be between 0 and 1")
	case !inUnit(e.EPSSPercentile):
		return errors.New("epss_percentile must be between 0 and 1")
	case e.RiskScore < 0 || e.RiskScore > 100:
		return errors.New("risk_score must be between 0 and 100")
	case e.SLADue.IsZero():
		return errors.New("sla_due is required")
	}
	if e.KEVDueDate != nil {
		if _, err := time.Parse(time.DateOnly, *e.KEVDueDate); err != nil {
			return fmt.Errorf("kev_due_date must be YYYY-MM-DD")
		}
	}
	return nil
}

// Summary is the dashboard view of the whole database.
type Summary struct {
	Open           int            `json:"open"`
	Resolved       int            `json:"resolved"`
	OpenBySeverity map[string]int `json:"open_by_severity"`
	OpenKEV        int            `json:"open_kev"`
	Overdue        int            `json:"overdue"`
	Unenriched     int            `json:"unenriched"`
	AffectedAssets int            `json:"affected_assets"`
	// Image digests not scanned since the cut-off and not running, whose
	// findings the other counts leave out. Reported so they are never
	// silently invisible.
	StaleImageAssets int `json:"stale_image_assets"`
	// From the inventory of running digests: how many run, how many of
	// those were never scanned or not since the cut-off (their findings
	// are counted above, but they need a rescan), and when the latest
	// inventory arrived (null if none ever did).
	RunningImages       int        `json:"running_images"`
	RunningUnscanned    int        `json:"running_unscanned"`
	RunningStale        int        `json:"running_stale"`
	InventoryReportedAt *time.Time `json:"inventory_reported_at"`
}

// WaiverInput is a waiver as a caller asks for it.
type WaiverInput struct {
	Key        string    `json:"key,omitempty"` // only for entries of the waiver file
	Repository string    `json:"repository"`
	Kind       string    `json:"kind"`
	VulnID     string    `json:"vuln_id"`
	Component  string    `json:"component"`
	Owner      string    `json:"owner"`
	Reason     string    `json:"reason"`
	Granted    time.Time `json:"granted"`
	Expires    time.Time `json:"expires"`
}

// MaxWaiverDays is the longest a waiver may run. The database enforces it
// too; checking here turns a violation into a clear message.
const MaxWaiverDays = 90

var waiverKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Validate checks a waiver before it is written. now bounds the grant date:
// a waiver cannot claim to have been granted in the future.
func (w WaiverInput) Validate(now time.Time) error {
	text := func(name, v string, min, max int) error {
		switch {
		case !utf8.ValidString(v) || strings.ContainsRune(v, 0):
			return fmt.Errorf("%s is not valid text", name)
		case utf8.RuneCountInString(v) < min:
			return fmt.Errorf("%s is required", name)
		case utf8.RuneCountInString(v) > max:
			return fmt.Errorf("%s is longer than %d characters", name, max)
		}
		return nil
	}
	for _, check := range []error{
		text("repository", w.Repository, 1, 512),
		text("vuln_id", w.VulnID, 1, 512),
		text("component", w.Component, 0, 512),
		text("owner", w.Owner, 1, 200),
		text("reason", w.Reason, 1, 2000),
	} {
		if check != nil {
			return check
		}
	}
	switch {
	case strings.ContainsAny(w.Repository, "@ \t\n"):
		return errors.New("repository must be a name without a digest, such as ghcr.io/acme/web")
	case w.Kind == string(finding.KindSecret):
		return errors.New("secret findings cannot be waived: rotate the secret")
	case w.Kind != string(finding.KindVulnerability) && w.Kind != string(finding.KindMisconfig) && w.Kind != string(finding.KindCode):
		return errors.New("kind must be vulnerability, misconfiguration or code")
	case w.Key != "" && !waiverKey.MatchString(w.Key):
		return errors.New("key must be 1-64 letters, digits, dots, dashes or underscores")
	case w.Granted.IsZero() || w.Expires.IsZero():
		return errors.New("granted and expires are required")
	case w.Granted.After(now.Add(5 * time.Minute)):
		return errors.New("granted is in the future")
	case !w.Expires.After(w.Granted):
		return errors.New("expires must be after granted")
	case w.Expires.Sub(w.Granted) > MaxWaiverDays*24*time.Hour:
		return fmt.Errorf("a waiver may run for at most %d days", MaxWaiverDays)
	}
	return nil
}

// StoredWaiver is a waiver as the database holds it.
type StoredWaiver struct {
	ID int64 `json:"id"`
	WaiverInput
	Source    string     `json:"source"` // "file" (policy/waivers.json) or "api" (drawbridge waive)
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Active    bool       `json:"active"`
	// The SPIFFE IDs that created and revoked it ("" before phase 4), and
	// for file waivers the commit the file was loaded from.
	CreatedBy    string `json:"created_by"`
	RevokedBy    string `json:"revoked_by,omitempty"`
	SourceCommit string `json:"source_commit,omitempty"`
}

// WaiverFileSource says who loaded the waiver file and from which commit.
type WaiverFileSource struct {
	By     Actor  // the loader
	Commit string // a git commit hash, or "" if the file was not committed
}

// WaiverSync reports what loading the waiver file changed.
type WaiverSync struct {
	Created   int `json:"created"`
	Unchanged int `json:"unchanged"`
	Revoked   int `json:"revoked"` // file waivers no longer in the file
}
