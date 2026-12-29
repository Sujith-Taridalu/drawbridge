// Package store persists scans and findings in Postgres.
//
// This is the only package that contains SQL. Everything above it works with
// the plain Go types defined in this file.
package store

import (
	"errors"
	"fmt"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// ErrNotFound is returned when a requested row does not exist.
var ErrNotFound = errors.New("not found")

// ScanInput is one parsed report, ready to be written.
type ScanInput struct {
	Source         string
	IdempotencyKey string // optional; a repeated key makes the upload a no-op
	PayloadSHA256  string
	ReceivedAt     time.Time
	Assets         []finding.Asset
	Findings       []finding.Finding // normalized, validated, one per fingerprint
	Covered        []finding.Kind    // kinds the scan looked for; only these are resolved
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
}
