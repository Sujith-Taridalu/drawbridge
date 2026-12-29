// Package finding defines the one record shape that every scanner's output
// is converted into. Parsers produce Findings, the store persists them, the
// API serves them. Nothing in this package knows about HTTP or SQL, which
// keeps the core model easy to test and easy to reason about.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Severity is the normalized five-level scale. Each scanner has its own
// vocabulary (Trivy: CRITICAL..UNKNOWN, SonarQube: BLOCKER..INFO, Nessus:
// 0..4); parsers translate into this one.
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// Valid reports whether s is one of the five known levels.
func (s Severity) Valid() bool {
	switch s {
	case Critical, High, Medium, Low, Info:
		return true
	}
	return false
}

// Kind says what sort of problem a finding is.
type Kind string

const (
	KindVulnerability Kind = "vulnerability"    // a known flaw in a package or service
	KindMisconfig     Kind = "misconfiguration" // an insecure setting (Dockerfile, IaC)
	KindSecret        Kind = "secret"           // a credential committed to code or baked into an image
	KindCode          Kind = "code"             // a flaw in first-party source (SAST)
)

// Valid reports whether k is one of the four known kinds.
func (k Kind) Valid() bool {
	switch k {
	case KindVulnerability, KindMisconfig, KindSecret, KindCode:
		return true
	}
	return false
}

// AssetType says what sort of thing was scanned.
type AssetType string

const (
	AssetImage      AssetType = "image"
	AssetHost       AssetType = "host"
	AssetRepository AssetType = "repository"
	AssetFilesystem AssetType = "filesystem"
)

// Asset is one scanned thing. A scan lists every asset it covered, including
// assets with zero findings: a clean result is what lets us mark old findings
// as resolved.
type Asset struct {
	Type   AssetType `json:"type"`
	Name   string    `json:"name"`
	Digest string    `json:"digest,omitempty"` // image digest, when the scanner reports one
}

// Normalize cleans an asset the same way findings are cleaned, so an asset's
// name always matches the name on its findings.
func (a *Asset) Normalize() {
	a.Name = clean(a.Name, maxFieldLen)
	a.Digest = clean(a.Digest, maxFieldLen)
}

// Key identifies an asset across scans.
func (a Asset) Key() string { return string(a.Type) + ":" + a.Name }

// Finding is one problem on one asset, in scanner-independent form.
type Finding struct {
	Kind             Kind      `json:"kind"`
	AssetType        AssetType `json:"asset_type"`
	Asset            string    `json:"asset"`
	VulnID           string    `json:"vuln_id"`            // CVE-2023-4911, DS-0002, python:S5145, NESSUS-12345
	CVEs             []string  `json:"cves"`               // every CVE this finding maps to; drives enrichment
	Component        string    `json:"component"`          // package, file path, or port/protocol
	Location         string    `json:"location,omitempty"` // extra disambiguator when component alone is not unique
	InstalledVersion string    `json:"installed_version,omitempty"`
	FixedVersion     string    `json:"fixed_version,omitempty"`
	Title            string    `json:"title"`
	Description      string    `json:"description,omitempty"`
	Severity         Severity  `json:"severity"`
	CVSS             *float64  `json:"cvss,omitempty"` // pointer because "no score" and "score 0.0" are different
}

const (
	maxTitleLen       = 300
	maxDescriptionLen = 4000
	maxFieldLen       = 512
)

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// Normalize cleans a finding in place so that everything downstream can trust
// it. Scanner output is untrusted input: it can contain invalid UTF-8, NUL
// bytes (which Postgres text columns reject) or megabytes of description.
func (f *Finding) Normalize() {
	f.Asset = clean(f.Asset, maxFieldLen)
	f.VulnID = clean(f.VulnID, maxFieldLen)
	f.Component = clean(f.Component, maxFieldLen)
	f.Location = clean(f.Location, maxFieldLen)
	f.InstalledVersion = clean(f.InstalledVersion, maxFieldLen)
	f.FixedVersion = clean(f.FixedVersion, maxFieldLen)
	f.Title = clean(f.Title, maxTitleLen)
	f.Description = clean(f.Description, maxDescriptionLen)

	// Keep only well-formed CVE IDs, upper-cased, sorted, without duplicates.
	seen := make(map[string]bool)
	cves := make([]string, 0, len(f.CVEs))
	for _, c := range f.CVEs {
		c = strings.ToUpper(strings.TrimSpace(c))
		if cvePattern.MatchString(c) && !seen[c] {
			seen[c] = true
			cves = append(cves, c)
		}
	}
	sort.Strings(cves)
	f.CVEs = cves
}

// Validate reports why a finding cannot be stored, or nil if it can.
func (f Finding) Validate() error {
	switch {
	case f.Asset == "":
		return errors.New("finding has no asset")
	case f.VulnID == "":
		return errors.New("finding has no vuln_id")
	case f.Title == "":
		return errors.New("finding has no title")
	case !f.Severity.Valid():
		return fmt.Errorf("finding has unknown severity %q", f.Severity)
	case f.CVSS != nil && (*f.CVSS < 0 || *f.CVSS > 10):
		return fmt.Errorf("finding has CVSS %v outside 0-10", *f.CVSS)
	}
	return nil
}

// Fingerprint is the identity of a finding: the same problem on the same
// asset always hashes to the same value, no matter which scanner reported it
// or when. It is what makes ingestion idempotent and deduplication possible.
//
// The scanner name is deliberately left out, so two scanners that report the
// same CVE in the same package on the same asset collapse into one finding.
// Severity and title are left out too: they can change between scans without
// the problem being a different problem.
func (f Finding) Fingerprint() string {
	h := sha256.New()
	for _, part := range []string{
		string(f.AssetType), f.Asset, strings.ToUpper(f.VulnID), f.Component, f.Location,
	} {
		h.Write([]byte(part))
		// A NUL byte after every field keeps ("ab","c") and ("a","bc") from
		// hashing identically. Normalize has already removed NULs from the
		// fields themselves, so the separator cannot be forged.
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ScanResult is what a parser returns for one uploaded report.
type ScanResult struct {
	Assets   []Asset
	Findings []Finding
	// Covered lists the kinds of finding the scan looked for. Only those
	// kinds are resolved: a scan that did not look for secrets says nothing
	// about whether an old secret is still there.
	Covered []Kind
}

// clean makes s safe to store: valid UTF-8, no NUL bytes, trimmed, and at
// most max runes long.
func clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		// Cut on a rune boundary; slicing bytes could split a character.
		s = string([]rune(s)[:max])
	}
	return s
}
