package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// sonarExport mirrors the response of SonarQube's GET /api/issues/search.
type sonarExport struct {
	Total  int `json:"total"`
	Paging struct {
		Total int `json:"total"`
	} `json:"paging"`
	Issues []struct {
		Key         string        `json:"key"`
		Rule        string        `json:"rule"`
		Severity    string        `json:"severity"`
		Component   string        `json:"component"`
		Project     string        `json:"project"`
		Status      string        `json:"status"`
		IssueStatus string        `json:"issueStatus"`
		Message     string        `json:"message"`
		Type        string        `json:"type"`
		Impacts     []sonarImpact `json:"impacts"`
	} `json:"issues"`
	Components []struct {
		Key       string `json:"key"`
		Qualifier string `json:"qualifier"`
	} `json:"components"`
}

// sonarImpact is the newer per-quality rating attached to an issue.
type sonarImpact struct {
	SoftwareQuality string `json:"softwareQuality"`
	Severity        string `json:"severity"`
}

// ParseSonarQube reads a SonarQube issues export and keeps the open security
// issues. Bugs and code smells are a code-quality concern, not ours.
func ParseSonarQube(r io.Reader, opts Options) (finding.ScanResult, error) {
	if err := refuseTrivyOptions("sonarqube", opts); err != nil {
		return finding.ScanResult{}, err
	}
	var exp sonarExport
	if err := json.NewDecoder(r).Decode(&exp); err != nil {
		return finding.ScanResult{}, fmt.Errorf("sonarqube: invalid JSON: %w", err)
	}
	if exp.Issues == nil {
		return finding.ScanResult{}, fmt.Errorf("sonarqube: no \"issues\" array; expected the output of /api/issues/search")
	}

	// The search API pages its results. One page out of several would make
	// every issue on the other pages look fixed, so refuse it.
	total := exp.Total
	if exp.Paging.Total > total {
		total = exp.Paging.Total
	}
	if total > len(exp.Issues) {
		return finding.ScanResult{}, fmt.Errorf("sonarqube: %w: got %d of %d issues; export every page into one file",
			ErrPartial, len(exp.Issues), total)
	}

	// An issues export lists code findings and nothing else.
	out := finding.ScanResult{Covered: []finding.Kind{finding.KindCode}}
	seenAsset := make(map[string]bool)
	addAsset := func(name string) {
		if name != "" && !seenAsset[name] {
			seenAsset[name] = true
			out.Assets = append(out.Assets, finding.Asset{Type: finding.AssetRepository, Name: name})
		}
	}
	addAsset(opts.DeclaredAsset)
	for _, c := range exp.Components {
		if c.Qualifier == "TRK" { // TRK is SonarQube's qualifier for a project
			addAsset(c.Key)
		}
	}

	for _, is := range exp.Issues {
		addAsset(is.Project)

		sev, security := sonarSeverity(is.Type, is.Severity, is.Impacts)
		if !security || sonarClosed(is.Status, is.IssueStatus) {
			continue
		}
		// Component looks like "project:path/to/file.py"; keep the path.
		file := strings.TrimPrefix(is.Component, is.Project+":")

		out.Findings = append(out.Findings, finding.Finding{
			Kind:      finding.KindCode,
			AssetType: finding.AssetRepository,
			Asset:     is.Project,
			VulnID:    is.Rule,
			Component: file,
			// SonarQube's issue key stays the same when code moves, unlike a
			// line number, so the finding keeps its identity across edits.
			Location: is.Key,
			Title:    is.Message,
			Severity: sev,
		})
	}
	return out, nil
}

// sonarSeverity decides whether an issue is a security issue and how severe.
// Newer SonarQube versions rate each issue per "software quality"; older
// ones give a single type and severity. Both are handled.
func sonarSeverity(issueType, legacy string, impacts []sonarImpact) (finding.Severity, bool) {
	for _, im := range impacts {
		if im.SoftwareQuality == "SECURITY" {
			switch im.Severity {
			case "BLOCKER":
				return finding.Critical, true
			case "HIGH":
				return finding.High, true
			case "MEDIUM":
				return finding.Medium, true
			case "LOW":
				return finding.Low, true
			default:
				return finding.Info, true
			}
		}
	}
	if issueType != "VULNERABILITY" {
		return "", false
	}
	switch legacy {
	case "BLOCKER":
		return finding.Critical, true
	case "CRITICAL":
		return finding.High, true
	case "MAJOR":
		return finding.Medium, true
	case "MINOR":
		return finding.Low, true
	default:
		return finding.Info, true
	}
}

func sonarClosed(status, issueStatus string) bool {
	switch status {
	case "RESOLVED", "CLOSED":
		return true
	}
	switch issueStatus {
	case "FIXED", "FALSE_POSITIVE", "ACCEPTED":
		return true
	}
	return false
}
