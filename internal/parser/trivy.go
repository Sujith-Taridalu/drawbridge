package parser

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// trivyReport mirrors the parts of `trivy ... --format json` output that we
// use (schema version 2). Fields we do not name are ignored by the decoder.
type trivyReport struct {
	SchemaVersion int
	ArtifactName  string
	ArtifactType  string
	Metadata      struct {
		ImageID     string
		RepoDigests []string
	}
	Results []struct {
		Target          string
		Class           string
		Vulnerabilities []struct {
			VulnerabilityID  string
			PkgName          string
			PkgPath          string
			InstalledVersion string
			FixedVersion     string
			Severity         string
			Title            string
			Description      string
			CVSS             map[string]struct{ V3Score float64 }
		}
		Misconfigurations []struct {
			ID          string
			AVDID       string
			Title       string
			Description string
			Severity    string
			Status      string
		}
		Secrets []struct {
			RuleID    string
			Severity  string
			Title     string
			StartLine int
			// The report also has a Match field holding the secret itself
			// (partly masked). It is left out of this struct on purpose so
			// the secret is never decoded, logged or stored.
		}
	}
}

// ParseTrivy reads a Trivy JSON report for an image, filesystem or repository.
func ParseTrivy(r io.Reader, _ Options) (finding.ScanResult, error) {
	var rep trivyReport
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return finding.ScanResult{}, fmt.Errorf("trivy: invalid JSON: %w", err)
	}
	if rep.SchemaVersion != 2 {
		return finding.ScanResult{}, fmt.Errorf("trivy: unsupported schema version %d (want 2)", rep.SchemaVersion)
	}
	if rep.ArtifactName == "" {
		return finding.ScanResult{}, errors.New("trivy: report has no ArtifactName")
	}

	asset := finding.Asset{Type: trivyAssetType(rep.ArtifactType), Name: rep.ArtifactName}
	// Prefer the registry digest (repo@sha256:...) over the local image ID:
	// the registry digest is what a deploy references.
	if len(rep.Metadata.RepoDigests) > 0 {
		if _, digest, ok := strings.Cut(rep.Metadata.RepoDigests[0], "@"); ok {
			asset.Digest = digest
		}
	} else {
		asset.Digest = rep.Metadata.ImageID
	}

	out := finding.ScanResult{Assets: []finding.Asset{asset}}
	for _, res := range rep.Results {
		for _, v := range res.Vulnerabilities {
			f := finding.Finding{
				Kind:             finding.KindVulnerability,
				AssetType:        asset.Type,
				Asset:            asset.Name,
				VulnID:           v.VulnerabilityID,
				Component:        v.PkgName,
				Location:         v.PkgPath,
				InstalledVersion: v.InstalledVersion,
				FixedVersion:     v.FixedVersion,
				Title:            v.Title,
				Description:      v.Description,
				Severity:         trivySeverity(v.Severity),
				CVSS:             trivyCVSS(v.CVSS),
			}
			// Language packages can appear in several lockfiles; the target
			// (the lockfile path) tells them apart. OS packages are unique
			// per image, so no extra location is needed.
			if f.Location == "" && res.Class == "lang-pkgs" {
				f.Location = res.Target
			}
			if strings.HasPrefix(strings.ToUpper(v.VulnerabilityID), "CVE-") {
				f.CVEs = []string{v.VulnerabilityID}
			}
			if f.Title == "" {
				f.Title = v.VulnerabilityID + " in " + v.PkgName
			}
			out.Findings = append(out.Findings, f)
		}

		for _, m := range res.Misconfigurations {
			if m.Status != "FAIL" {
				continue // PASS and EXCEPTION entries are not problems
			}
			id := m.AVDID
			if id == "" {
				id = m.ID
			}
			out.Findings = append(out.Findings, finding.Finding{
				Kind:        finding.KindMisconfig,
				AssetType:   asset.Type,
				Asset:       asset.Name,
				VulnID:      id,
				Component:   res.Target, // the file that failed the check
				Title:       m.Title,
				Description: m.Description,
				Severity:    trivySeverity(m.Severity),
			})
		}

		for _, s := range res.Secrets {
			out.Findings = append(out.Findings, finding.Finding{
				Kind:      finding.KindSecret,
				AssetType: asset.Type,
				Asset:     asset.Name,
				VulnID:    "SECRET-" + s.RuleID,
				Component: res.Target,
				Location:  "line " + strconv.Itoa(s.StartLine),
				Title:     s.Title,
				Severity:  trivySeverity(s.Severity),
			})
		}
	}
	return out, nil
}

func trivyAssetType(t string) finding.AssetType {
	switch t {
	case "container_image":
		return finding.AssetImage
	case "repository":
		return finding.AssetRepository
	default:
		return finding.AssetFilesystem
	}
}

func trivySeverity(s string) finding.Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return finding.Critical
	case "HIGH":
		return finding.High
	case "MEDIUM":
		return finding.Medium
	case "LOW":
		return finding.Low
	default:
		// UNKNOWN means the scanner has no rating yet. Treating that as
		// "info" would hide it, so it lands in the middle until rated.
		return finding.Medium
	}
}

// trivyCVSS picks one score from the per-vendor map: NVD's if present,
// otherwise the highest any vendor gives. Returns nil when there is none.
func trivyCVSS(scores map[string]struct{ V3Score float64 }) *float64 {
	if nvd, ok := scores["nvd"]; ok && nvd.V3Score > 0 {
		return &nvd.V3Score
	}
	var best float64
	for _, s := range scores {
		if s.V3Score > best {
			best = s.V3Score
		}
	}
	if best == 0 {
		return nil
	}
	return &best
}
