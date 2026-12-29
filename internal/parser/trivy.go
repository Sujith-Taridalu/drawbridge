package parser

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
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
		// ImageID is deliberately not decoded: it is the config digest,
		// which nothing downstream should mistake for the image's digest.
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
			CVSS             map[string]trivyScores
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
func ParseTrivy(r io.Reader, opts Options) (finding.ScanResult, error) {
	// Checked before the body is read: without coverage the report cannot
	// be ingested, so there is no point decoding it.
	covered, err := trivyCoverage(opts.Scanners)
	if err != nil {
		return finding.ScanResult{}, err
	}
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
	// The uploader's name wins when given: it is how a CI job says "this
	// checkout is github.com/acme/web" when Trivy only saw a path.
	//
	// Without one, a filesystem scan must name something stable. For
	// `trivy fs .` the ArtifactName is ".", the same for every project. As
	// an asset name it would let a clean scan of one project resolve another
	// project's findings, so refuse rather than guess.
	if opts.DeclaredAsset != "" {
		asset.Name = opts.DeclaredAsset
	} else if asset.Type != finding.AssetImage && isRelativePath(asset.Name) {
		return finding.ScanResult{}, fmt.Errorf(
			"trivy: the report names the scanned path %q, which does not identify a project; "+
				"pass ?asset=<name> (drawbridge upload --asset) to name it", asset.Name)
	}
	asset.Digest, err = trivyDigest(asset.Type, rep.Metadata.RepoDigests, opts.Digest)
	if err != nil {
		return finding.ScanResult{}, err
	}
	// Findings belong to an asset name. If every release of
	// ghcr.io/acme/web shared that name, scanning release B would resolve
	// release A's findings, and the deploy gate would then admit A as
	// clean. Named by digest, each release keeps its own findings.
	if asset.Type == finding.AssetImage && asset.Digest != "" {
		asset.Name = imageRepository(asset.Name) + "@" + asset.Digest
	}

	out := finding.ScanResult{Assets: []finding.Asset{asset}, Covered: covered}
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
			// Trivy 0.77 names a check "DS-0002" in ID and has no AVDID.
			// Older versions wrote ID "DS002" and AVDID "AVD-DS-0002".
			// Dropping "AVD-" gives the same name either way, so upgrading
			// Trivy does not change a finding's identity.
			id := strings.TrimPrefix(m.AVDID, "AVD-")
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

// trivyScannerKinds maps the names of trivy's --scanners flag to the kind
// of finding each one produces. "license" is accepted and ignored: license
// findings are not stored, so there is nothing for it to resolve.
var trivyScannerKinds = map[string]finding.Kind{
	"vuln":      finding.KindVulnerability,
	"misconfig": finding.KindMisconfig,
	"secret":    finding.KindSecret,
}

// trivyCoverage turns the declared scanner names into the kinds the scan
// covered. Trivy's JSON report does not record which scanners ran, and a
// secret scan that finds nothing leaves no trace in it, so the uploader
// must say. Guessing wrong would resolve findings that are still there.
func trivyCoverage(scanners []string) ([]finding.Kind, error) {
	if len(scanners) == 0 {
		return nil, errors.New("trivy: the report does not record which scanners ran; " +
			"pass ?scanners= with the value of trivy's --scanners flag (drawbridge upload --scanners vuln,secret)")
	}
	seen := make(map[finding.Kind]bool)
	var covered []finding.Kind
	for _, name := range scanners {
		if name == "license" {
			continue
		}
		kind, ok := trivyScannerKinds[name]
		if !ok {
			return nil, fmt.Errorf("trivy: unknown scanner %q in ?scanners=; known: vuln, misconfig, secret, license", name)
		}
		if !seen[kind] {
			seen[kind] = true
			covered = append(covered, kind)
		}
	}
	if len(covered) == 0 {
		return nil, errors.New("trivy: ?scanners= names no scanner whose findings are stored (vuln, misconfig, secret)")
	}
	return covered, nil
}

// imageRepository strips the tag and digest from an image reference:
// "ghcr.io/acme/web:1.2@sha256:..." becomes "ghcr.io/acme/web". A colon
// before the last slash is a registry port ("localhost:5000/web"), not a tag.
func imageRepository(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// manifestDigest is the form of an OCI manifest digest. Lower-case hex only:
// digests are compared as strings, so "ABC" and "abc" must not both pass.
var manifestDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// trivyDigest decides an image's manifest digest: the hash a registry
// serves, a deploy references and cosign signs. Trivy's ImageID is the
// config digest, a different hash that none of those use, so it is never
// recorded. A report of a pulled image carries the manifest digest in
// RepoDigests; a scan of a local image or OCI layout does not, and the
// uploader declares it. A declaration that contradicts the report is
// refused, because one of the two is describing a different image.
func trivyDigest(t finding.AssetType, repoDigests []string, declared string) (string, error) {
	var fromReport []string
	for _, rd := range repoDigests {
		if _, d, ok := strings.Cut(rd, "@"); ok {
			fromReport = append(fromReport, d)
		}
	}
	if declared == "" {
		if len(fromReport) > 0 {
			return fromReport[0], nil
		}
		return "", nil
	}
	if t != finding.AssetImage {
		return "", errors.New("trivy: ?digest= applies only to image scans")
	}
	if !manifestDigest.MatchString(declared) {
		return "", errors.New("trivy: ?digest= must look like sha256: followed by 64 lower-case hex digits")
	}
	if len(fromReport) > 0 && !slices.Contains(fromReport, declared) {
		return "", fmt.Errorf("trivy: ?digest= %s contradicts the report's repository digests %v", declared, fromReport)
	}
	return declared, nil
}

// isRelativePath reports whether a filesystem artifact name is a path
// relative to wherever Trivy ran. Absolute paths and repository URLs are
// stable enough to identify a project; "." and "src/app" are not.
func isRelativePath(name string) bool {
	return !strings.HasPrefix(name, "/") && !strings.Contains(name, "://")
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

// trivyScores is one vendor's entry in Trivy's per-vendor CVSS map. Trivy
// omits a version the vendor did not score, which decodes as zero.
type trivyScores struct {
	V2Score float64
	V3Score float64
}

// trivyCVSS picks one score from the per-vendor map. CVSS v3 is preferred.
// v2 is the fallback because CVEs from before v3 existed (2015) often have
// only a v2 score, and a real score beats guessing from severity. The
// Nessus parser makes the same choice. Returns nil when there is no score.
func trivyCVSS(scores map[string]trivyScores) *float64 {
	v3 := make(map[string]float64, len(scores))
	v2 := make(map[string]float64, len(scores))
	for vendor, s := range scores {
		v3[vendor] = s.V3Score
		v2[vendor] = s.V2Score
	}
	if best := nvdOrHighest(v3); best != nil {
		return best
	}
	return nvdOrHighest(v2)
}

// nvdOrHighest returns NVD's score if it has one, otherwise the highest any
// vendor gives, or nil if no vendor gives one.
func nvdOrHighest(byVendor map[string]float64) *float64 {
	if nvd := byVendor["nvd"]; nvd > 0 {
		return &nvd
	}
	var best float64
	for _, s := range byVendor {
		if s > best {
			best = s
		}
	}
	if best == 0 {
		return nil
	}
	return &best
}
