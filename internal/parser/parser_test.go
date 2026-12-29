package parser

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// parseSample runs a parser over a file in the repository's samples folder.
// Those files are hand-written to show the format.
func parseSample(t *testing.T, source, file string, opts Options) finding.ScanResult {
	t.Helper()
	return parseFile(t, source, "../../samples/"+file, opts)
}

// parseTestdata runs a parser over a file in testdata/. Those files are
// trimmed output from real scanner runs; testdata/README.md says how each
// was made.
func parseTestdata(t *testing.T, source, file string, opts Options) finding.ScanResult {
	t.Helper()
	return parseFile(t, source, "testdata/"+file, opts)
}

func parseFile(t *testing.T, source, path string, opts Options) finding.ScanResult {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	parse, ok := For(source)
	if !ok {
		t.Fatalf("no parser for %q", source)
	}
	res, err := parse(f, opts)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return res
}

// byVulnID indexes findings so tests can look one up by name.
func byVulnID(fs []finding.Finding) map[string]finding.Finding {
	m := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		m[f.VulnID] = f
	}
	return m
}

func TestTrivy(t *testing.T) {
	res := parseSample(t, "trivy", "trivy-nginx.json", Options{Scanners: []string{"vuln", "misconfig", "secret"}})

	if len(res.Assets) != 1 {
		t.Fatalf("assets = %d, want 1", len(res.Assets))
	}
	a := res.Assets[0]
	if a.Type != finding.AssetImage || a.Name != "registry.example.com/web/nginx@sha256:"+strings.Repeat("a", 64) {
		t.Errorf("asset = %+v", a)
	}
	if a.Digest != "sha256:"+strings.Repeat("a", 64) {
		t.Errorf("digest = %q, want the registry digest without the repo prefix", a.Digest)
	}

	// 4 OS packages + 1 pip package + 1 failed misconfiguration + 1 secret.
	// The PASS misconfiguration must be skipped.
	if len(res.Findings) != 7 {
		t.Fatalf("findings = %d, want 7", len(res.Findings))
	}
	got := byVulnID(res.Findings)

	curl := got["CVE-2023-38545"]
	if curl.Severity != finding.Critical || curl.Component != "libcurl4" || curl.FixedVersion == "" {
		t.Errorf("curl finding = %+v", curl)
	}
	if curl.CVSS == nil || *curl.CVSS != 9.8 {
		t.Errorf("curl CVSS = %v, want NVD's 9.8 rather than Red Hat's 8.1", curl.CVSS)
	}
	if len(curl.CVEs) != 1 || curl.CVEs[0] != "CVE-2023-38545" {
		t.Errorf("curl CVEs = %v", curl.CVEs)
	}

	req := got["CVE-2023-32681"]
	if req.Location != "app/requirements.txt" {
		t.Errorf("language package location = %q, want the lockfile path", req.Location)
	}
	if req.CVSS == nil || *req.CVSS != 6.1 {
		t.Errorf("requests CVSS = %v, want the vendor fallback 6.1", req.CVSS)
	}
	if got["CVE-2023-4911"].Location != "" {
		t.Error("OS packages should have no location")
	}

	mis := got["DS-0002"]
	if mis.Kind != finding.KindMisconfig || mis.Component != "Dockerfile" || len(mis.CVEs) != 0 {
		t.Errorf("misconfiguration = %+v", mis)
	}

	sec := got["SECRET-aws-access-key-id"]
	if sec.Kind != finding.KindSecret || sec.Severity != finding.Critical || sec.Location != "line 12" {
		t.Errorf("secret = %+v", sec)
	}
	if strings.Contains(sec.Title+sec.Description, "****") {
		t.Error("the matched secret text must never reach a finding")
	}
}

// TestTrivyRealImageReport parses trimmed output of a real Trivy 0.77 scan
// of nginx:1.25. Each kept finding covers a case the hand-written sample
// got wrong or left out.
func TestTrivyRealImageReport(t *testing.T) {
	res := parseTestdata(t, "trivy", "trivy-image-nginx-1.25.json", Options{Scanners: []string{"vuln", "secret"}})

	if len(res.Assets) != 1 {
		t.Fatalf("assets = %d, want 1", len(res.Assets))
	}
	a := res.Assets[0]
	if a.Type != finding.AssetImage || a.Name != "nginx@sha256:a484819eb60211f5299034ac80f6a681b06f89e65866ce91f356ed7c72af059c" {
		t.Errorf("asset = %+v, want the repository named by its digest", a)
	}
	if a.Digest != "sha256:a484819eb60211f5299034ac80f6a681b06f89e65866ce91f356ed7c72af059c" {
		t.Errorf("digest = %q, want the registry digest", a.Digest)
	}
	if len(res.Findings) != 6 {
		t.Fatalf("findings = %d, want 6", len(res.Findings))
	}
	got := byVulnID(res.Findings)

	cvss := func(id string, want float64) {
		t.Helper()
		if c := got[id].CVSS; c == nil || *c != want {
			t.Errorf("%s CVSS = %v, want %v", id, c, want)
		}
	}
	cvss("CVE-2025-0838", 9.8) // NVD v3
	cvss("CVE-2011-3374", 3.7) // NVD v3
	// Old CVEs have only CVSS v2 scores. Dropping them would leave the
	// risk score to guess from severity when the report has a real number.
	cvss("CVE-2011-3389", 4.3)
	cvss("CVE-2010-4756", 4.0) // NVD says 4.0, Red Hat 5.0: NVD wins

	// Debian advisories and temporary IDs carry no CVE, and Trivy has no
	// rating for this one: UNKNOWN lands in the middle until it is rated.
	dla := got["DLA-4726-1"]
	if dla.Severity != finding.Medium || len(dla.CVEs) != 0 || dla.CVSS != nil {
		t.Errorf("DLA finding = %+v", dla)
	}
	if tmp := got["TEMP-0841856-B18BAF"]; tmp.Component != "bash" || len(tmp.CVEs) != 0 {
		t.Errorf("TEMP finding = %+v", tmp)
	}
}

// A filesystem or config scan of "." names the scanned path ".", which is
// the same for every directory. Used as the asset name, a clean scan of one
// project would resolve another project's findings. The uploader must name
// the asset instead.
func TestTrivyRelativePathNeedsDeclaredAsset(t *testing.T) {
	for _, file := range []string{"trivy-fs-secrets.json", "trivy-config.json"} {
		f, err := os.Open("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseTrivy(f, Options{Scanners: []string{"vuln", "misconfig", "secret"}})
		f.Close()
		if err == nil || !strings.Contains(err.Error(), "?asset=") {
			t.Errorf("%s: err = %v, want a request to name the asset", file, err)
		}
	}
}

// TestTrivyRealSecretScan parses trimmed output of a real `trivy fs .` over
// a throwaway directory holding a fake AWS key.
func TestTrivyRealSecretScan(t *testing.T) {
	res := parseTestdata(t, "trivy", "trivy-fs-secrets.json", Options{DeclaredAsset: "github.com/acme/web", Scanners: []string{"vuln", "secret"}})

	if len(res.Assets) != 1 || res.Assets[0] != (finding.Asset{Type: finding.AssetFilesystem, Name: "github.com/acme/web"}) {
		t.Fatalf("assets = %+v, want the declared name", res.Assets)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(res.Findings))
	}
	got := byVulnID(res.Findings)
	id := got["SECRET-aws-access-key-id"]
	if id.Kind != finding.KindSecret || id.Severity != finding.Critical ||
		id.Component != "app/settings.py" || id.Location != "line 3" || id.Asset != "github.com/acme/web" {
		t.Errorf("access key finding = %+v", id)
	}
	if got["SECRET-aws-secret-access-key"].Location != "line 4" {
		t.Errorf("secret key finding = %+v", got["SECRET-aws-secret-access-key"])
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title+f.Description, "*") {
			t.Errorf("%s: the matched secret text must never reach a finding", f.VulnID)
		}
	}
}

// TestTrivyRealConfigScan parses trimmed output of a real `trivy config .`.
// Trivy 0.77 writes IDs such as DS-0002 and no AVDID field.
func TestTrivyRealConfigScan(t *testing.T) {
	res := parseTestdata(t, "trivy", "trivy-config.json", Options{DeclaredAsset: "github.com/acme/web", Scanners: []string{"misconfig"}})

	if len(res.Findings) != 3 {
		t.Fatalf("findings = %d, want 3", len(res.Findings))
	}
	got := byVulnID(res.Findings)
	root := got["DS-0002"]
	if root.Kind != finding.KindMisconfig || root.Component != "Dockerfile" || root.Severity != finding.High ||
		root.Title != "Image user should not be 'root'" {
		t.Errorf("DS-0002 = %+v", root)
	}
	if priv := got["KSV-0017"]; priv.Component != "k8s/deploy.yaml" || priv.Severity != finding.High {
		t.Errorf("KSV-0017 = %+v", priv)
	}
}

// Trivy 0.77 writes a check as ID "DS-0002" with no AVDID. Older versions
// wrote ID "DS002" and AVDID "AVD-DS-0002". Both must give the same
// finding, or upgrading Trivy would resolve every misconfiguration and
// open it again under a new name.
func TestTrivyMisconfigIDsAreCanonical(t *testing.T) {
	report := func(check string) string {
		return `{"SchemaVersion": 2, "ArtifactName": "/src/web", "ArtifactType": "filesystem", "Results": [
			{"Target": "Dockerfile", "Class": "config", "Misconfigurations": [
				{` + check + `, "Title": "Image user should not be 'root'", "Severity": "HIGH", "Status": "FAIL"}]}]}`
	}
	for name, check := range map[string]string{
		"trivy 0.77": `"ID": "DS-0002"`,
		"older":      `"ID": "DS002", "AVDID": "AVD-DS-0002"`,
	} {
		res, err := ParseTrivy(strings.NewReader(report(check)), Options{Scanners: []string{"misconfig"}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := res.Findings[0].VulnID; got != "DS-0002" {
			t.Errorf("%s: vuln_id = %q, want DS-0002", name, got)
		}
	}
}

// A scan of an OCI layout (the tarball CI builds, unpacked) has no
// RepoDigests, and its ImageID is the config digest. No registry reference
// or deploy uses that, so it must never be recorded as the image digest; the
// uploader declares the manifest digest instead.
func TestTrivyImageDigest(t *testing.T) {
	const manifest = "sha256:bab19375fc908d47ff66076750ea7ee1621c55edddb65c350e479806f03f9004"
	vuln := []string{"vuln", "secret"}

	res := parseTestdata(t, "trivy", "trivy-image-oci-layout.json", Options{DeclaredAsset: "ghcr.io/acme/web", Scanners: vuln})
	if d := res.Assets[0].Digest; d != "" {
		t.Errorf("digest = %q, want none: the ImageID is a config digest", d)
	}

	res = parseTestdata(t, "trivy", "trivy-image-oci-layout.json",
		Options{DeclaredAsset: "ghcr.io/acme/web", Scanners: vuln, Digest: manifest})
	if d := res.Assets[0].Digest; d != manifest {
		t.Errorf("digest = %q, want the declared manifest digest", d)
	}

	// A declared digest that agrees with the report's RepoDigests is fine.
	nginx := "sha256:a484819eb60211f5299034ac80f6a681b06f89e65866ce91f356ed7c72af059c"
	res = parseTestdata(t, "trivy", "trivy-image-nginx-1.25.json", Options{Scanners: vuln, Digest: nginx})
	if res.Assets[0].Digest != nginx {
		t.Errorf("digest = %q", res.Assets[0].Digest)
	}
}

// Findings belong to an asset name. If every release of a repository shared
// one name, scanning release B would resolve release A's findings, and the
// deploy gate would then admit A as clean. So an image whose digest is known
// is named repository@digest, whatever reference the scanner or uploader used.
func TestTrivyImageAssetIsNamedByDigest(t *testing.T) {
	const manifest = "sha256:bab19375fc908d47ff66076750ea7ee1621c55edddb65c350e479806f03f9004"
	vuln := []string{"vuln", "secret"}
	cases := map[string]struct {
		declared, digest, want string
	}{
		"declared repository": {"ghcr.io/acme/web", manifest, "ghcr.io/acme/web@" + manifest},
		"declared with a tag": {"ghcr.io/acme/web:1.2", manifest, "ghcr.io/acme/web@" + manifest},
		"registry with port":  {"localhost:5000/web:1", manifest, "localhost:5000/web@" + manifest},
		"already by digest":   {"ghcr.io/acme/web@" + manifest, manifest, "ghcr.io/acme/web@" + manifest},
		"no digest known":     {"ghcr.io/acme/web", "", "ghcr.io/acme/web"},
	}
	for name, c := range cases {
		res := parseTestdata(t, "trivy", "trivy-image-oci-layout.json",
			Options{DeclaredAsset: c.declared, Scanners: vuln, Digest: c.digest})
		if got := res.Assets[0].Name; got != c.want {
			t.Errorf("%s: asset = %q, want %q", name, got, c.want)
		}
		for _, f := range res.Findings {
			if f.Asset != c.want {
				t.Errorf("%s: finding %s is on %q, want %q", name, f.VulnID, f.Asset, c.want)
			}
		}
	}

	// Two releases of one repository are two assets, so their findings
	// have different fingerprints and neither scan can resolve the other's.
	const report = `{"SchemaVersion": 2, "ArtifactName": "ghcr.io/acme/web", "ArtifactType": "container_image",
		"Results": [{"Class": "os-pkgs", "Vulnerabilities": [
			{"VulnerabilityID": "CVE-2023-4911", "PkgName": "libc6", "Severity": "HIGH", "Title": "t"}]}]}`
	fingerprint := func(digest string) string {
		t.Helper()
		res, err := ParseTrivy(strings.NewReader(report), Options{Scanners: vuln, Digest: digest})
		if err != nil || len(res.Findings) != 1 {
			t.Fatalf("parse: %v, %d findings", err, len(res.Findings))
		}
		return res.Findings[0].Fingerprint()
	}
	if fingerprint(manifest) == fingerprint("sha256:"+strings.Repeat("c", 64)) {
		t.Error("the same finding on two digests must have two fingerprints")
	}
}

func TestTrivyImageDigestRejections(t *testing.T) {
	cases := map[string]struct {
		file string
		opts Options
	}{
		"contradicts RepoDigests": {"trivy-image-nginx-1.25.json",
			Options{Scanners: []string{"vuln"}, Digest: "sha256:bab19375fc908d47ff66076750ea7ee1621c55edddb65c350e479806f03f9004"}},
		"not sha256": {"trivy-image-oci-layout.json",
			Options{DeclaredAsset: "x", Scanners: []string{"vuln"}, Digest: "md5:abc"}},
		"short": {"trivy-image-oci-layout.json",
			Options{DeclaredAsset: "x", Scanners: []string{"vuln"}, Digest: "sha256:abc"}},
		"upper case": {"trivy-image-oci-layout.json",
			Options{DeclaredAsset: "x", Scanners: []string{"vuln"}, Digest: strings.ToUpper("sha256:bab19375fc908d47ff66076750ea7ee1621c55edddb65c350e479806f03f9004")}},
		"not an image": {"trivy-fs-secrets.json",
			Options{DeclaredAsset: "x", Scanners: []string{"secret"}, Digest: "sha256:bab19375fc908d47ff66076750ea7ee1621c55edddb65c350e479806f03f9004"}},
	}
	for name, c := range cases {
		f, err := os.Open("testdata/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseTrivy(f, c.opts)
		f.Close()
		if err == nil || !strings.Contains(err.Error(), "digest") {
			t.Errorf("%s: err = %v, want an error about the digest", name, err)
		}
	}
}

func TestTrivyRejectsBadInput(t *testing.T) {
	cases := map[string]string{
		"not json":       `<html>`,
		"old schema":     `{"SchemaVersion": 1, "ArtifactName": "x"}`,
		"no artifact":    `{"SchemaVersion": 2}`,
		"wrong document": `{"issues": []}`,
	}
	for name, body := range cases {
		if _, err := ParseTrivy(strings.NewReader(body), Options{Scanners: []string{"vuln"}}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSonarQube(t *testing.T) {
	res := parseSample(t, "sonarqube", "sonarqube-issues.json", Options{})

	if len(res.Assets) != 1 || res.Assets[0].Name != "drawbridge-demo" || res.Assets[0].Type != finding.AssetRepository {
		t.Fatalf("assets = %+v", res.Assets)
	}
	// Of 4 issues, the code smell and the already-fixed one are dropped.
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(res.Findings))
	}
	got := byVulnID(res.Findings)

	cred := got["python:S2068"]
	if cred.Severity != finding.Critical || cred.Component != "app/config.py" || cred.Kind != finding.KindCode {
		t.Errorf("hard-coded credential = %+v", cred)
	}
	if cred.Location != "AZd1x2fake0001" {
		t.Errorf("location = %q, want the SonarQube issue key", cred.Location)
	}
	// Legacy severity says MAJOR (medium); the newer security impact says
	// HIGH. The impact wins.
	if sqli := got["python:S3649"]; sqli.Severity != finding.High {
		t.Errorf("SQL injection severity = %q, want high", sqli.Severity)
	}
}

func TestSonarQubeRefusesPartialExport(t *testing.T) {
	body := `{"paging": {"total": 250}, "issues": [{"key": "a", "rule": "r", "project": "p", "type": "VULNERABILITY"}]}`
	_, err := ParseSonarQube(strings.NewReader(body), Options{})
	if !errors.Is(err, ErrPartial) {
		t.Fatalf("err = %v, want ErrPartial", err)
	}
}

func TestSonarQubeCleanExportNeedsDeclaredAsset(t *testing.T) {
	body := `{"total": 0, "issues": [], "components": []}`

	res, err := ParseSonarQube(strings.NewReader(body), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 0 {
		t.Fatalf("assets = %+v, want none: a clean export does not name its project", res.Assets)
	}

	res, err = ParseSonarQube(strings.NewReader(body), Options{DeclaredAsset: "drawbridge-demo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 1 || res.Assets[0].Name != "drawbridge-demo" {
		t.Fatalf("assets = %+v, want the declared one", res.Assets)
	}
}

func TestNessus(t *testing.T) {
	res := parseSample(t, "nessus", "lab-scan.nessus", Options{})

	// Three hosts were scanned. The third has only informational items, but
	// it must still be listed so its old findings can be resolved.
	if len(res.Assets) != 3 {
		t.Fatalf("assets = %+v, want 3", res.Assets)
	}
	if res.Assets[0].Name != "web01.lab.local" {
		t.Errorf("host name = %q, want the lower-cased FQDN", res.Assets[0].Name)
	}
	if res.Assets[1].Name != "192.168.56.20" {
		t.Errorf("host name = %q, want the IP when there is no FQDN", res.Assets[1].Name)
	}

	// Severity-0 items are skipped: 2 findings on web01, 2 on .20, 0 on .30.
	if len(res.Findings) != 4 {
		t.Fatalf("findings = %d, want 4", len(res.Findings))
	}
	got := byVulnID(res.Findings)

	log4j := got["NESSUS-155999"]
	if log4j.Severity != finding.Critical || log4j.Component != "8080/tcp" || log4j.Asset != "web01.lab.local" {
		t.Errorf("log4j = %+v", log4j)
	}
	if log4j.CVSS == nil || *log4j.CVSS != 10.0 {
		t.Errorf("log4j CVSS = %v, want the v3 score 10.0", log4j.CVSS)
	}
	if len(log4j.CVEs) != 1 || log4j.CVEs[0] != "CVE-2021-44228" {
		t.Errorf("log4j CVEs = %v", log4j.CVEs)
	}
	if !strings.Contains(log4j.Title, "< 2.15.0") {
		t.Errorf("title = %q, XML entities should be decoded", log4j.Title)
	}
	if tls := got["NESSUS-104743"]; tls.CVSS == nil || *tls.CVSS != 6.1 {
		t.Errorf("TLS 1.0 CVSS = %v, want the v2 fallback 6.1", tls.CVSS)
	}
}

func TestNessusRejectsBadInput(t *testing.T) {
	cases := map[string]string{
		"not xml":        `{"SchemaVersion": 2}`,
		"other xml":      `<html><body/></html>`,
		"truncated file": `<NessusClientData_v2><Report><ReportHost name="a"><ReportItem`,
	}
	for name, body := range cases {
		if _, err := ParseNessus(strings.NewReader(body), Options{}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// An XML bomb or external entity must not be expanded. Go's decoder rejects
// entities it does not know instead of resolving them.
func TestNessusDoesNotResolveExternalEntities(t *testing.T) {
	body := `<?xml version="1.0"?>
<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<NessusClientData_v2><Report><ReportHost name="h">
<ReportItem port="1" protocol="tcp" severity="3" pluginID="1" pluginName="&xxe;"/>
</ReportHost></Report></NessusClientData_v2>`
	res, err := ParseNessus(strings.NewReader(body), Options{})
	if err == nil {
		for _, f := range res.Findings {
			if strings.Contains(f.Title, "root:") {
				t.Fatal("external entity was resolved")
			}
		}
		t.Fatal("expected the unknown entity to be rejected")
	}
}

// Every parser says which kinds of finding its report covers, because the
// store resolves only those kinds.
func TestCoverage(t *testing.T) {
	kinds := func(res finding.ScanResult) string { return fmt.Sprint(res.Covered) }

	if got := kinds(parseSample(t, "sonarqube", "sonarqube-issues.json", Options{})); got != "[code]" {
		t.Errorf("sonarqube covers %s, want [code]", got)
	}
	if got := kinds(parseSample(t, "nessus", "lab-scan.nessus", Options{})); got != "[vulnerability]" {
		t.Errorf("nessus covers %s, want [vulnerability]", got)
	}
	// Trivy's names map to kinds; license findings are not stored, so
	// license adds nothing. Order and repeats do not matter.
	res := parseTestdata(t, "trivy", "trivy-fs-secrets.json",
		Options{DeclaredAsset: "x", Scanners: []string{"secret", "license", "vuln", "secret"}})
	if got := kinds(res); got != "[secret vulnerability]" {
		t.Errorf("trivy covers %s, want [secret vulnerability]", got)
	}
}

func TestTrivyScannersAreRequiredAndChecked(t *testing.T) {
	cases := map[string][]string{
		"missing":      nil,
		"unknown":      {"vuln", "sast"},
		"license only": {"license"},
		"empty name":   {""},
	}
	for name, scanners := range cases {
		f, err := os.Open("testdata/trivy-image-nginx-1.25.json")
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseTrivy(f, Options{Scanners: scanners})
		f.Close()
		if err == nil || !strings.Contains(err.Error(), "scanners") {
			t.Errorf("%s: err = %v, want an error about scanners", name, err)
		}
	}
}

func TestOtherFormatsRefuseTrivyOptions(t *testing.T) {
	for name, opts := range map[string]Options{
		"scanners": {Scanners: []string{"vuln"}},
		"digest":   {Digest: "sha256:bab19375fc908d47ff66076750ea7ee1621c55edddb65c350e479806f03f9004"},
	} {
		if _, err := ParseNessus(strings.NewReader("<NessusClientData_v2/>"), opts); err == nil {
			t.Errorf("nessus: expected an error for %s", name)
		}
		if _, err := ParseSonarQube(strings.NewReader(`{"total": 0, "issues": []}`), opts); err == nil {
			t.Errorf("sonarqube: expected an error for %s", name)
		}
	}
}

func TestRegistry(t *testing.T) {
	want := []string{"nessus", "sonarqube", "trivy"}
	got := Sources()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("Sources() = %v, want %v", got, want)
	}
	if _, ok := For("qualys"); ok {
		t.Error("unknown scanner should not have a parser")
	}
}
