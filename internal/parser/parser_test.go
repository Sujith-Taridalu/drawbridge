package parser

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// parseSample runs a parser over a file in the repository's samples folder.
func parseSample(t *testing.T, source, file string, opts Options) finding.ScanResult {
	t.Helper()
	f, err := os.Open("../../samples/" + file)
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
		t.Fatalf("parse %s: %v", file, err)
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
	res := parseSample(t, "trivy", "trivy-nginx.json", Options{})

	if len(res.Assets) != 1 {
		t.Fatalf("assets = %d, want 1", len(res.Assets))
	}
	a := res.Assets[0]
	if a.Type != finding.AssetImage || a.Name != "registry.example.com/web/nginx:stable" {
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

	mis := got["AVD-DS-0002"]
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

func TestTrivyRejectsBadInput(t *testing.T) {
	cases := map[string]string{
		"not json":       `<html>`,
		"old schema":     `{"SchemaVersion": 1, "ArtifactName": "x"}`,
		"no artifact":    `{"SchemaVersion": 2}`,
		"wrong document": `{"issues": []}`,
	}
	for name, body := range cases {
		if _, err := ParseTrivy(strings.NewReader(body), Options{}); err == nil {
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
