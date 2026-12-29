package finding

import (
	"strings"
	"testing"
)

func base() Finding {
	return Finding{
		Kind: KindVulnerability, AssetType: AssetImage, Asset: "nginx:1.25.0",
		VulnID: "CVE-2023-4911", Component: "libc6", Title: "glibc overflow", Severity: High,
	}
}

func TestFingerprintIsStableAcrossVolatileFields(t *testing.T) {
	a, b := base(), base()
	b.Severity = Critical
	b.Title = "a different title"
	b.Description = "a different description"
	b.FixedVersion = "2.36-9+deb12u3"
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("severity, title, description and fixed version must not change identity")
	}
}

func TestFingerprintChangesWithIdentityFields(t *testing.T) {
	a := base()
	cases := map[string]func(*Finding){
		"asset":     func(f *Finding) { f.Asset = "nginx:1.26.0" },
		"assetType": func(f *Finding) { f.AssetType = AssetHost },
		"vulnID":    func(f *Finding) { f.VulnID = "CVE-2023-44487" },
		"component": func(f *Finding) { f.Component = "libc-bin" },
		"location":  func(f *Finding) { f.Location = "usr/lib/app.jar" },
	}
	for name, mutate := range cases {
		b := base()
		mutate(&b)
		if a.Fingerprint() == b.Fingerprint() {
			t.Errorf("changing %s should change the fingerprint", name)
		}
	}
}

func TestFingerprintFieldBoundaries(t *testing.T) {
	a, b := base(), base()
	a.Component, a.Location = "ab", "c"
	b.Component, b.Location = "a", "bc"
	if a.Fingerprint() == b.Fingerprint() {
		t.Fatal("fields must be separated so that shifting characters between them changes the hash")
	}
}

func TestFingerprintIgnoresVulnIDCase(t *testing.T) {
	a, b := base(), base()
	b.VulnID = "cve-2023-4911"
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("vuln ID case must not matter")
	}
}

func TestNormalize(t *testing.T) {
	f := base()
	f.Title = "  bad\x00title\xff  "
	f.Description = strings.Repeat("é", maxDescriptionLen+50)
	f.CVEs = []string{"cve-2023-4911", "CVE-2023-4911", "not-a-cve", " CVE-2021-44228 ", "CVE-99"}
	f.Normalize()

	if strings.ContainsRune(f.Title, 0) || strings.HasPrefix(f.Title, " ") {
		t.Errorf("title not cleaned: %q", f.Title)
	}
	if got := len([]rune(f.Description)); got != maxDescriptionLen {
		t.Errorf("description length = %d runes, want %d", got, maxDescriptionLen)
	}
	want := []string{"CVE-2021-44228", "CVE-2023-4911"}
	if len(f.CVEs) != len(want) || f.CVEs[0] != want[0] || f.CVEs[1] != want[1] {
		t.Errorf("CVEs = %v, want %v", f.CVEs, want)
	}
}

func TestValidate(t *testing.T) {
	if err := base().Validate(); err != nil {
		t.Fatalf("valid finding rejected: %v", err)
	}
	bad := 11.0
	cases := map[string]func(*Finding){
		"no asset":     func(f *Finding) { f.Asset = "" },
		"no vuln id":   func(f *Finding) { f.VulnID = "" },
		"no title":     func(f *Finding) { f.Title = "" },
		"bad severity": func(f *Finding) { f.Severity = "urgent" },
		"bad cvss":     func(f *Finding) { f.CVSS = &bad },
	}
	for name, mutate := range cases {
		f := base()
		mutate(&f)
		if f.Validate() == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
