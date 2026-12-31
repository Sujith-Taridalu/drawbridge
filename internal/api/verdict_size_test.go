package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/admission"
	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
)

// The largest verdict request the API accepts (64 images), each image with
// many findings, every field at its longest, more waived findings than
// are listed, under the longest waiver keys: the answer must still fit what the
// webhook reads, or the pod is denied with "could not decide" instead of
// its reasons.
func TestVerdictsFitWhatTheWebhookReads(t *testing.T) {
	// Enough that the answer, listed in full, would be several times the
	// limit; the size with the cap does not depend on this number.
	const findingsPerImage = 200
	long := func(prefix string) string { return prefix + strings.Repeat("x", 512-len(prefix)) }
	st := &fakeStore{evidence: map[string]policy.ImageEvidence{}}
	var digests []string
	for i := 0; i < maxVerdictDigests; i++ {
		d := fmt.Sprintf("sha256:%064x", i)
		digests = append(digests, d)
		ev := policy.ImageEvidence{Digest: d, Asset: long("r/") + "@" + d, ScannedAt: gateNow.Add(-time.Hour),
			Covered: []string{"secret", "vulnerability"}}
		for j := 0; j < findingsPerImage; j++ {
			high := 99.0
			vuln := fmt.Sprintf("CVE-2026-%07d", j)
			ev.Findings = append(ev.Findings, policy.Finding{ID: int64(i*1000 + j), Kind: "vulnerability",
				VulnID: vuln, Component: long(fmt.Sprintf("c%d-", j)), Asset: ev.Asset, Severity: "critical",
				RiskScore: &high, EnrichedAt: &gateNow})
			if j < 2*maxListedPerImage {
				st.waivers = append(st.waivers, policy.Waiver{Key: long(fmt.Sprintf("W-%d-%d-", i, j)),
					Repository: long("r/"), Kind: "vulnerability", VulnID: vuln, Component: long(fmt.Sprintf("c%d-", j)),
					GrantedAt: gateNow.Add(-time.Hour), ExpiresAt: gateNow.Add(24 * time.Hour)})
			}
		}
		st.evidence[d] = ev
	}
	body, _ := json.Marshal(map[string][]string{"digests": digests})
	rec := do(gateServer(t, st), "POST", "/v1/verdicts", strings.NewReader(string(body)))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if n := rec.Body.Len(); n >= admission.MaxVerdictResponse {
		t.Fatalf("answer is %d bytes; the webhook reads %d", n, admission.MaxVerdictResponse)
	} else {
		t.Logf("worst-case answer: %d bytes of %d", n, admission.MaxVerdictResponse)
	}
	var resp struct{ Verdicts []policy.Verdict }
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	v := resp.Verdicts[0]
	if v.Allowed || len(v.Violations) != maxListedPerImage || len(v.Waived) != maxListedPerImage {
		t.Errorf("listed %d violations, %d waived; want %d each", len(v.Violations), len(v.Waived), maxListedPerImage)
	}
	if v.ViolationCount+v.WaivedCount != findingsPerImage || v.Checked != findingsPerImage {
		t.Errorf("counts: %d violations, %d waived, %d checked", v.ViolationCount, v.WaivedCount, v.Checked)
	}
}
