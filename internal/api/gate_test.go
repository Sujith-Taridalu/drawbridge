package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

var gateNow = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func gateServer(t *testing.T, st *fakeStore) http.Handler {
	t.Helper()
	srv, err := New(st, Config{
		Peers: fakePeers{}, Identities: testIdentities, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return gateNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func dg(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func TestVerdictsForTheDeployGate(t *testing.T) {
	high := 91.0
	st := &fakeStore{evidence: map[string]policy.ImageEvidence{
		dg("a"): {Digest: dg("a"), Asset: "ghcr.io/acme/web@" + dg("a"), ScannedAt: gateNow.Add(-time.Hour),
			Covered: []string{"secret", "vulnerability"}, Findings: []policy.Finding{}},
		dg("b"): {Digest: dg("b"), Asset: "ghcr.io/acme/web@" + dg("b"), ScannedAt: gateNow.Add(-time.Hour),
			Covered: []string{"secret", "vulnerability"}, Findings: []policy.Finding{
				{ID: 4, Kind: "vulnerability", VulnID: "CVE-2026-0001", Component: "openssl", Severity: "high", RiskScore: &high, EnrichedAt: &gateNow}}},
	}}
	body := fmt.Sprintf(`{"digests": [%q, %q, %q, %q]}`, dg("a"), dg("b"), dg("c"), dg("a"))
	rec := do(gateServer(t, st), "POST", "/v1/verdicts", strings.NewReader(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	var resp struct {
		Policy   map[string]any   `json:"policy"`
		Verdicts []policy.Verdict `json:"verdicts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(st.askedFor) != 3 || len(resp.Verdicts) != 3 {
		t.Fatalf("asked for %v, got %d verdicts; want 3 distinct digests", st.askedFor, len(resp.Verdicts))
	}
	got := func(i int) string {
		return fmt.Sprintf("%s %v %q", resp.Verdicts[i].Digest[:8], resp.Verdicts[i].Allowed, resp.Verdicts[i].Reasons)
	}
	if !resp.Verdicts[0].Allowed || resp.Verdicts[1].Allowed || resp.Verdicts[2].Allowed {
		t.Errorf("verdicts = %s; %s; %s", got(0), got(1), got(2))
	}
	if resp.Verdicts[2].Digest != dg("c") || resp.Verdicts[2].Reasons[0] != "never scanned by Drawbridge" {
		t.Errorf("unknown digest: %s", got(2))
	}
	if resp.Policy["max_risk"] != 80.0 || resp.Policy["max_scan_age"] != "168h0m0s" {
		t.Errorf("policy = %v", resp.Policy)
	}
}

func TestVerdictsRejections(t *testing.T) {
	many := make([]string, maxVerdictDigests+1)
	for i := range many {
		many[i] = fmt.Sprintf("%q", dg("a"))
	}
	cases := map[string]string{
		"not json":       "nope",
		"no digests":     `{"digests": []}`,
		"too many":       `{"digests": [` + strings.Join(many, ",") + `]}`,
		"a tag":          `{"digests": ["ghcr.io/acme/web:1"]}`,
		"upper case":     fmt.Sprintf(`{"digests": [%q]}`, strings.ToUpper(dg("a"))),
		"unknown field":  fmt.Sprintf(`{"digests": [%q], "images": []}`, dg("a")),
		"short digest":   `{"digests": ["sha256:abc"]}`,
		"digest and tag": fmt.Sprintf(`{"digests": [%q]}`, "web@"+dg("a")),
	}
	for name, body := range cases {
		st := &fakeStore{}
		rec := do(gateServer(t, st), "POST", "/v1/verdicts", strings.NewReader(body))
		if rec.Code != http.StatusBadRequest || st.askedFor != nil {
			t.Errorf("%s: status = %d, store asked = %v", name, rec.Code, st.askedFor)
		}
	}
}

func TestVerdictForTheCIGate(t *testing.T) {
	st := &fakeStore{open: []policy.Finding{{ID: 1, Kind: "secret", VulnID: "SECRET-aws", Severity: "high"}}}
	rec := do(gateServer(t, st), "GET", "/v1/verdict", nil)
	var resp struct {
		Verdict policy.Verdict `json:"verdict"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if resp.Verdict.Allowed || resp.Verdict.Checked != 1 {
		t.Errorf("verdict = %+v", resp.Verdict)
	}
}

func TestGateErrorsAreInternal(t *testing.T) {
	st := &fakeStore{err: errors.New("pq: password authentication failed for user drawbridge")}
	h := gateServer(t, st)
	for _, rec := range []*httptest.ResponseRecorder{
		do(h, "POST", "/v1/verdicts", strings.NewReader(fmt.Sprintf(`{"digests": [%q]}`, dg("a")))),
		do(h, "GET", "/v1/verdict", nil),
	} {
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "password") {
			t.Errorf("status = %d, body = %s", rec.Code, rec.Body)
		}
	}
}

func waiverJSON(change func(map[string]any)) string {
	w := map[string]any{"repository": "ghcr.io/acme/web", "kind": "vulnerability", "vuln_id": "CVE-2026-0001",
		"component": "openssl", "owner": "sujith", "reason": "no fix released",
		"expires": gateNow.AddDate(0, 0, 14).Format(time.RFC3339)}
	if change != nil {
		change(w)
	}
	b, _ := json.Marshal(w)
	return string(b)
}

func TestCreateWaiver(t *testing.T) {
	st := &fakeStore{}
	rec := do(gateServer(t, st), "POST", "/v1/waivers", strings.NewReader(waiverJSON(nil)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if st.created == nil || !st.created.Granted.Equal(gateNow) {
		t.Errorf("created = %+v, want granted now", st.created)
	}

	bad := map[string]func(map[string]any){
		"a file key": func(w map[string]any) { w["key"] = "W-0001" },
		"a secret":   func(w map[string]any) { w["kind"] = "secret" },
		"already over": func(w map[string]any) {
			w["granted"] = gateNow.AddDate(0, 0, -20).Format(time.RFC3339)
			w["expires"] = gateNow.AddDate(0, 0, -1).Format(time.RFC3339)
		},
		"too long":      func(w map[string]any) { w["expires"] = gateNow.AddDate(0, 0, 91).Format(time.RFC3339) },
		"no expiry":     func(w map[string]any) { delete(w, "expires") },
		"unknown field": func(w map[string]any) { w["forever"] = true },
	}
	for name, change := range bad {
		st := &fakeStore{}
		rec := do(gateServer(t, st), "POST", "/v1/waivers", strings.NewReader(waiverJSON(change)))
		if rec.Code != http.StatusBadRequest || st.created != nil {
			t.Errorf("%s: status = %d (body %s)", name, rec.Code, rec.Body)
		}
	}
}

func TestWaiverFile(t *testing.T) {
	entry := func(key string) string {
		return waiverJSON(func(w map[string]any) { w["key"] = key; w["granted"] = gateNow.AddDate(0, 0, -1).Format(time.RFC3339) })
	}
	st := &fakeStore{}
	rec := do(gateServer(t, st), "PUT", "/v1/waivers/file", strings.NewReader(`{"waivers": [`+entry("W-0001")+","+entry("W-0002")+`]}`))
	if rec.Code != http.StatusOK || len(st.synced) != 2 {
		t.Fatalf("status = %d, synced %d, body = %s", rec.Code, len(st.synced), rec.Body)
	}
	// An empty file is valid: it revokes every file waiver.
	if rec := do(gateServer(t, &fakeStore{}), "PUT", "/v1/waivers/file", strings.NewReader(`{"waivers": []}`)); rec.Code != http.StatusOK {
		t.Errorf("empty file: status = %d", rec.Code)
	}

	bad := map[string]string{
		"no list":        `{}`,
		"no key":         `{"waivers": [` + waiverJSON(nil) + `]}`,
		"duplicate keys": `{"waivers": [` + entry("W-1") + "," + entry("W-1") + `]}`,
		"bad entry":      `{"waivers": [` + strings.Replace(entry("W-1"), "vulnerability", "secret", 1) + `]}`,
	}
	for name, body := range bad {
		st := &fakeStore{}
		rec := do(gateServer(t, st), "PUT", "/v1/waivers/file", strings.NewReader(body))
		if rec.Code != http.StatusBadRequest || st.synced != nil {
			t.Errorf("%s: status = %d (body %s)", name, rec.Code, rec.Body)
		}
	}

	st = &fakeStore{syncErr: fmt.Errorf("%w: waiver W-0001 is already recorded with different content", store.ErrConflict)}
	rec = do(gateServer(t, st), "PUT", "/v1/waivers/file", strings.NewReader(`{"waivers": [`+entry("W-0001")+`]}`))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "W-0001") {
		t.Errorf("conflict: status = %d, body = %s", rec.Code, rec.Body)
	}
}

func TestRevokeWaiver(t *testing.T) {
	h := gateServer(t, &fakeStore{})
	for target, want := range map[string]int{
		"/v1/waivers/1/revoke": http.StatusOK, "/v1/waivers/2/revoke": http.StatusNotFound,
		"/v1/waivers/x/revoke": http.StatusBadRequest, "/v1/waivers/0/revoke": http.StatusBadRequest,
	} {
		if rec := do(h, "POST", target, nil); rec.Code != want {
			t.Errorf("%s: status = %d, want %d", target, rec.Code, want)
		}
	}
}

func TestStaleImagesAreLeftOutByDefault(t *testing.T) {
	st := &fakeStore{}
	h := gateServer(t, st)
	// Current: scanned within the gate's scan age, or in an inventory
	// reported within InventoryFreshFor.
	want := store.Current{ScannedSince: gateNow.Add(-policy.Default.MaxScanAge), ReportedSince: gateNow.Add(-InventoryFreshFor)}

	do(h, "GET", "/v1/findings", nil)
	if st.filter.Current == nil || *st.filter.Current != want {
		t.Errorf("findings: current = %+v, want %+v", st.filter.Current, want)
	}
	do(h, "GET", "/v1/findings?stale=include", nil)
	if st.filter.Current != nil {
		t.Error("findings: ?stale=include still filtered")
	}
	do(h, "GET", "/v1/summary", nil)
	if st.summaryView == nil || *st.summaryView != want {
		t.Errorf("summary: current = %+v", st.summaryView)
	}
	do(h, "GET", "/v1/summary?stale=include", nil)
	if st.summaryView != nil {
		t.Error("summary: ?stale=include still filtered")
	}
	for _, target := range []string{"/v1/findings?stale=yes", "/v1/summary?stale=1"} {
		if rec := do(h, "GET", target, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d", target, rec.Code)
		}
	}
}

func TestListWaivers(t *testing.T) {
	h := gateServer(t, &fakeStore{})
	for _, target := range []string{"/v1/waivers", "/v1/waivers?all=true"} {
		rec := do(h, "GET", target, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"waivers"`) {
			t.Errorf("%s: status = %d, body = %s", target, rec.Code, rec.Body)
		}
	}
	if rec := do(h, "GET", "/v1/waivers?all=maybe", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("?all=maybe: status = %d", rec.Code)
	}
}

func TestWaiverRoutesHideStoreErrors(t *testing.T) {
	st := &fakeStore{err: errors.New("pq: connection refused"), syncErr: errors.New("pq: connection refused")}
	h := gateServer(t, st)
	file := `{"waivers": [` + waiverJSON(func(w map[string]any) {
		w["key"] = "W-1"
		w["granted"] = gateNow.AddDate(0, 0, -1).Format(time.RFC3339)
	}) + `]}`
	for _, c := range []struct{ method, target, body string }{
		{"GET", "/v1/waivers", ""},
		{"POST", "/v1/waivers", waiverJSON(nil)},
		{"POST", "/v1/waivers/1/revoke", ""},
		{"PUT", "/v1/waivers/file", file},
	} {
		rec := do(h, c.method, c.target, strings.NewReader(c.body))
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "pq:") {
			t.Errorf("%s %s: status = %d, body = %s", c.method, c.target, rec.Code, rec.Body)
		}
	}
}

func TestWaiverFileLimits(t *testing.T) {
	h := gateServer(t, &fakeStore{})
	big := `{"waivers": [], "pad": "` + strings.Repeat("a", maxWaiverFileBody) + `"}`
	if rec := do(h, "PUT", "/v1/waivers/file", strings.NewReader(big)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized file: status = %d", rec.Code)
	}
	entries := make([]string, maxWaiverFileEntries+1)
	for i := range entries {
		entries[i] = fmt.Sprintf(`{"key": "W-%d"}`, i)
	}
	rec := do(h, "PUT", "/v1/waivers/file", strings.NewReader(`{"waivers": [`+strings.Join(entries, ",")+`]}`))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("too many entries: status = %d", rec.Code)
	}
}

func TestNewRejectsABadPolicy(t *testing.T) {
	if _, err := New(&fakeStore{}, Config{Peers: fakePeers{}, Identities: testIdentities, Policy: policy.Policy{MaxRisk: 80}}); err == nil {
		t.Error("a policy with no scan age was accepted")
	}
}

// Every write is recorded against the caller and the request, which is
// what the audit log's actor and request ID come from.
func TestWritesRecordTheCaller(t *testing.T) {
	st := &fakeStore{}
	h := gateServer(t, st)
	want := func(what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if st.by.ID != testCaller || st.by.RequestID == "" || st.by.RequestID != rec.Header().Get("X-Request-ID") {
			t.Errorf("%s recorded by %+v, want %s with request ID %q", what, st.by, testCaller, rec.Header().Get("X-Request-ID"))
		}
		st.by = store.Actor{}
	}
	rec := do(h, "POST", "/v1/waivers", strings.NewReader(waiverJSON(nil)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	want("create", rec)
	want("revoke", do(h, "POST", "/v1/waivers/1/revoke", nil))
	want("enrichment", do(h, "POST", "/v1/enrichments", strings.NewReader(
		`{"enrichments": [{"id": 1, "risk_score": 10, "sla_due": "2027-01-01T00:00:00Z"}]}`)))
}

func TestWaiverFileCommit(t *testing.T) {
	file := func(commit string) string {
		return `{"commit": "` + commit + `", "waivers": [` + waiverJSON(func(w map[string]any) {
			w["key"] = "W-1"
			w["granted"] = gateNow.AddDate(0, 0, -1).Format(time.RFC3339)
		}) + `]}`
	}
	for _, commit := range []string{"", strings.Repeat("a", 40), strings.Repeat("0", 64)} {
		st := &fakeStore{}
		rec := do(gateServer(t, st), "PUT", "/v1/waivers/file", strings.NewReader(file(commit)))
		if rec.Code != http.StatusOK || st.syncSource.By.ID != testCaller || st.syncSource.Commit != commit {
			t.Errorf("commit %q: status %d, source %+v", commit, rec.Code, st.syncSource)
		}
	}
	for _, commit := range []string{"main", "HEAD", strings.Repeat("A", 40), strings.Repeat("a", 39), strings.Repeat("a", 41)} {
		st := &fakeStore{}
		if rec := do(gateServer(t, st), "PUT", "/v1/waivers/file", strings.NewReader(file(commit))); rec.Code != http.StatusBadRequest || st.synced != nil {
			t.Errorf("commit %q: status %d, want 400 and nothing stored", commit, rec.Code)
		}
	}
}
