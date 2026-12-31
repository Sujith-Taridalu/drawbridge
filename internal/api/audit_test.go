package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

const (
	gateID   = "spiffe://test.internal/webhook"
	readerID = "spiffe://test.internal/reader"
	auditID  = "spiffe://test.internal/auditor"
)

// auditServer has the gate, a reader, an auditor and a scraper, and the
// registry, so tests can read drawbridge_audit_write_failures_total.
func auditServer(t *testing.T, st *fakeStore) http.Handler {
	t.Helper()
	srv, err := New(st, Config{
		Peers: fakePeers{},
		Identities: Identities{gateID: {RoleGate}, readerID: {RoleReader}, auditID: {RoleAuditor},
			scraper: {RoleMetrics}},
		Metrics: metrics.NewRegistry(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return gateNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func send(h http.Handler, id, method, target, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, as(httptest.NewRequest(method, target, strings.NewReader(body)), id))
	return rec
}

// verdictBody asks about digests for the admission of pod e2e/web.
func verdictBody(mode string, digests ...string) string {
	quoted := make([]string, len(digests))
	for i, d := range digests {
		quoted[i] = fmt.Sprintf("%q", d)
	}
	return fmt.Sprintf(`{"digests": [%s], "admission": {"uid": "7f0b2a5e-1d0c-4b8e", "namespace": "e2e",
		"name": "web", "user": "kubernetes-admin", "operation": "CREATE", "dry_run": false, "mode": %q}}`,
		strings.Join(quoted, ","), mode)
}

func scanned(digests ...string) map[string]policy.ImageEvidence {
	ev := map[string]policy.ImageEvidence{}
	for _, d := range digests {
		ev[d] = policy.ImageEvidence{Digest: d, Asset: "ghcr.io/acme/web@" + d, ScannedAt: gateNow.Add(-time.Hour),
			Covered: []string{"secret", "vulnerability"}, Findings: []policy.Finding{}}
	}
	return ev
}

// A denial is recorded with the admission it was for: which pod, who
// deployed it, which images and why. An admitted pod, or a question from
// the CLI, records nothing.
func TestDenialsAreRecordedWithTheAdmission(t *testing.T) {
	st := &fakeStore{evidence: scanned(dg("a"))}
	h := auditServer(t, st)
	rec := send(h, gateID, "POST", "/v1/verdicts", verdictBody("enforce", dg("a"), dg("b")))
	if rec.Code != http.StatusOK || len(st.audited) != 1 {
		t.Fatalf("status %d, events %+v", rec.Code, st.audited)
	}
	ev := st.audited[0]
	details, _ := json.Marshal(ev.Details)
	for _, want := range []string{`"uid":"7f0b2a5e-1d0c-4b8e"`, `"namespace":"e2e"`, `"pod":"web"`,
		`"user":"kubernetes-admin"`, `"mode":"enforce"`, `"images":2`,
		`"denied":[{"digest":"` + dg("b") + `","violation_count":0,"reasons":["never scanned by Drawbridge"]}]`} {
		if !strings.Contains(string(details), want) {
			t.Errorf("details %s lack %s", details, want)
		}
	}
	if ev.Kind != "admission.denied" || ev.Subject != "pod e2e/web" || ev.By.ID != gateID ||
		ev.By.RequestID != rec.Header().Get("X-Request-ID") {
		t.Errorf("event = %+v", ev)
	}

	st.audited = nil
	send(h, gateID, "POST", "/v1/verdicts", verdictBody("audit", dg("b")))
	if len(st.audited) != 1 || st.audited[0].Kind != "admission.would_deny" {
		t.Errorf("audit mode: events %+v, want one admission.would_deny", st.audited)
	}
	st.audited = nil
	send(h, gateID, "POST", "/v1/verdicts", verdictBody("enforce", dg("a")))
	send(h, readerID, "POST", "/v1/verdicts", fmt.Sprintf(`{"digests": [%q]}`, dg("b")))
	if len(st.audited) != 0 {
		t.Errorf("an admitted pod and a CLI question recorded %+v", st.audited)
	}
}

// Only the gate says which admission it asks for. A reader that tries is
// refused before anything is judged, and the attempt is recorded.
func TestOnlyTheGateDescribesAnAdmission(t *testing.T) {
	st := &fakeStore{}
	rec := send(auditServer(t, st), readerID, "POST", "/v1/verdicts", verdictBody("enforce", dg("b")))
	if rec.Code != http.StatusForbidden || st.askedFor != nil {
		t.Errorf("reader with an admission: status %d, store asked %v", rec.Code, st.askedFor)
	}
	if len(st.audited) != 1 || st.audited[0].Kind != "authz.denied" || st.audited[0].By.ID != readerID {
		t.Errorf("events = %+v, want the reader's authz.denied", st.audited)
	}
}

func TestAdmissionIsValidated(t *testing.T) {
	base := map[string]any{"uid": "u-1", "namespace": "e2e", "name": "web", "user": "alice", "operation": "CREATE", "mode": "enforce"}
	cases := map[string][2]any{
		"no uid":          {"uid", ""},
		"uid with spaces": {"uid", "a b"},
		"bad namespace":   {"namespace", "E2E"},
		"bad name":        {"name", "web/../x"},
		"control in user": {"user", "alice\x1b[2J"},
		"newline in user": {"user", "alice\nforged line"},
		"long user":       {"user", strings.Repeat("a", maxAuditUser+1)},
		"delete":          {"operation", "DELETE"},
		"no mode":         {"mode", "off"},
	}
	for name, c := range cases {
		a := map[string]any{}
		for k, v := range base {
			a[k] = v
		}
		a[c[0].(string)] = c[1]
		body, _ := json.Marshal(map[string]any{"digests": []string{dg("a")}, "admission": a})
		st := &fakeStore{}
		if rec := send(auditServer(t, st), gateID, "POST", "/v1/verdicts", string(body)); rec.Code != http.StatusBadRequest || st.askedFor != nil {
			t.Errorf("%s: status %d, want 400 before any lookup", name, rec.Code)
		}
	}
	// A pod whose name is still to be generated has none yet.
	a := map[string]any{}
	for k, v := range base {
		a[k] = v
	}
	a["name"] = ""
	body, _ := json.Marshal(map[string]any{"digests": []string{dg("a")}, "admission": a})
	if rec := send(auditServer(t, &fakeStore{}), gateID, "POST", "/v1/verdicts", string(body)); rec.Code != http.StatusOK {
		t.Errorf("no pod name: status %d, want 200", rec.Code)
	}
}

// When the log cannot be written, the denial is still answered, and the
// miss is counted: that counter is what DrawbridgeAuditWritesFailing
// alerts on.
func TestAFailedAuditWriteStillAnswersAndIsCounted(t *testing.T) {
	st := &fakeStore{auditErr: fmt.Errorf("pq: canceling statement due to lock timeout")}
	h := auditServer(t, st)
	rec := send(h, gateID, "POST", "/v1/verdicts", verdictBody("enforce", dg("b")))
	var resp struct {
		Verdicts []policy.Verdict `json:"verdicts"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || len(resp.Verdicts) != 1 || resp.Verdicts[0].Allowed {
		t.Fatalf("status %d, body %s; want the denial", rec.Code, rec.Body)
	}
	send(h, readerID, "GET", "/metrics", "")
	wantLines(t, scrape(t, h),
		`drawbridge_audit_write_failures_total{kind="admission.denied"} 1`,
		`drawbridge_audit_write_failures_total{kind="authz.denied"} 1`)
}

// The counter starts at zero for every kind, so the alert's increase()
// sees the first loss rather than starting from it.
func TestAuditFailureCountersStartAtZero(t *testing.T) {
	wantLines(t, scrape(t, auditServer(t, &fakeStore{})),
		`drawbridge_audit_write_failures_total{kind="admission.denied"} 0`,
		`drawbridge_audit_write_failures_total{kind="admission.would_deny"} 0`,
		`drawbridge_audit_write_failures_total{kind="authz.denied"} 0`)
}

// A refused request is recorded with the route, never the path.
func TestRefusalsAreRecorded(t *testing.T) {
	st := &fakeStore{}
	rec := send(auditServer(t, st), readerID, "GET", "/v1/audit/head?x="+strings.Repeat("y", 50), "")
	if rec.Code != http.StatusForbidden || len(st.audited) != 1 {
		t.Fatalf("status %d, events %+v", rec.Code, st.audited)
	}
	ev := st.audited[0]
	if ev.Kind != "authz.denied" || ev.Subject != "GET /v1/audit/head" || ev.By.ID != readerID || ev.By.RequestID == "" {
		t.Errorf("event = %+v", ev)
	}
}

// The largest pod the API judges, every image denied with long reasons,
// still fits the 64 KiB an event may hold.
func TestDenialEventsStaySmall(t *testing.T) {
	ev := map[string]policy.ImageEvidence{}
	var digests []string
	for i := range maxVerdictDigests {
		d := "sha256:" + fmt.Sprintf("%064x", i)
		digests = append(digests, d)
		var fs []policy.Finding
		for j := range 300 {
			fs = append(fs, policy.Finding{ID: int64(j), Kind: "vulnerability", VulnID: "CVE-2026-" + strings.Repeat("9", 200),
				Component: strings.Repeat("c", 400), Severity: "critical", KEV: true, EnrichedAt: &gateNow})
		}
		ev[d] = policy.ImageEvidence{Digest: d, Asset: "web@" + d, ScannedAt: gateNow, Covered: []string{"vulnerability"}, Findings: fs}
	}
	st := &fakeStore{evidence: ev}
	send(auditServer(t, st), gateID, "POST", "/v1/verdicts", verdictBody("enforce", digests...))
	if len(st.audited) != 1 {
		t.Fatalf("events = %d", len(st.audited))
	}
	details, _ := json.Marshal(st.audited[0].Details)
	if len(details) > 64<<10 || !strings.Contains(string(details), digests[63]) {
		t.Errorf("details are %d bytes (limit %d) or miss the last image", len(details), 64<<10)
	}
}

func TestAuditEndpoints(t *testing.T) {
	st := &fakeStore{}
	h := auditServer(t, st)
	rec := send(h, auditID, "GET", "/v1/audit?after=5&limit=10", "")
	if rec.Code != http.StatusOK || st.auditAfter != 5 || st.auditLimit != 10 || !strings.Contains(rec.Body.String(), `"seq":6`) {
		t.Errorf("events: %d %s (after %d, limit %d)", rec.Code, rec.Body, st.auditAfter, st.auditLimit)
	}
	send(h, auditID, "GET", "/v1/audit", "")
	if st.auditAfter != 0 || st.auditLimit != defaultAuditPage {
		t.Errorf("defaults: after %d, limit %d", st.auditAfter, st.auditLimit)
	}
	for _, q := range []string{"after=-1", "after=x", "limit=0", "limit=1001"} {
		if rec := send(h, auditID, "GET", "/v1/audit?"+q, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", q, rec.Code)
		}
	}
	rec = send(h, auditID, "GET", "/v1/audit/head", "")
	var head store.AuditHead
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &head) != nil || head.Seq != 7 {
		t.Errorf("head: %d %s", rec.Code, rec.Body)
	}
}
