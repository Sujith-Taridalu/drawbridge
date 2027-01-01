package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

// testCaller holds every role, so the handler tests below exercise
// handlers; who may call what is TestRouteAccess's job.
const testCaller = "spiffe://test.internal/admin"

var testIdentities = Identities{
	testCaller: {RoleReader, RoleUploader, RolePrioritizer, RoleGate, RoleWaiverLoader, RoleWaiverAdmin},
}

// fakePeers stands in for the TLS layer's per-request check: the caller is
// whatever the leaf's URI SAN says, unless the test marked that ID stale.
type fakePeers struct{ stale map[string]bool }

func (p fakePeers) VerifyPeer(chain []*x509.Certificate) (string, error) {
	id := chain[0].URIs[0].String()
	if p.stale[id] {
		return "", errors.New("x509: certificate has expired")
	}
	return id, nil
}

// as makes req arrive over a TLS connection whose client presented id.
func as(req *http.Request, id string) *http.Request {
	u, _ := url.Parse(id)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{u}}}}
	return req
}

// fakeStore records what the API asked for and returns canned answers. It
// lets these tests cover HTTP behavior without a database; the SQL has its
// own tests in the store package.
type fakeStore struct {
	scan        store.ScanInput
	filter      store.Filter
	enrichments []store.Enrichment
	duplicate   bool
	err         error
	panicOnList bool

	summaryView *store.Current
	inventory   *store.InventoryReport // the last report, as the store received it
	reporter    string
	invView     store.Current
	invState    string
	open        []policy.Finding
	evidence    map[string]policy.ImageEvidence
	askedFor    []string
	waivers     []policy.Waiver
	created     *store.WaiverInput
	synced      []store.WaiverInput
	syncSource  store.WaiverFileSource
	syncErr     error
	by          store.Actor // who the last write was recorded against

	audited    []store.Event // events recorded beside an answer
	auditErr   error
	auditAfter int64
	auditLimit int

	// hang makes IngestScan, Summary and ImageEvidence wait until the
	// request's context ends and return its error, as a query does when
	// it is canceled. ingesting, if set, gets a value when an ingest
	// starts, and the ingest then waits for release.
	hang      bool
	ingesting chan struct{}
	release   chan struct{}
	mu        sync.Mutex // IngestScan may run concurrently
}

// wait is what a hanging query does.
func (f *fakeStore) wait(ctx context.Context) error {
	if !f.hang {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeStore) Ping(context.Context) error { return f.err }

func (f *fakeStore) GetScan(_ context.Context, id int64) (store.ScanSummary, error) {
	if id != 1 {
		return store.ScanSummary{}, store.ErrNotFound
	}
	return store.ScanSummary{ScanID: 1, Source: "trivy", UploadedBy: "spiffe://ci.drawbridge.internal/gate-job"}, f.err
}

func (f *fakeStore) IngestScan(ctx context.Context, in store.ScanInput) (store.ScanSummary, error) {
	if f.ingesting != nil {
		f.ingesting <- struct{}{}
		<-f.release
	}
	if err := f.wait(ctx); err != nil {
		return store.ScanSummary{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scan = in
	return store.ScanSummary{ScanID: 1, Source: in.Source, Assets: len(in.Assets),
		Findings: len(in.Findings), New: len(in.Findings), Duplicate: f.duplicate}, f.err
}

func (f *fakeStore) ListFindings(_ context.Context, flt store.Filter) ([]store.StoredFinding, int, error) {
	if f.panicOnList {
		panic("boom")
	}
	f.filter = flt
	return []store.StoredFinding{}, 0, f.err
}

func (f *fakeStore) GetFinding(_ context.Context, id int64) (store.StoredFinding, error) {
	if id != 1 {
		return store.StoredFinding{}, store.ErrNotFound
	}
	return store.StoredFinding{ID: 1, Status: "open"}, f.err
}

func (f *fakeStore) ApplyEnrichment(_ context.Context, items []store.Enrichment, _ time.Time, by store.Actor) (int, error) {
	f.enrichments = items
	f.by = by
	return len(items), f.err
}

func (f *fakeStore) Summary(ctx context.Context, _ time.Time, cur *store.Current) (store.Summary, error) {
	if err := f.wait(ctx); err != nil {
		return store.Summary{}, err
	}
	f.summaryView = cur
	return store.Summary{Open: 3}, f.err
}

func (f *fakeStore) OpenFindings(context.Context) ([]policy.Finding, error) { return f.open, f.err }

func (f *fakeStore) ImageEvidence(ctx context.Context, digests []string) (map[string]policy.ImageEvidence, error) {
	if err := f.wait(ctx); err != nil {
		return nil, err
	}
	f.askedFor = digests
	return f.evidence, f.err
}

func (f *fakeStore) ActiveWaivers(context.Context, time.Time) ([]policy.Waiver, error) {
	return f.waivers, f.err
}

func (f *fakeStore) ListWaivers(context.Context, bool, time.Time) ([]store.StoredWaiver, error) {
	return []store.StoredWaiver{}, f.err
}

func (f *fakeStore) CreateWaiver(_ context.Context, in store.WaiverInput, by store.Actor, now time.Time) (store.StoredWaiver, error) {
	f.created = &in
	f.by = by
	return store.StoredWaiver{ID: 1, WaiverInput: in, Source: "api", CreatedAt: now, Active: true, CreatedBy: by.ID}, f.err
}

func (f *fakeStore) RevokeWaiver(_ context.Context, id int64, by store.Actor, now time.Time) (store.StoredWaiver, error) {
	f.by = by
	if id != 1 {
		return store.StoredWaiver{}, store.ErrNotFound
	}
	return store.StoredWaiver{ID: 1, RevokedAt: &now}, f.err
}

func (f *fakeStore) SyncWaiverFile(_ context.Context, in []store.WaiverInput, src store.WaiverFileSource, _ time.Time) (store.WaiverSync, error) {
	f.synced = in
	f.syncSource = src
	return store.WaiverSync{Created: len(in)}, f.syncErr
}

func (f *fakeStore) ReplaceInventory(_ context.Context, reporter string, rep store.InventoryReport, by store.Actor, _ time.Time) (store.InventoryChange, error) {
	f.reporter, f.inventory, f.by = reporter, &rep, by
	return store.InventoryChange{Running: len(rep.Images), Added: len(rep.Images)}, f.err
}

func (f *fakeStore) Inventory(_ context.Context, cur store.Current, state string, _, _ int) ([]store.InventoryEntry, int, error) {
	f.invView, f.invState = cur, state
	return []store.InventoryEntry{}, 0, f.err
}

func (f *fakeStore) AppendAudit(_ context.Context, ev store.Event) error {
	f.audited = append(f.audited, ev)
	return f.auditErr
}

func (f *fakeStore) AuditEvents(_ context.Context, after int64, limit int) ([]store.AuditEvent, error) {
	f.auditAfter, f.auditLimit = after, limit
	return []store.AuditEvent{{Seq: after + 1, Kind: "scan.ingested"}}, f.err
}

func (f *fakeStore) AuditHead(context.Context) (store.AuditHead, error) {
	return store.AuditHead{Seq: 7, Hash: "ab"}, f.err
}

func newTestServer(t *testing.T, st *fakeStore, maxBody int64) http.Handler {
	t.Helper()
	srv, err := New(st, Config{
		Peers: fakePeers{}, Identities: testIdentities, MaxBodyBytes: maxBody,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

// do sends one request through the handler and returns the response.
func do(h http.Handler, method, target string, body io.Reader, headers ...string) *httptest.ResponseRecorder {
	req := as(httptest.NewRequest(method, target, body), testCaller)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func sample(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../samples/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNewNeedsAWayToCheckCallers(t *testing.T) {
	if _, err := New(&fakeStore{}, Config{Identities: testIdentities}); err == nil {
		t.Error("a server with no peer verifier must not start")
	}
	if _, err := New(&fakeStore{}, Config{Peers: fakePeers{}}); err == nil {
		t.Error("a server with no identities list must not start")
	}
}

func TestAuthentication(t *testing.T) {
	stale := "spiffe://test.internal/stale"
	srv, err := New(&fakeStore{}, Config{
		Peers:      fakePeers{stale: map[string]bool{stale: true}},
		Identities: Identities{testCaller: {RoleReader}, stale: {RoleReader}},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// No client certificate: refused, and never treated as anonymous.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get(mtls.StaleHeader) != "" {
		t.Errorf("no certificate: status = %d, stale header %q", rec.Code, rec.Header().Get(mtls.StaleHeader))
	}

	// A certificate that has gone stale since the handshake: 401, the
	// connection is closed, and the client is told one retry is safe.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, as(httptest.NewRequest("GET", "/v1/summary", nil), stale))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get(mtls.StaleHeader) != mtls.StaleValue ||
		rec.Header().Get("Connection") != "close" {
		t.Errorf("stale: status = %d, headers = %v", rec.Code, rec.Header())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, as(httptest.NewRequest("GET", "/v1/summary", nil), testCaller))
	if rec.Code != http.StatusOK {
		t.Errorf("valid: status = %d", rec.Code)
	}
}

// wantAccess is the access policy, written out: the roles that may call
// each route ("any" means any authenticated identity). A new route fails
// TestRouteAccess until it is added here, so access is always a decision.
var wantAccess = map[string][]Role{
	"GET /healthz":                 {"any"},
	"GET /readyz":                  {"any"},
	"POST /v1/scans":               {RoleUploader},
	"GET /v1/scans/{id}":           {RoleReader},
	"GET /v1/findings":             {RoleReader},
	"GET /v1/findings/{id}":        {RoleReader},
	"POST /v1/enrichments":         {RolePrioritizer},
	"GET /v1/summary":              {RoleReader},
	"POST /v1/verdicts":            {RoleGate, RoleReader},
	"GET /v1/verdict":              {RoleReader},
	"GET /v1/waivers":              {RoleReader},
	"POST /v1/waivers":             {RoleWaiverAdmin},
	"POST /v1/waivers/{id}/revoke": {RoleWaiverAdmin},
	"PUT /v1/waivers/file":         {RoleWaiverLoader},
	"GET /metrics":                 {RoleMetrics},
	"GET /v1/audit":                {RoleAuditor},
	"GET /v1/audit/head":           {RoleAuditor},
	"PUT /v1/inventory":            {RoleInventory},
	"GET /v1/inventory":            {RoleReader},
}

func TestRouteAccess(t *testing.T) {
	srv, err := New(&fakeStore{}, Config{Peers: fakePeers{}, Identities: Identities{}})
	if err != nil {
		t.Fatal(err)
	}
	routes := srv.routes()
	if len(routes) != len(wantAccess) {
		t.Errorf("%d routes registered, %d in wantAccess", len(routes), len(wantAccess))
	}
	// Each role, and an identity with none, against every route.
	callers := map[string][]Role{"spiffe://test.internal/nobody": nil}
	for _, r := range knownRoles {
		callers["spiffe://test.internal/"+string(r)] = []Role{r}
	}
	ids := Identities{}
	for id, roles := range callers {
		if roles != nil {
			ids[id] = roles
		}
	}
	// A second passes between requests, so no budget runs out: this test
	// is about roles; TestBudgets is about limits.
	tick := time.Now()
	clock := func() time.Time { tick = tick.Add(time.Second); return tick }
	srv, _ = New(&fakeStore{}, Config{Peers: fakePeers{}, Identities: ids, Now: clock,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	h := srv.Handler()
	for _, rt := range routes {
		want, ok := wantAccess[rt.pattern]
		if !ok {
			t.Errorf("%s is not in wantAccess", rt.pattern)
			continue
		}
		method, path, _ := strings.Cut(rt.pattern, " ")
		path = strings.ReplaceAll(path, "{id}", "1")
		for id, roles := range callers {
			allowed := slices.Contains(want, "any") || (len(roles) == 1 && slices.Contains(want, roles[0]))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, as(httptest.NewRequest(method, path, strings.NewReader("{}")), id))
			if allowed && (rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized) {
				t.Errorf("%s as %v: status %d, want it let through", rt.pattern, roles, rec.Code)
			}
			if !allowed && rec.Code != http.StatusForbidden {
				t.Errorf("%s as %v: status %d, want 403", rt.pattern, roles, rec.Code)
			}
		}
	}
}

func TestLoadIdentities(t *testing.T) {
	ok := `{"identities": [{"id": "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-webhook",
		"roles": ["gate"], "why": "asks for deploy verdicts"}]}`
	ids, err := LoadIdentities(strings.NewReader(ok))
	if err != nil || !slices.Equal(ids["spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-webhook"], []Role{RoleGate}) {
		t.Fatalf("LoadIdentities = %v, %v", ids, err)
	}
	for name, doc := range map[string]string{
		"not an object":       `[]`,
		"no list":             `{}`,
		"unknown field":       `{"identities": [], "admins": []}`,
		"bad ID":              `{"identities": [{"id": "spiffe://Drawbridge/x", "roles": ["gate"], "why": "w"}]}`,
		"trust domain only":   `{"identities": [{"id": "spiffe://td", "roles": ["gate"], "why": "w"}]}`,
		"unknown role":        `{"identities": [{"id": "spiffe://td/x", "roles": ["admin"], "why": "w"}]}`,
		"no roles":            `{"identities": [{"id": "spiffe://td/x", "roles": [], "why": "w"}]}`,
		"no reason":           `{"identities": [{"id": "spiffe://td/x", "roles": ["reader"]}]}`,
		"duplicate":           `{"identities": [{"id": "spiffe://td/x", "roles": ["reader"], "why": "w"}, {"id": "spiffe://td/x", "roles": ["gate"], "why": "w"}]}`,
		"unknown entry field": `{"identities": [{"id": "spiffe://td/x", "roles": ["reader"], "why": "w", "expires": "never"}]}`,
	} {
		if _, err := LoadIdentities(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: LoadIdentities = nil error", name)
		}
	}
}

// The policy shipped in the repository must load.
func TestShippedIdentitiesFileLoads(t *testing.T) {
	f, err := os.Open("../../policy/identities.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ids, err := LoadIdentities(f)
	if err != nil {
		t.Fatal(err)
	}
	for id, roles := range ids {
		if slices.Contains(roles, RoleWaiverAdmin) {
			t.Errorf("%s holds waiver-admin; ad-hoc waivers skip review and are granted to nobody", id)
		}
	}
}

func TestProbesNeedOnlyAnIdentity(t *testing.T) {
	st := &fakeStore{}
	h := newTestServer(t, st, 0)
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, as(httptest.NewRequest("GET", path, nil), "spiffe://test.internal/holds-no-roles"))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", path, rec.Code)
		}
	}

	// With the database down the process is still alive but not ready.
	st.err = errors.New("connection refused")
	rec := do(h, "GET", "/readyz", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("/readyz with database down: status = %d, want 503", rec.Code)
	}
	rec = do(h, "GET", "/healthz", nil)
	if rec.Code != http.StatusOK {
		t.Errorf("/healthz with database down: status = %d, want 200", rec.Code)
	}
}

func TestIngestTrivy(t *testing.T) {
	st := &fakeStore{}
	h := newTestServer(t, st, 0)
	body := sample(t, "trivy-nginx.json")

	rec := do(h, "POST", "/v1/scans?source=trivy&scanners=vuln,misconfig,secret", bytes.NewReader(body), "Idempotency-Key", "ci-run-1")
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if got := fmt.Sprint(st.scan.Covered); got != "[misconfiguration secret vulnerability]" {
		t.Errorf("covered = %s", got)
	}
	if st.scan.Source != "trivy" || st.scan.IdempotencyKey != "ci-run-1" {
		t.Errorf("scan = %+v", st.scan)
	}
	if len(st.scan.Assets) != 1 || len(st.scan.Findings) != 7 {
		t.Errorf("assets = %d, findings = %d; want 1 and 7", len(st.scan.Assets), len(st.scan.Findings))
	}
	// The hash must cover the whole body, not just the part the JSON
	// decoder needed.
	want := sha256.Sum256(body)
	if st.scan.PayloadSHA256 != hex.EncodeToString(want[:]) {
		t.Error("payload hash does not match the uploaded bytes")
	}
	if st.scan.ReceivedAt.IsZero() {
		t.Error("received_at not set")
	}

	var sum store.ScanSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil || sum.New != 7 {
		t.Errorf("response = %s", rec.Body)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Error("response has no X-Request-ID")
	}
}

func TestIngestOtherScanners(t *testing.T) {
	cases := []struct {
		source, file     string
		assets, findings int
		covered          string
	}{
		{"sonarqube", "sonarqube-issues.json", 1, 2, "[code]"},
		{"nessus", "lab-scan.nessus", 3, 4, "[vulnerability]"},
	}
	for _, c := range cases {
		st := &fakeStore{}
		rec := do(newTestServer(t, st, 0), "POST", "/v1/scans?source="+c.source, bytes.NewReader(sample(t, c.file)))
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status = %d, body = %s", c.source, rec.Code, rec.Body)
		}
		if len(st.scan.Assets) != c.assets || len(st.scan.Findings) != c.findings {
			t.Errorf("%s: assets = %d, findings = %d; want %d and %d",
				c.source, len(st.scan.Assets), len(st.scan.Findings), c.assets, c.findings)
		}
		if got := fmt.Sprint(st.scan.Covered); got != c.covered {
			t.Errorf("%s: covered = %s, want %s", c.source, got, c.covered)
		}
	}
}

func TestIngestDuplicateReturns200(t *testing.T) {
	h := newTestServer(t, &fakeStore{duplicate: true}, 0)
	rec := do(h, "POST", "/v1/scans?source=trivy&scanners=vuln,misconfig,secret", bytes.NewReader(sample(t, "trivy-nginx.json")), "Idempotency-Key", "k")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for a replayed upload", rec.Code)
	}
}

func TestIngestRejections(t *testing.T) {
	cases := map[string]struct {
		target string
		body   string
		want   int
	}{
		"no source":            {"/v1/scans", "{}", http.StatusBadRequest},
		"unknown source":       {"/v1/scans?source=qualys", "{}", http.StatusBadRequest},
		"not json":             {"/v1/scans?source=trivy", "<xml/>", http.StatusBadRequest},
		"wrong format":         {"/v1/scans?source=nessus", `{"SchemaVersion": 2}`, http.StatusBadRequest},
		"partial sonar export": {"/v1/scans?source=sonarqube", `{"total": 9, "issues": []}`, http.StatusBadRequest},
		"sonar without asset":  {"/v1/scans?source=sonarqube", `{"total": 0, "issues": []}`, http.StatusUnprocessableEntity},
	}
	for name, c := range cases {
		st := &fakeStore{}
		rec := do(newTestServer(t, st, 0), "POST", c.target, strings.NewReader(c.body))
		if rec.Code != c.want {
			t.Errorf("%s: status = %d, want %d (body %s)", name, rec.Code, c.want, rec.Body)
		}
		if st.scan.Source != "" {
			t.Errorf("%s: a rejected report reached the store", name)
		}
	}
}

// Trivy's report does not say which scanners ran, so the uploader must,
// and the API holds the report to what was declared.
func TestIngestTrivyScanners(t *testing.T) {
	report := string(sample(t, "trivy-nginx.json")) // vulnerabilities, a misconfiguration and a secret
	cases := map[string]struct {
		query string
		want  int
	}{
		"missing":           {"", http.StatusBadRequest},
		"empty":             {"&scanners=", http.StatusBadRequest},
		"unknown name":      {"&scanners=vuln,sast", http.StatusBadRequest},
		"wrong case":        {"&scanners=VULN", http.StatusBadRequest},
		"license only":      {"&scanners=license", http.StatusBadRequest},
		"secret undeclared": {"&scanners=vuln,misconfig", http.StatusUnprocessableEntity},
		"vuln only":         {"&scanners=vuln", http.StatusUnprocessableEntity},
		"all, with license": {"&scanners=vuln,misconfig,secret,license", http.StatusCreated},
		"spaces tolerated":  {"&scanners=vuln,%20misconfig,%20secret", http.StatusCreated},
	}
	for name, c := range cases {
		st := &fakeStore{}
		rec := do(newTestServer(t, st, 0), "POST", "/v1/scans?source=trivy"+c.query, strings.NewReader(report))
		if rec.Code != c.want {
			t.Errorf("%s: status = %d, want %d (body %s)", name, rec.Code, c.want, rec.Body)
		}
		if c.want != http.StatusCreated && st.scan.Source != "" {
			t.Errorf("%s: a rejected report reached the store", name)
		}
	}
}

// ?digest= reaches the stored asset, so phase 3 can look the image up by
// the digest a deploy references.
func TestIngestDeclaredDigest(t *testing.T) {
	body, err := os.ReadFile("../parser/testdata/trivy-image-oci-layout.json")
	if err != nil {
		t.Fatal(err)
	}
	st := &fakeStore{}
	rec := do(newTestServer(t, st, 0), "POST",
		"/v1/scans?source=trivy&scanners=vuln,secret&asset=ghcr.io/acme/web&digest=sha256:bab19375fc908d47ff66076750ea7ee1621c55edddb65c350e479806f03f9004", bytes.NewReader(body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if got := st.scan.Assets[0].Digest; got != "sha256:bab19375fc908d47ff66076750ea7ee1621c55edddb65c350e479806f03f9004" {
		t.Errorf("stored digest = %q", got)
	}

	st = &fakeStore{}
	rec = do(newTestServer(t, st, 0), "POST",
		"/v1/scans?source=trivy&scanners=vuln,secret&asset=ghcr.io/acme/web&digest=sha256:nope", bytes.NewReader(body))
	if rec.Code != http.StatusBadRequest || st.scan.Source != "" {
		t.Errorf("bad digest: status = %d, want 400", rec.Code)
	}
}

// Other formats always cover the same kinds, so a scanners option there is
// a mistake to point out, not to ignore.
func TestIngestScannersOnlyForTrivy(t *testing.T) {
	st := &fakeStore{}
	rec := do(newTestServer(t, st, 0), "POST", "/v1/scans?source=nessus&scanners=vuln", bytes.NewReader(sample(t, "lab-scan.nessus")))
	if rec.Code != http.StatusBadRequest || st.scan.Source != "" {
		t.Errorf("status = %d, want 400 (body %s)", rec.Code, rec.Body)
	}
}

func TestIngestCleanSonarExportWithDeclaredAsset(t *testing.T) {
	st := &fakeStore{}
	rec := do(newTestServer(t, st, 0), "POST", "/v1/scans?source=sonarqube&asset=drawbridge-demo",
		strings.NewReader(`{"total": 0, "issues": []}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if len(st.scan.Assets) != 1 || st.scan.Assets[0].Name != "drawbridge-demo" || len(st.scan.Findings) != 0 {
		t.Errorf("scan = %+v", st.scan)
	}
}

func TestIngestBodyLimit(t *testing.T) {
	for _, c := range []struct{ source, file string }{
		{"trivy&scanners=vuln,misconfig,secret", "trivy-nginx.json"},
		{"nessus", "lab-scan.nessus"},
		{"sonarqube", "sonarqube-issues.json"},
	} {
		st := &fakeStore{}
		rec := do(newTestServer(t, st, 512), "POST", "/v1/scans?source="+c.source, bytes.NewReader(sample(t, c.file)))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: status = %d, want 413", c.source, rec.Code)
		}
		if st.scan.Source != "" {
			t.Errorf("%s: an oversized report reached the store", c.source)
		}
	}
}

func TestIngestDeduplicatesWithinOneReport(t *testing.T) {
	// The same vulnerability listed twice in one report is one finding.
	body := `{"SchemaVersion": 2, "ArtifactName": "app:1", "ArtifactType": "container_image", "Results": [
		{"Class": "os-pkgs", "Vulnerabilities": [
			{"VulnerabilityID": "CVE-2023-4911", "PkgName": "libc6", "Severity": "HIGH", "Title": "t"},
			{"VulnerabilityID": "CVE-2023-4911", "PkgName": "libc6", "Severity": "HIGH", "Title": "t"}]}]}`
	st := &fakeStore{}
	rec := do(newTestServer(t, st, 0), "POST", "/v1/scans?source=trivy&scanners=vuln", strings.NewReader(body))
	if rec.Code != http.StatusCreated || len(st.scan.Findings) != 1 {
		t.Fatalf("status = %d, findings = %d; want 201 and 1", rec.Code, len(st.scan.Findings))
	}
}

func TestListFindingsFilter(t *testing.T) {
	st := &fakeStore{}
	h := newTestServer(t, st, 0)

	rec := do(h, "GET", "/v1/findings", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if st.filter.Status != "open" || st.filter.Limit != defaultPageSize || st.filter.Offset != 0 {
		t.Errorf("defaults = %+v", st.filter)
	}
	// The list must be [] and never null, so clients can always iterate.
	if !strings.Contains(rec.Body.String(), `"findings":[]`) {
		t.Errorf("body = %s", rec.Body)
	}

	rec = do(h, "GET", "/v1/findings?status=all&severity=critical,high&kev=true&min_risk=80&cve=CVE-2023-4911&source=trivy&asset=a&limit=10&offset=20", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	f := st.filter
	if f.Status != "" || len(f.Severities) != 2 || !f.KEVOnly || f.MinRisk == nil || *f.MinRisk != 80 ||
		f.CVE != "CVE-2023-4911" || f.Source != "trivy" || f.Asset != "a" || f.Limit != 10 || f.Offset != 20 {
		t.Errorf("filter = %+v", f)
	}

	for _, bad := range []string{
		"status=closed", "severity=urgent", "kev=maybe", "min_risk=101", "min_risk=x",
		"limit=0", "limit=501", "limit=x", "offset=-1",
	} {
		if rec := do(h, "GET", "/v1/findings?"+bad, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", bad, rec.Code)
		}
	}
}

func TestGetFinding(t *testing.T) {
	h := newTestServer(t, &fakeStore{}, 0)
	cases := map[string]int{
		"/v1/findings/1":   http.StatusOK,
		"/v1/findings/2":   http.StatusNotFound,
		"/v1/findings/abc": http.StatusBadRequest,
		"/v1/findings/-1":  http.StatusBadRequest,
	}
	for target, want := range cases {
		if rec := do(h, "GET", target, nil); rec.Code != want {
			t.Errorf("%s: status = %d, want %d", target, rec.Code, want)
		}
	}
}

func TestEnrich(t *testing.T) {
	st := &fakeStore{}
	h := newTestServer(t, st, 0)

	good := `{"enrichments": [{"id": 1, "epss": 0.71, "epss_percentile": 0.98, "kev": true,
		"kev_due_date": "2023-12-12", "risk_score": 95, "sla_due": "2026-12-08T09:00:00Z"}]}`
	rec := do(h, "POST", "/v1/enrichments", strings.NewReader(good))
	if rec.Code != http.StatusOK || len(st.enrichments) != 1 || !st.enrichments[0].KEV {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}

	bad := map[string]string{
		"empty list":     `{"enrichments": []}`,
		"epss above 1":   `{"enrichments": [{"id": 1, "epss": 1.5, "risk_score": 1, "sla_due": "2026-12-08T09:00:00Z"}]}`,
		"risk above 100": `{"enrichments": [{"id": 1, "risk_score": 101, "sla_due": "2026-12-08T09:00:00Z"}]}`,
		"no sla":         `{"enrichments": [{"id": 1, "risk_score": 50}]}`,
		"bad date":       `{"enrichments": [{"id": 1, "risk_score": 50, "sla_due": "2026-12-08T09:00:00Z", "kev_due_date": "soon"}]}`,
		"no id":          `{"enrichments": [{"risk_score": 50, "sla_due": "2026-12-08T09:00:00Z"}]}`,
		"unknown field":  `{"enrichments": [{"id": 1, "risk_score": 50, "sla_due": "2026-12-08T09:00:00Z", "status": "resolved"}]}`,
		"not json":       `nope`,
	}
	for name, body := range bad {
		if rec := do(h, "POST", "/v1/enrichments", strings.NewReader(body)); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400 (body %s)", name, rec.Code, rec.Body)
		}
	}
}

func TestInternalErrorsDoNotLeakDetails(t *testing.T) {
	secret := `pq: password authentication failed for user "drawbridge" at db.internal:5432`
	h := newTestServer(t, &fakeStore{err: errors.New(secret)}, 0)

	rec := do(h, "GET", "/v1/summary", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "db.internal") {
		t.Fatalf("database error leaked to the client: %s", rec.Body)
	}
}

func TestPanicBecomes500(t *testing.T) {
	h := newTestServer(t, &fakeStore{panicOnList: true}, 0)
	rec := do(h, "GET", "/v1/findings", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}

func TestRequestIDHandling(t *testing.T) {
	h := newTestServer(t, &fakeStore{}, 0)

	rec := do(h, "GET", "/v1/summary", nil, "X-Request-ID", "ci-job-42")
	if got := rec.Header().Get("X-Request-ID"); got != "ci-job-42" {
		t.Errorf("a plain caller ID should be kept, got %q", got)
	}
	// An ID with spaces or quotes would let a caller forge log fields.
	rec = do(h, "GET", "/v1/summary", nil, "X-Request-ID", `x" status=200 user="admin`)
	if got := rec.Header().Get("X-Request-ID"); got == "" || strings.ContainsAny(got, `" =`) {
		t.Errorf("an unsafe caller ID should be replaced, got %q", got)
	}
}

func TestUnknownRoutesAndMethods(t *testing.T) {
	h := newTestServer(t, &fakeStore{}, 0)
	if rec := do(h, "GET", "/v1/nope", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown path: status = %d, want 404", rec.Code)
	}
	if rec := do(h, "DELETE", "/v1/findings/1", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("unsupported method: status = %d, want 405", rec.Code)
	}
}

func TestIngestRecordsTheUploader(t *testing.T) {
	st := &fakeStore{}
	h := newTestServer(t, st, 0)
	rec := do(h, "POST", "/v1/scans?source=trivy&scanners=vuln,misconfig,secret", bytes.NewReader(sample(t, "trivy-nginx.json")))
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if st.scan.UploadedBy != testCaller {
		t.Errorf("uploaded_by = %q, want %q", st.scan.UploadedBy, testCaller)
	}
}

func TestGetScan(t *testing.T) {
	h := newTestServer(t, &fakeStore{}, 0)
	rec := do(h, "GET", "/v1/scans/1", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"uploaded_by":"spiffe://ci.drawbridge.internal/gate-job"`) {
		t.Errorf("status = %d, body = %s", rec.Code, rec.Body)
	}
	for target, want := range map[string]int{"/v1/scans/2": http.StatusNotFound, "/v1/scans/x": http.StatusBadRequest, "/v1/scans/0": http.StatusBadRequest} {
		if rec := do(h, "GET", target, nil); rec.Code != want {
			t.Errorf("%s: status = %d, want %d", target, rec.Code, want)
		}
	}
	// A database error is a 500 that does not repeat the error.
	h = newTestServer(t, &fakeStore{err: errors.New("connection refused to 10.0.0.5")}, 0)
	if rec := do(h, "GET", "/v1/scans/1", nil); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Errorf("store error: status = %d, body = %s", rec.Code, rec.Body)
	}
}
