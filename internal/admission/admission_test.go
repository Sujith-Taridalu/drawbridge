package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls/mtlstest"
)

const (
	d1 = "sha256:93b4f29a83bd24e319bb44a1c4a1fd7819a9dd14e419cf27e6ed4ddf5f70da4f"
	d2 = "sha256:13d2c7d76d1221167033e79b2930ecadc5bee3217ee542959da9db7d07602326"
)

func fixture(t *testing.T, name string) *Request {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var r Review
	if err := json.Unmarshal(b, &r); err != nil || r.Request == nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r.Request
}

// fakeVerdicts answers from a map and records what it was asked.
type fakeVerdicts struct {
	verdicts map[string]Verdict
	err      error
	asked    [][]string
	about    []Admission
}

func (f *fakeVerdicts) Verdicts(_ context.Context, digests []string, about Admission) (map[string]Verdict, error) {
	f.asked = append(f.asked, digests)
	f.about = append(f.about, about)
	return f.verdicts, f.err
}

func allow(ds ...string) *fakeVerdicts {
	f := &fakeVerdicts{verdicts: map[string]Verdict{}}
	for _, d := range ds {
		f.verdicts[d] = Verdict{Digest: d, Allowed: true}
	}
	return f
}

func TestImagesListsEveryKindOfContainer(t *testing.T) {
	imgs, err := Images(fixture(t, "pod-create.json").Object)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"spec.initContainers[0].image", "spec.containers[0].image", "spec.containers[1].image"}
	if len(imgs) != len(want) {
		t.Fatalf("images = %+v", imgs)
	}
	for i, w := range want {
		if imgs[i].Field != w {
			t.Errorf("image %d field = %q, want %q", i, imgs[i].Field, w)
		}
	}
	eph, _ := Images(fixture(t, "pod-ephemeral.json").Object)
	if len(eph) != 2 || eph[1].Field != "spec.ephemeralContainers[0].image" {
		t.Errorf("ephemeral pod images = %+v", eph)
	}
}

func TestDigest(t *testing.T) {
	good := map[string]string{
		"ghcr.io/acme/web@" + d1:     d1,
		"ghcr.io/acme/web:1.2@" + d1: d1, // the runtime pulls the digest
		"localhost:5000/web@" + d1:   d1,
		"busybox@" + d1:              d1,
	}
	for ref, want := range good {
		if got, ok := Digest(ref); !ok || got != want {
			t.Errorf("Digest(%q) = %q, %v", ref, got, ok)
		}
	}
	for _, ref := range []string{"busybox", "busybox:1.37", "ghcr.io/acme/web:" + d1[7:], "@" + d1,
		"web@" + strings.ToUpper(d1), "web@sha512:" + strings.Repeat("a", 128), "web@sha256:abc", "web @" + d1, "web@" + d1 + "\n"} {
		if _, ok := Digest(ref); ok {
			t.Errorf("Digest(%q) accepted a reference that does not pin a digest", ref)
		}
	}
}

func TestAllowedWhenEveryImageIsAllowed(t *testing.T) {
	src := allow(d1, d2)
	d := Decide(context.Background(), fixture(t, "pod-create.json"), src, Enforce)
	if !d.Response.Allowed || d.Response.UID != "7f0b2a5e-1d0c-4b8e-9b55-0a6c1b2f3d01" || d.Checked != 3 {
		t.Fatalf("decision = %+v", d)
	}
	// One question per pod, each digest once.
	if len(src.asked) != 1 || strings.Join(src.asked[0], ",") != d2+","+d1 {
		t.Errorf("asked = %v", src.asked)
	}
}

func TestTagsAreDeniedAndNamed(t *testing.T) {
	d := Decide(context.Background(), fixture(t, "pod-tag.json"), allow(d1), Enforce)
	if d.Response.Allowed || d.Response.Status == nil || d.Response.Status.Code != 403 {
		t.Fatalf("decision = %+v", d)
	}
	msg := d.Response.Status.Message
	for _, want := range []string{"spec.containers[0].image: busybox:1.37 is referenced by tag", "spec.containers[2].image: nginx"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "containers[1]") {
		t.Errorf("the allowed image is named in the denial: %q", msg)
	}
}

func TestAnEphemeralContainerIsChecked(t *testing.T) {
	// kubectl debug adds a container to a running pod: the API server sends
	// an UPDATE of pods/ephemeralcontainers.
	d := Decide(context.Background(), fixture(t, "pod-ephemeral.json"), allow(d1), Enforce)
	if d.Response.Allowed || !strings.Contains(d.Response.Status.Message, "spec.ephemeralContainers[0].image") {
		t.Fatalf("decision = %+v", d.Response)
	}
}

func TestAnUpdateJudgesOnlyNewImages(t *testing.T) {
	// The ephemeral fixture's old pod already runs d1; only the debug
	// container is new, so only it is judged.
	src := &fakeVerdicts{verdicts: map[string]Verdict{}}
	req := fixture(t, "pod-ephemeral.json")
	d := Decide(context.Background(), req, src, Enforce)
	if d.Checked != 1 || len(src.asked) != 0 {
		t.Errorf("checked %d images and asked %v; want only the new, tagged one", d.Checked, src.asked)
	}

	// A label change or a finalizer removal leaves the images alone: it
	// is admitted without a question, even with Drawbridge unreachable.
	req.Object = req.OldObject
	down := &fakeVerdicts{err: errors.New("Drawbridge API unreachable")}
	if d := Decide(context.Background(), req, down, Enforce); !d.Response.Allowed || len(down.asked) != 0 {
		t.Errorf("an update with no new image: %+v, asked %v", d.Response, down.asked)
	}

	// Changing a container's image is judged.
	req = fixture(t, "pod-ephemeral.json")
	req.Object = json.RawMessage(strings.Replace(string(req.OldObject), "drawbridge@"+d1, "drawbridge@"+d2, 1))
	if d := Decide(context.Background(), req, &fakeVerdicts{verdicts: map[string]Verdict{}}, Enforce); d.Response.Allowed {
		t.Error("an image swapped by an update was not judged")
	}
}

func TestTheAPIsReasonsReachTheDeployer(t *testing.T) {
	src := allow(d2)
	src.verdicts[d1] = Verdict{Digest: d1, Reasons: []string{"never scanned by Drawbridge"}}
	d := Decide(context.Background(), fixture(t, "pod-create.json"), src, Enforce)
	want := "spec.containers[0].image (sha256:93b4f29a83bd): never scanned by Drawbridge"
	if d.Response.Allowed || !strings.Contains(d.Response.Status.Message, want) {
		t.Fatalf("message = %+v, want it to contain %q", d.Response.Status, want)
	}
	if d.Response.AuditAnnotations["decision"] != "deny" {
		t.Errorf("annotations = %v", d.Response.AuditAnnotations)
	}
}

func TestAuditModeAdmitsWithWarningsAndARecord(t *testing.T) {
	d := Decide(context.Background(), fixture(t, "pod-tag.json"), allow(d1), Audit)
	if !d.Response.Allowed || d.Response.Status != nil {
		t.Fatalf("audit mode denied: %+v", d.Response)
	}
	if len(d.Response.Warnings) != 2 || !strings.HasPrefix(d.Response.Warnings[0], "drawbridge (audit mode, would deny): ") {
		t.Errorf("warnings = %q", d.Response.Warnings)
	}
	a := d.Response.AuditAnnotations
	if a["decision"] != "would-deny" || a["mode"] != "audit" || !strings.Contains(a["reasons"], "busybox:1.37") {
		t.Errorf("annotations = %v", a)
	}
	for _, w := range d.Response.Warnings {
		if len(w) > maxWarningLen {
			t.Errorf("warning of %d bytes", len(w))
		}
	}
}

func TestAnUnreachableAPIFailsClosedInEnforceMode(t *testing.T) {
	src := &fakeVerdicts{err: errors.New("Drawbridge API unreachable: connection refused")}
	d := Decide(context.Background(), fixture(t, "pod-create.json"), src, Enforce)
	if d.Response.Allowed || !strings.Contains(d.Response.Status.Message, "could not decide: Drawbridge API unreachable") {
		t.Fatalf("enforce: %+v", d.Response)
	}
	d = Decide(context.Background(), fixture(t, "pod-create.json"), src, Audit)
	if !d.Response.Allowed || len(d.Response.Warnings) != 1 {
		t.Fatalf("audit: %+v", d.Response)
	}
}

func TestAMissingVerdictIsNotAnAllow(t *testing.T) {
	d := Decide(context.Background(), fixture(t, "pod-create.json"), allow(d2), Enforce)
	if d.Response.Allowed || !strings.Contains(d.Response.Status.Message, "returned no verdict") {
		t.Fatalf("decision = %+v", d.Response)
	}
}

func TestOnlyPodCreatesAndUpdatesAreJudged(t *testing.T) {
	src := &fakeVerdicts{}
	d := Decide(context.Background(), fixture(t, "deployment.json"), src, Enforce)
	if !d.Response.Allowed || len(d.Response.Warnings) != 1 || len(src.asked) != 0 {
		t.Errorf("deployment: %+v", d.Response)
	}
	req := fixture(t, "pod-tag.json")
	req.Operation = "DELETE"
	if d := Decide(context.Background(), req, src, Enforce); !d.Response.Allowed {
		t.Error("a delete was judged")
	}
}

func TestMalformedPodsAreNotAdmitted(t *testing.T) {
	req := fixture(t, "pod-create.json")
	req.Object = json.RawMessage(`{"spec": {"containers": "busybox"}}`)
	if d := Decide(context.Background(), req, allow(), Enforce); d.Response.Allowed {
		t.Fatal("a pod that could not be read was admitted")
	}
}

func TestTooManyImages(t *testing.T) {
	var cs []map[string]string
	for i := 0; i <= maxDigests; i++ {
		cs = append(cs, map[string]string{"image": "web@sha256:" + strings.Repeat("a", 62) + hex2(i)})
	}
	obj, _ := json.Marshal(map[string]any{"spec": map[string]any{"containers": cs}})
	req := fixture(t, "pod-create.json")
	req.Object = obj
	src := &fakeVerdicts{}
	if d := Decide(context.Background(), req, src, Enforce); d.Response.Allowed || len(src.asked) != 0 {
		t.Fatalf("decision = %+v, asked %d times", d.Response, len(src.asked))
	}
}

// The API is told which admission it is judging, so that it can record a
// denial with the pod and who deployed it.
func TestTheAdmissionIsDescribedToTheAPI(t *testing.T) {
	src := allow(d1, d2)
	req := fixture(t, "pod-create.json")
	yes := true
	req.DryRun = &yes
	Decide(context.Background(), req, src, Audit)
	want := Admission{UID: "7f0b2a5e-1d0c-4b8e-9b55-0a6c1b2f3d01", Namespace: "apps", Name: "web",
		User: "kubernetes-admin", Operation: "CREATE", DryRun: true, Mode: Audit}
	if len(src.about) != 1 || src.about[0] != want {
		t.Errorf("about = %+v, want %+v", src.about, want)
	}

	// A username the API would refuse is made safe here instead: refusing
	// it would deny the pod as "could not decide".
	req.UserInfo.Username = "eve\x1b[2J\nforged" + strings.Repeat("e", 300) + "\xff"
	src = allow(d1, d2)
	Decide(context.Background(), req, src, Enforce)
	user := src.about[0].User
	if len(user) > maxUser || !utf8.ValidString(user) || strings.ContainsAny(user, "\x1b\n") || !strings.HasPrefix(user, "eve?[2J?forged") {
		t.Errorf("user = %q (%d bytes)", user, len(user))
	}
}

func TestTruncateKeepsRunesWhole(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Errorf("truncate(short) = %q", got)
	}
	got := truncate(strings.Repeat("é", 10), 9) // 2 bytes each
	if len(got) > 9 || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) {
		t.Errorf("truncate = %q (%d bytes)", got, len(got))
	}
	if short("sha256:abc") != "sha256:abc" {
		t.Error("short changed a short digest")
	}
}

func TestLongDenialsAreCut(t *testing.T) {
	src := &fakeVerdicts{verdicts: map[string]Verdict{
		d1: {Digest: d1, Reasons: []string{strings.Repeat("x", 5000)}},
		d2: {Digest: d2, Allowed: true},
	}}
	d := Decide(context.Background(), fixture(t, "pod-create.json"), src, Enforce)
	if d.Response.Allowed || len(d.Response.Status.Message) > maxMessageLen {
		t.Errorf("message of %d bytes", len(d.Response.Status.Message))
	}

	// Fifteen tagged images: ten warnings and a count of the rest.
	var cs []map[string]string
	for i := 0; i < 15; i++ {
		cs = append(cs, map[string]string{"image": fmt.Sprintf("busybox:1.%d", i)})
	}
	req := fixture(t, "pod-create.json")
	req.Object, _ = json.Marshal(map[string]any{"spec": map[string]any{"containers": cs}})
	d = Decide(context.Background(), req, src, Audit)
	if len(d.Response.Warnings) != maxWarnings+1 || !strings.Contains(d.Response.Warnings[maxWarnings], "and 5 more") {
		t.Errorf("warnings = %d: %q", len(d.Response.Warnings), d.Response.Warnings)
	}
}

func TestAPIClientBadAnswers(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"not JSON":       func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "<html>") },
		"500 plain text": func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) },
	} {
		url, id := apiServer(t, h)
		c, _ := NewAPIClient(url, apiID, id, time.Second)
		if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func hex2(i int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[i/16], digits[i%16]})
}

func TestHandler(t *testing.T) {
	h := &Handler{Verdicts: allow(d1, d2), Mode: Enforce, Timeout: time.Second,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	body, _ := os.ReadFile("testdata/pod-create.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/validate", bytes.NewReader(body)))
	var out Review
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Response == nil {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if out.APIVersion != "admission.k8s.io/v1" || out.Kind != "AdmissionReview" ||
		out.Response.UID != "7f0b2a5e-1d0c-4b8e-9b55-0a6c1b2f3d01" || !out.Response.Allowed {
		t.Errorf("review = %+v", out)
	}

	for name, c := range map[string]struct {
		method, body string
		want         int
	}{
		"GET":            {"GET", "", http.StatusMethodNotAllowed},
		"not JSON":       {"POST", "nope", http.StatusBadRequest},
		"wrong version":  {"POST", strings.Replace(string(body), "admission.k8s.io/v1", "admission.k8s.io/v1beta1", 1), http.StatusBadRequest},
		"no request":     {"POST", `{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview"}`, http.StatusBadRequest},
		"no uid":         {"POST", strings.Replace(string(body), "7f0b2a5e-1d0c-4b8e-9b55-0a6c1b2f3d01", "", 1), http.StatusBadRequest},
		"oversized body": {"POST", `{"x": "` + strings.Repeat("a", maxReviewBytes) + `"}`, http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, "/validate", strings.NewReader(c.body)))
		if rec.Code != c.want {
			t.Errorf("%s: status = %d, want %d", name, rec.Code, c.want)
		}
	}
}

const (
	trustDomain = "test.drawbridge.internal"
	apiID       = "spiffe://" + trustDomain + "/api"
	webhookID   = "spiffe://" + trustDomain + "/webhook"
)

// identity loads leaf from a new directory, and returns the directory for
// rotations.
func identity(t *testing.T, leaf mtlstest.Leaf, ca *mtlstest.CA) (*mtls.Source, string) {
	t.Helper()
	dir := t.TempDir()
	cert, key, bundle := mtlstest.Write(t, dir, leaf, ca)
	s, err := mtls.NewSource(mtls.Files{Cert: cert, Key: key, Bundle: bundle}, trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

var testCA *mtlstest.CA

// apiServer runs h behind mutual TLS as the API, and returns its URL and an
// identity for the webhook.
func apiServer(t *testing.T, h http.Handler) (string, *mtls.Source) {
	t.Helper()
	if testCA == nil {
		testCA = mtlstest.NewCA(t, "test CA")
	}
	server, _ := identity(t, testCA.Issue(t, apiID, mtlstest.Options{DNS: []string{"localhost"}}), testCA)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = server.ServerConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client, _ := identity(t, testCA.Issue(t, webhookID, mtlstest.Options{}), testCA)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), client
}

func TestAPIClient(t *testing.T) {
	var got struct {
		caller, auth string
		body         struct {
			Digests   []string  `json:"digests"`
			Admission Admission `json:"admission"`
		}
	}
	url, id := apiServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.caller = r.TLS.PeerCertificates[0].URIs[0].String()
		got.auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&got.body)
		if r.URL.Path != "/v1/verdicts" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"verdicts": [{"digest": "`+d1+`", "allowed": false, "reasons": ["never scanned by Drawbridge"]}]}`)
	}))
	c, err := NewAPIClient(url, apiID, id, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	about := Admission{UID: "u-1", Namespace: "apps", Name: "web", User: "alice", Operation: "CREATE", Mode: Enforce}
	vs, err := c.Verdicts(context.Background(), []string{d1}, about)
	if err != nil {
		t.Fatal(err)
	}
	if got.caller != webhookID || got.auth != "" || len(got.body.Digests) != 1 || got.body.Admission != about {
		t.Errorf("request: caller %q, Authorization %q, body %v", got.caller, got.auth, got.body)
	}
	if v := vs[d1]; v.Allowed || v.Reasons[0] != "never scanned by Drawbridge" {
		t.Errorf("verdict = %+v", v)
	}
}

func TestAPIClientRefusesTheWrongServer(t *testing.T) {
	url, id := apiServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the request reached a server with the wrong identity")
	}))
	c, _ := NewAPIClient(url, "spiffe://"+trustDomain+"/not-the-api", id, time.Second)
	if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); err == nil {
		t.Error("a server with another SPIFFE ID was accepted")
	}
}

// After a rotation the webhook's next request uses the new certificate,
// not a pooled connection made with the old one.
func TestAPIClientUsesTheNewCertificateAfterReload(t *testing.T) {
	var serials []string
	url, _ := apiServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serials = append(serials, r.TLS.PeerCertificates[0].SerialNumber.Text(16))
		_, _ = io.WriteString(w, `{"verdicts": []}`)
	}))
	first := testCA.Issue(t, webhookID, mtlstest.Options{})
	id, dir := identity(t, first, testCA)
	c, _ := NewAPIClient(url, apiID, id, time.Second)
	if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); err != nil {
		t.Fatal(err)
	}
	second := testCA.Issue(t, webhookID, mtlstest.Options{})
	mtlstest.Write(t, dir, second, testCA)
	if changed, err := id.Reload(); !changed || err != nil {
		t.Fatalf("Reload = %v, %v", changed, err)
	}
	if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); err != nil {
		t.Fatal(err)
	}
	want := []string{first.Cert.SerialNumber.Text(16), second.Cert.SerialNumber.Text(16)}
	if len(serials) != 2 || serials[0] != want[0] || serials[1] != want[1] {
		t.Errorf("serials seen = %v, want %v", serials, want)
	}
}

// A refusal because the connection's certificate went stale is retried
// once, so it does not become a denial. Any other refusal is not retried.
func TestAPIClientRetriesOnlyAStaleCertificate(t *testing.T) {
	for name, tc := range map[string]struct {
		stale    bool
		requests int
		ok       bool
	}{
		"stale certificate": {stale: true, requests: 2, ok: true},
		"other 401":         {stale: false, requests: 1, ok: false},
	} {
		var n int
		url, id := apiServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n++
			if n == 1 {
				if tc.stale {
					w.Header().Set(mtls.StaleHeader, mtls.StaleValue)
				}
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"verdicts": [{"digest": "`+d1+`", "allowed": true, "reasons": []}]}`)
		}))
		c, _ := NewAPIClient(url, apiID, id, time.Second)
		_, err := c.Verdicts(context.Background(), []string{d1}, Admission{})
		if n != tc.requests || (err == nil) != tc.ok {
			t.Errorf("%s: %d requests, err = %v; want %d requests, ok=%v", name, n, err, tc.requests, tc.ok)
		}
	}
}

func TestAPIClientErrors(t *testing.T) {
	url, id := apiServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error": "spiffe://test/webhook may not call POST /v1/verdicts"}`)
	}))
	c, _ := NewAPIClient(url, apiID, id, time.Second)
	if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("err = %v", err)
	}

	// A redirect is not followed: it would send the request elsewhere.
	redirect, id := apiServer(t, http.RedirectHandler("https://example.com/", http.StatusTemporaryRedirect))
	c, _ = NewAPIClient(redirect, apiID, id, time.Second)
	if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); err == nil {
		t.Error("a redirect answer was taken as a verdict")
	}

	slow, id := apiServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	c, _ = NewAPIClient(slow, apiID, id, 50*time.Millisecond)
	if _, err := c.Verdicts(context.Background(), []string{d1}, Admission{}); err == nil {
		t.Error("a slow API did not time out")
	}
}

// Only a failure that says nothing about the images may be answered from
// the cache; an answer the API chose to give may not.
func TestAPIClientSaysWhenTheAPICouldNotAnswer(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, `{"error": "no"}`)
		}
	}
	for name, c := range map[string]struct {
		h           http.HandlerFunc
		unavailable bool
	}{
		"500":         {status(500), true},
		"503":         {status(503), true},
		"429":         {status(429), true},
		"403":         {status(403), false},
		"400":         {status(400), false},
		"404":         {status(404), false},
		"200 garbled": {func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "<html>") }, false},
		"too slow":    {func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) }, true},
	} {
		url, id := apiServer(t, c.h)
		cl, _ := NewAPIClient(url, apiID, id, 50*time.Millisecond)
		_, err := cl.Verdicts(context.Background(), []string{d1}, Admission{})
		if err == nil || Unavailable(err) != c.unavailable {
			t.Errorf("%s: err = %v, unavailable = %v, want %v", name, err, Unavailable(err), c.unavailable)
		}
	}

	// Nothing listening.
	url, id := apiServer(t, status(200))
	cl, _ := NewAPIClient(url, apiID, id, time.Second)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	cl.base = "https://" + closed.Listener.Addr().String()
	if _, err := cl.Verdicts(context.Background(), []string{d1}, Admission{}); !Unavailable(err) {
		t.Errorf("connection refused: err = %v", err)
	}
}

func TestNewAPIClientRefusesUnsafeSettings(t *testing.T) {
	_, id := apiServer(t, http.NotFoundHandler())
	for _, base := range []string{
		"http://drawbridge-api.drawbridge-system.svc:8080", "http://127.0.0.1:8443", "ftp://x.svc",
		"drawbridge-api:8443", "", "https://x.svc/v1", "https://x.svc?debug=1",
	} {
		if _, err := NewAPIClient(base, apiID, id, time.Second); err == nil {
			t.Errorf("%q was accepted", base)
		}
	}
	if _, err := NewAPIClient("https://drawbridge-api.drawbridge-system.svc:8443", apiID, id, time.Second); err != nil {
		t.Errorf("an https Service URL: %v", err)
	}
	for _, bad := range []string{"", "drawbridge-api", "spiffe://td"} {
		if _, err := NewAPIClient("https://x.svc", bad, id, time.Second); err == nil {
			t.Errorf("API ID %q was accepted", bad)
		}
	}
}
