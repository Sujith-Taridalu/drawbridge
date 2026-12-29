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
}

func (f *fakeVerdicts) Verdicts(_ context.Context, digests []string) (map[string]Verdict, error) {
	f.asked = append(f.asked, digests)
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
		srv := httptest.NewServer(h)
		c, _ := NewAPIClient(srv.URL, token, time.Second)
		if _, err := c.Verdicts(context.Background(), []string{d1}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
	}
	if !plainHTTPAllowed("localhost") || plainHTTPAllowed("10.0.0.1") || !plainHTTPAllowed("::1") {
		t.Error("plainHTTPAllowed")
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

const token = "test-token-0123456789abcdef0123456789abcdef"

func TestAPIClient(t *testing.T) {
	var got struct {
		auth string
		body map[string][]string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&got.body)
		if r.URL.Path != "/v1/verdicts" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"verdicts": [{"digest": "`+d1+`", "allowed": false, "reasons": ["never scanned by Drawbridge"]}]}`)
	}))
	defer srv.Close()
	c, err := NewAPIClient(srv.URL, token, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := c.Verdicts(context.Background(), []string{d1})
	if err != nil {
		t.Fatal(err)
	}
	if got.auth != "Bearer "+token || len(got.body["digests"]) != 1 {
		t.Errorf("request: auth %q, body %v", got.auth, got.body)
	}
	if v := vs[d1]; v.Allowed || v.Reasons[0] != "never scanned by Drawbridge" {
		t.Errorf("verdict = %+v", v)
	}
}

func TestAPIClientErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error": "missing or invalid bearer token"}`)
	}))
	defer srv.Close()
	c, _ := NewAPIClient(srv.URL, token, time.Second)
	_, err := c.Verdicts(context.Background(), []string{d1})
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), token) {
		t.Errorf("err = %v", err)
	}

	// A redirect is not followed: it would carry the token elsewhere.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the redirect was followed")
	}))
	defer other.Close()
	redirect := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	c, _ = NewAPIClient(redirect.URL, token, time.Second)
	if _, err := c.Verdicts(context.Background(), []string{d1}); err == nil {
		t.Error("a redirect answer was taken as a verdict")
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer slow.Close()
	c, _ = NewAPIClient(slow.URL, token, 50*time.Millisecond)
	if _, err := c.Verdicts(context.Background(), []string{d1}); err == nil {
		t.Error("a slow API did not time out")
	}
}

func TestNewAPIClientRefusesUnsafeSettings(t *testing.T) {
	for _, base := range []string{
		"http://drawbridge.example.com", "http://10.0.0.7:8080", "ftp://x.svc", "drawbridge-api:8080", "",
	} {
		if _, err := NewAPIClient(base, token, time.Second); err == nil {
			t.Errorf("%q was accepted", base)
		}
	}
	for _, base := range []string{
		"http://drawbridge-api.drawbridge-system.svc:8080", "http://drawbridge-api.drawbridge-system.svc.cluster.local:8080",
		"http://127.0.0.1:8080", "https://drawbridge.example.com",
	} {
		if _, err := NewAPIClient(base, token, time.Second); err != nil {
			t.Errorf("%q: %v", base, err)
		}
	}
	if _, err := NewAPIClient("https://x.example.com", "short", time.Second); err == nil {
		t.Error("a short token was accepted")
	}
}
