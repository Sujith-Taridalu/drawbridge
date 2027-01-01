package inventory

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKube serves pages of pods the way the Kubernetes API does, and
// records what each request carried.
type fakeKube struct {
	mu      sync.Mutex
	pages   [][]string // each page's pods, as "namespace/image,image"
	tokens  []string
	queries []string
	status  int // when set, every answer is this status
}

func (f *fakeKube) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens = append(f.tokens, r.Header.Get("Authorization"))
	f.queries = append(f.queries, r.URL.RawQuery)
	if r.URL.Path != "/api/v1/pods" {
		http.NotFound(w, r)
		return
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		fmt.Fprintf(w, `{"kind": "Status", "message": "answered %d"}`, f.status)
		return
	}
	n := 0
	if c := r.URL.Query().Get("continue"); c != "" {
		fmt.Sscanf(c, "page-%d", &n)
	}
	type item struct {
		Metadata struct {
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			Containers []container `json:"containers"`
		} `json:"spec"`
	}
	var list struct {
		Metadata struct {
			Continue string `json:"continue,omitempty"`
		} `json:"metadata"`
		Items []item `json:"items"`
	}
	for _, p := range f.pages[n] {
		ns, images, _ := strings.Cut(p, "/")
		var it item
		it.Metadata.Namespace = ns
		for _, img := range strings.Split(images, ",") {
			it.Spec.Containers = append(it.Spec.Containers, container{Image: img})
		}
		list.Items = append(list.Items, it)
	}
	if n+1 < len(f.pages) {
		list.Metadata.Continue = fmt.Sprintf("page-%d", n+1)
	}
	json.NewEncoder(w).Encode(list)
}

func kube(t *testing.T, h http.Handler) (*Kube, string) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("token-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return NewKube(srv.URL, token, roots, 5*time.Second), token
}

func TestPodsArePagedThrough(t *testing.T) {
	f := &fakeKube{pages: [][]string{{"shop/a:1", "shop/b:1"}, {"bank/c:1"}}}
	k, _ := kube(t, f)
	pods, err := k.Pods(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pods) != 3 || pods[2].Namespace != "bank" || pods[2].Images[0] != "c:1" {
		t.Errorf("pods = %+v", pods)
	}
	if len(f.queries) != 2 || !strings.Contains(f.queries[1], "continue=page-1") {
		t.Errorf("queries = %v", f.queries)
	}
	// Finished pods run nothing: they are left out by the API server.
	for _, q := range f.queries {
		if !strings.Contains(q, "fieldSelector=status.phase%21%3DSucceeded%2Cstatus.phase%21%3DFailed") || !strings.Contains(q, "limit=250") {
			t.Errorf("query %q does not ask for unfinished pods, in pages", q)
		}
	}
}

// The kubelet renews the projected token; every request reads the file.
func TestTheTokenIsReadForEveryRequest(t *testing.T) {
	f := &fakeKube{pages: [][]string{{"shop/a:1"}}}
	k, token := kube(t, f)
	if _, err := k.Pods(context.Background()); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(token, []byte("token-2"), 0o600)
	if _, err := k.Pods(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.tokens[0] != "Bearer token-1" || f.tokens[1] != "Bearer token-2" {
		t.Errorf("tokens sent = %v", f.tokens)
	}
	os.WriteFile(token, nil, 0o600)
	if _, err := k.Pods(context.Background()); err == nil {
		t.Error("an empty token was sent")
	}
}

// Any failure fails the whole listing: part of a cluster reported as the
// whole would say that the rest has stopped running.
func TestAListingIsWholeOrNothing(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusGone, http.StatusInternalServerError} {
		k, _ := kube(t, &fakeKube{status: status})
		if pods, err := k.Pods(context.Background()); err == nil || pods != nil {
			t.Errorf("status %d: pods = %v, err = %v", status, pods, err)
		} else if !strings.Contains(err.Error(), fmt.Sprint(status)) {
			t.Errorf("status %d: error %q does not say so", status, err)
		}
	}

	// The second page fails: nothing from the first is returned.
	calls := 0
	f := &fakeKube{pages: [][]string{{"shop/a:1"}, {"shop/b:1"}}}
	k, _ := kube(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 2 {
			http.Error(w, "{}", http.StatusGone)
			return
		}
		f.ServeHTTP(w, r)
	}))
	if pods, err := k.Pods(context.Background()); err == nil || pods != nil {
		t.Errorf("a failed second page: pods = %v, err = %v", pods, err)
	}

	big := &fakeKube{pages: [][]string{{"shop/" + strings.Repeat("a", 2000)}}}
	k, _ = kube(t, big)
	k.maxPage = 1000
	if _, err := k.Pods(context.Background()); err == nil || !strings.Contains(err.Error(), "over 1000 bytes") {
		t.Errorf("an oversized page: %v", err)
	}

	many := &fakeKube{pages: [][]string{{"shop/a:1", "shop/b:1"}, {"shop/c:1"}}}
	k, _ = kube(t, many)
	k.maxPods = 2
	if _, err := k.Pods(context.Background()); err == nil || !strings.Contains(err.Error(), "more than 2 pods") {
		t.Errorf("too many pods: %v", err)
	}

	garbled, _ := kube(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }))
	if _, err := garbled.Pods(context.Background()); err == nil {
		t.Error("a non-JSON answer was accepted")
	}
}

// A redirect is not followed: it would carry the token somewhere else.
func TestTheTokenDoesNotFollowARedirect(t *testing.T) {
	var elsewhere []string
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere = append(elsewhere, r.Header.Get("Authorization"))
	}))
	defer other.Close()
	k, _ := kube(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/api/v1/pods", http.StatusFound)
	}))
	if _, err := k.Pods(context.Background()); err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("a redirect: %v", err)
	}
	if len(elsewhere) != 0 {
		t.Errorf("the redirect was followed, with %v", elsewhere)
	}
}

// Only the cluster's CA is trusted: a server it did not sign gets no token.
func TestOnlyTheClustersCAIsTrusted(t *testing.T) {
	var got []string
	impostor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
	}))
	defer impostor.Close()
	token := filepath.Join(t.TempDir(), "token")
	os.WriteFile(token, []byte("secret-token"), 0o600)
	k := NewKube(impostor.URL, token, x509.NewCertPool(), time.Second)
	if _, err := k.Pods(context.Background()); err == nil {
		t.Error("an untrusted server was believed")
	}
	if len(got) != 0 {
		t.Errorf("the token reached an untrusted server: %v", got)
	}
}
