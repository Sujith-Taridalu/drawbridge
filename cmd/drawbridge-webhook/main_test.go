package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/admission"
	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls/mtlstest"
)

// The webhook refuses to start on a configuration it cannot trust, rather
// than starting in a mode or against an API nobody chose.
func TestRunRefusesBadConfiguration(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := mtlstest.NewCA(t, "test CA")
	setIdentity(t, ca)
	const api = "https://drawbridge-api.drawbridge-system.svc:8443"
	cases := map[string]struct {
		mode, url, apiID, token, cert, want string
	}{
		"no mode":         {"", api, apiID, "", "", "MODE must be enforce or audit"},
		"unknown mode":    {"warn", api, apiID, "", "", "MODE must be enforce or audit"},
		"a token is set":  {"enforce", api, apiID, strings.Repeat("t", 40), "", "no longer accepts tokens"},
		"plain HTTP":      {"enforce", "http://drawbridge-api.drawbridge-system.svc:8080", apiID, "", "", "must be https"},
		"no API identity": {"enforce", api, "", "", "", "SPIFFE ID"},
		"no certificate":  {"audit", api, apiID, "", "/nonexistent/tls.crt", "load TLS certificate"},
	}
	for name, c := range cases {
		t.Setenv("DRAWBRIDGE_WEBHOOK_MODE", c.mode)
		t.Setenv("DRAWBRIDGE_API_URL", c.url)
		t.Setenv("DRAWBRIDGE_API_ID", c.apiID)
		t.Setenv("DRAWBRIDGE_API_TOKEN", c.token)
		t.Setenv("DRAWBRIDGE_TLS_CERT", c.cert)
		t.Setenv("DRAWBRIDGE_TLS_KEY", "/nonexistent/tls.key")
		if err := run(context.Background(), log); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}

	// Without its own identity the webhook cannot call the API.
	t.Setenv("DRAWBRIDGE_WEBHOOK_MODE", "enforce")
	t.Setenv("DRAWBRIDGE_API_URL", api)
	t.Setenv("DRAWBRIDGE_API_TOKEN", "")
	t.Setenv("DRAWBRIDGE_SVID_CERT", "")
	if err := run(context.Background(), log); err == nil || !strings.Contains(err.Error(), "must all be set") {
		t.Errorf("no SVID: err = %v", err)
	}
}

func TestCacheTTL(t *testing.T) {
	for in, want := range map[string]time.Duration{"": time.Minute, "0": 0, "0s": 0, "30s": 30 * time.Second, "1m": time.Minute} {
		if got, err := cacheTTL(in); err != nil || got != want {
			t.Errorf("%q: %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"61s", "1h", "-1s", "soon", "60"} {
		if _, err := cacheTTL(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

// flaky answers once, then is the real client to an API nobody serves.
type flaky struct {
	calls int
	down  *admission.APIClient
}

func (f *flaky) Verdicts(ctx context.Context, digests []string, about admission.Admission) (map[string]admission.Verdict, error) {
	f.calls++
	if f.calls > 1 {
		return f.down.Verdicts(ctx, digests, about)
	}
	return map[string]admission.Verdict{digests[0]: {Digest: digests[0], Allowed: true}}, nil
}

func TestAFailedCallIsCountedEvenWhenTheCacheAnswers(t *testing.T) {
	reg := metrics.NewRegistry()
	down, err := admission.NewAPIClient("https://127.0.0.1:1", apiID, source(t, mtlstest.NewCA(t, "test CA"), webhookID), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	src := verdictSource(&flaky{down: down}, admission.NewMetrics(reg), time.Minute)
	const d = "sha256:93b4f29a83bd24e319bb44a1c4a1fd7819a9dd14e419cf27e6ed4ddf5f70da4f"
	for i := 0; i < 2; i++ {
		if _, err := src.Verdicts(context.Background(), []string{d}, admission.Admission{}); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	var b strings.Builder
	reg.WriteTo(&b)
	if !strings.Contains(b.String(), `drawbridge_webhook_verdict_requests_total{result="error"} 1`) {
		t.Errorf("the failed call was not counted:\n%s", b.String())
	}
}

const (
	trustDomain = "test.drawbridge.internal"
	apiID       = "spiffe://" + trustDomain + "/api"
	webhookID   = "spiffe://" + trustDomain + "/webhook"
	scraperID   = "spiffe://" + trustDomain + "/prometheus"
)

// source loads an identity for id from ca.
func source(t *testing.T, ca *mtlstest.CA, id string) *mtls.Source {
	t.Helper()
	cert, key, bundle := mtlstest.Write(t, t.TempDir(), ca.Issue(t, id, mtlstest.Options{}), ca)
	s, err := mtls.NewSource(mtls.Files{Cert: cert, Key: key, Bundle: bundle}, trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMetricsServer(t *testing.T) {
	id := source(t, mtlstest.NewCA(t, "test CA"), webhookID)
	t.Setenv("DRAWBRIDGE_METRICS_CLIENTS", "")
	if srv, err := metricsServer(id, metrics.NewRegistry()); srv != nil || err != nil {
		t.Errorf("unset: %v, %v; want no listener and no error", srv, err)
	}
	t.Setenv("DRAWBRIDGE_METRICS_CLIENTS", "spiffe://elsewhere.internal/prometheus")
	if _, err := metricsServer(id, metrics.NewRegistry()); err == nil || !strings.Contains(err.Error(), "not in trust domain") {
		t.Errorf("another trust domain: err = %v", err)
	}
	t.Setenv("DRAWBRIDGE_METRICS_CLIENTS", scraperID)
	t.Setenv("DRAWBRIDGE_METRICS_ADDR", "")
	srv, err := metricsServer(id, metrics.NewRegistry())
	if err != nil || srv.Addr != ":9443" || srv.TLSConfig == nil || srv.ReadHeaderTimeout == 0 {
		t.Errorf("listed scraper: %+v, %v", srv, err)
	}
}

// setIdentity gives the webhook an SVID from ca, through the environment.
func setIdentity(t *testing.T, ca *mtlstest.CA) {
	t.Helper()
	// The DNS name is what a scraper of the metrics port checks.
	cert, key, bundle := mtlstest.Write(t, t.TempDir(), ca.Issue(t, webhookID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	t.Setenv("DRAWBRIDGE_SVID_CERT", cert)
	t.Setenv("DRAWBRIDGE_SVID_KEY", key)
	t.Setenv("DRAWBRIDGE_SVID_BUNDLE", bundle)
	t.Setenv("DRAWBRIDGE_TRUST_DOMAIN", trustDomain)
}

// selfSigned writes a P-256 certificate for 127.0.0.1 and returns a pool
// that trusts it.
func selfSigned(t *testing.T, dir string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = os.WriteFile(filepath.Join(dir, "tls.crt"), certPEM, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return pool
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// The real server: TLS 1.3 only, health, one admission through to a
// stand-in API, and a clean shutdown when the context ends.
func TestRunServesAdmissionOverTLS(t *testing.T) {
	const digest = "sha256:93b4f29a83bd24e319bb44a1c4a1fd7819a9dd14e419cf27e6ed4ddf5f70da4f"
	// A stand-in API behind mutual TLS, with its own SVID.
	ca := mtlstest.NewCA(t, "test CA")
	cert, key, bundle := mtlstest.Write(t, t.TempDir(), ca.Issue(t, apiID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	apiIdentity, err := mtls.NewSource(mtls.Files{Cert: cert, Key: key, Bundle: bundle}, trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	var caller string
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller = r.TLS.PeerCertificates[0].URIs[0].String()
		_, _ = io.WriteString(w, `{"verdicts": [{"digest": "`+digest+`", "allowed": true, "reasons": []}]}`)
	}))
	api.TLS = apiIdentity.ServerConfig()
	api.StartTLS()
	defer api.Close()
	setIdentity(t, ca)

	dir := t.TempDir()
	pool := selfSigned(t, dir)
	addr := freePort(t)
	t.Setenv("DRAWBRIDGE_WEBHOOK_MODE", "enforce")
	t.Setenv("DRAWBRIDGE_API_URL", strings.Replace(api.URL, "127.0.0.1", "localhost", 1))
	t.Setenv("DRAWBRIDGE_API_ID", apiID)
	t.Setenv("DRAWBRIDGE_API_TOKEN", "")
	t.Setenv("DRAWBRIDGE_WEBHOOK_ADDR", addr)
	t.Setenv("DRAWBRIDGE_TLS_CERT", filepath.Join(dir, "tls.crt"))
	t.Setenv("DRAWBRIDGE_TLS_KEY", filepath.Join(dir, "tls.key"))
	metricsAddr := freePort(t)
	t.Setenv("DRAWBRIDGE_METRICS_ADDR", metricsAddr)
	t.Setenv("DRAWBRIDGE_METRICS_CLIENTS", scraperID)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, slog.New(slog.NewTextHandler(io.Discard, nil))) }()

	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	var resp *http.Response
	for i := 0; i < 50; i++ {
		if resp, err = client.Get("https://" + addr + "/healthz"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz: %v %v", resp, err)
	}
	resp.Body.Close()

	review, _ := json.Marshal(map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
		"request": map[string]any{"uid": "u1", "kind": map[string]string{"group": "", "version": "v1", "kind": "Pod"},
			"operation": "CREATE", "namespace": "apps",
			"object": map[string]any{"spec": map[string]any{"containers": []map[string]string{{"image": "web@" + digest}}}}}})
	resp, err = client.Post("https://"+addr+"/validate", "application/json", bytes.NewReader(review))
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Response struct {
			UID     string `json:"uid"`
			Allowed bool   `json:"allowed"`
		} `json:"response"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if out.Response.UID != "u1" || !out.Response.Allowed || caller != webhookID {
		t.Errorf("admission response = %+v, API saw caller %q", out, caller)
	}

	// The metrics port: mutual TLS, and only the listed scraper.
	scraper := source(t, ca, scraperID)
	metricsURL := "https://" + strings.Replace(metricsAddr, "127.0.0.1", "localhost", 1) + "/metrics"
	resp, err = scraper.HTTPClient("localhost", webhookID, 2*time.Second).Get(metricsURL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{
		`drawbridge_webhook_admissions_total{decision="allow",mode="enforce"} 1`,
		`drawbridge_webhook_verdict_requests_total{result="ok"} 1`,
		"drawbridge_svid_expiry_timestamp_seconds ",
	} {
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), want) {
			t.Errorf("metrics as the scraper: %d, missing %q in:\n%s", resp.StatusCode, want, body)
		}
	}
	resp, err = apiIdentity.HTTPClient("localhost", webhookID, 2*time.Second).Get(metricsURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("metrics as an identity not on the list: %d, want 403", resp.StatusCode)
	}
	if _, err := client.Get(metricsURL); err == nil {
		t.Error("the metrics port served a client with no certificate")
	}

	// The API server speaks TLS 1.3; anything older is refused.
	old := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12}}}
	if _, err := old.Get("https://" + addr + "/healthz"); err == nil {
		t.Error("a TLS 1.2 client was served")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not shut down")
	}
}
