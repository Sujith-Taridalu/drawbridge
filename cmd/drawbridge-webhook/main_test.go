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
)

// The webhook refuses to start on a configuration it cannot trust, rather
// than starting in a mode or against an API nobody chose.
func TestRunRefusesBadConfiguration(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	token := strings.Repeat("t", 40)
	cases := map[string]struct {
		mode, url, cert, want string
	}{
		"no mode":         {"", "http://drawbridge-api.drawbridge-system.svc:8080", "", "MODE must be enforce or audit"},
		"unknown mode":    {"warn", "http://drawbridge-api.drawbridge-system.svc:8080", "", "MODE must be enforce or audit"},
		"plain HTTP away": {"enforce", "http://drawbridge.example.com", "", "plain HTTP"},
		"no certificate":  {"audit", "http://drawbridge-api.drawbridge-system.svc:8080", "/nonexistent/tls.crt", "load TLS certificate"},
	}
	for name, c := range cases {
		t.Setenv("DRAWBRIDGE_WEBHOOK_MODE", c.mode)
		t.Setenv("DRAWBRIDGE_API_URL", c.url)
		t.Setenv("DRAWBRIDGE_API_TOKEN", token)
		t.Setenv("DRAWBRIDGE_TLS_CERT", c.cert)
		t.Setenv("DRAWBRIDGE_TLS_KEY", "/nonexistent/tls.key")
		if err := run(context.Background(), log); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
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
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"verdicts": [{"digest": "`+digest+`", "allowed": true, "reasons": []}]}`)
	}))
	defer api.Close()

	dir := t.TempDir()
	pool := selfSigned(t, dir)
	addr := freePort(t)
	t.Setenv("DRAWBRIDGE_WEBHOOK_MODE", "enforce")
	t.Setenv("DRAWBRIDGE_API_URL", api.URL)
	t.Setenv("DRAWBRIDGE_API_TOKEN", strings.Repeat("t", 40))
	t.Setenv("DRAWBRIDGE_WEBHOOK_ADDR", addr)
	t.Setenv("DRAWBRIDGE_TLS_CERT", filepath.Join(dir, "tls.crt"))
	t.Setenv("DRAWBRIDGE_TLS_KEY", filepath.Join(dir, "tls.key"))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, slog.New(slog.NewTextHandler(io.Discard, nil))) }()

	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	var resp *http.Response
	var err error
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
	if out.Response.UID != "u1" || !out.Response.Allowed {
		t.Errorf("admission response = %+v", out)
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
