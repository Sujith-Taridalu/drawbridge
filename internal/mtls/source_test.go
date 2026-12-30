package mtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls/mtlstest"
)

const (
	td       = "test.drawbridge.internal"
	serverID = "spiffe://" + td + "/api"
	clientID = "spiffe://" + td + "/client"
)

// clock is a settable time shared by a test's sources.
type clock struct{ at atomic.Int64 }

func newClock() *clock                   { c := &clock{}; c.at.Store(time.Now().UnixNano()); return c }
func (c *clock) now() time.Time          { return time.Unix(0, c.at.Load()) }
func (c *clock) advance(d time.Duration) { c.at.Add(int64(d)) }

// identity writes leaf and bundle into a new directory and loads them.
func identity(t *testing.T, c *clock, leaf mtlstest.Leaf, cas ...*mtlstest.CA) (*Source, string) {
	t.Helper()
	dir := t.TempDir()
	cert, key, bundle := mtlstest.Write(t, dir, leaf, cas...)
	s, err := newSource(Files{Cert: cert, Key: key, Bundle: bundle}, td, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func rotate(t *testing.T, s *Source, dir string, leaf mtlstest.Leaf, cas ...*mtlstest.CA) {
	t.Helper()
	mtlstest.Write(t, dir, leaf, cas...)
	changed, err := s.Reload()
	if err != nil || !changed {
		t.Fatalf("Reload() = %v, %v; want true, nil", changed, err)
	}
}

func TestParseID(t *testing.T) {
	good := []string{"spiffe://td/a", "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-webhook", "spiffe://a-b_c.d/x.y_z-1/2"}
	for _, id := range good {
		if _, err := ParseID(id); err != nil {
			t.Errorf("ParseID(%q) = %v, want nil", id, err)
		}
	}
	bad := []string{
		"", "https://td/a", "spiffe://", "spiffe://td", "spiffe://td/", "spiffe://TD/a", "spiffe://td:443/a",
		"spiffe://u@td/a", "spiffe://td/a/", "spiffe://td//a", "spiffe://td/a/../b", "spiffe://td/./a",
		"spiffe://td/a?b=c", "spiffe://td/a#b", "spiffe://td/a%2Fb", "spiffe://td/a b", "SPIFFE://td/a",
		"spiffe://td/" + strings.Repeat("a", 2048),
	}
	for _, id := range bad {
		if _, err := ParseID(id); err == nil {
			t.Errorf("ParseID(%q) = nil, want an error", id)
		}
	}
}

func TestIDFromCertNeedsExactlyOneSPIFFEURI(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	for name, leaf := range map[string]mtlstest.Leaf{
		"no URI SAN":         ca.Issue(t, "", mtlstest.Options{}),
		"two URI SANs":       ca.Issue(t, clientID, mtlstest.Options{ExtraURIs: []string{serverID}}),
		"other trust domain": ca.Issue(t, "spiffe://other.internal/client", mtlstest.Options{}),
		"not a SPIFFE ID":    ca.Issue(t, "https://"+td+"/client", mtlstest.Options{}),
	} {
		if id, err := IDFromCert(leaf.Cert, td); err == nil {
			t.Errorf("%s: IDFromCert = %q, want an error", name, id)
		}
	}
	if id, err := IDFromCert(ca.Issue(t, clientID, mtlstest.Options{}).Cert, td); err != nil || id != clientID {
		t.Errorf("IDFromCert = %q, %v; want %q", id, err, clientID)
	}
}

func TestNewSourceRefusesABadIdentity(t *testing.T) {
	ca, other := mtlstest.NewCA(t, "ca"), mtlstest.NewCA(t, "other")
	c := newClock()
	for name, tc := range map[string]struct {
		leaf mtlstest.Leaf
		ca   *mtlstest.CA
	}{
		"expired":             {ca.Issue(t, clientID, mtlstest.Options{NotAfter: time.Now().Add(-time.Second)}), ca},
		"not from the bundle": {ca.Issue(t, clientID, mtlstest.Options{}), other},
		"other trust domain":  {ca.Issue(t, "spiffe://other.internal/x", mtlstest.Options{}), ca},
	} {
		dir := t.TempDir()
		cert, key, bundle := mtlstest.Write(t, dir, tc.leaf, tc.ca)
		if _, err := newSource(Files{cert, key, bundle}, td, c.now); err == nil {
			t.Errorf("%s: newSource = nil error", name)
		}
	}
}

func TestAFailedReloadKeepsTheCurrentIdentity(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	first := ca.Issue(t, clientID, mtlstest.Options{})
	s, dir := identity(t, newClock(), first, ca)
	// A key that is not the certificate's, as if read half way through a
	// rotation.
	other := ca.Issue(t, clientID, mtlstest.Options{})
	mtlstest.Write(t, dir, mtlstest.Leaf{CertPEM: other.CertPEM, KeyPEM: first.KeyPEM}, ca)
	if _, err := s.Reload(); err == nil {
		t.Fatal("Reload with a mismatched key = nil error")
	}
	if got := s.Certificate().SerialNumber; got.Cmp(first.Cert.SerialNumber) != 0 {
		t.Errorf("serial after failed reload = %x, want %x", got, first.Cert.SerialNumber)
	}
}

// server runs an HTTPS server with s's identity. Its handler re-checks the
// caller on every request, as the API does, and answers with the serial of
// the certificate the connection was made with.
type server struct {
	*httptest.Server
	conns atomic.Int32
	stale atomic.Int32
	hold  chan struct{} // if set, /slow waits for it
}

func serve(t *testing.T, s *Source) *server {
	t.Helper()
	srv := &server{}
	srv.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.VerifyPeer(r.TLS.PeerCertificates); err != nil {
			srv.stale.Add(1)
			w.Header().Set("Connection", "close")
			w.Header().Set(StaleHeader, StaleValue)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/slow" && srv.hold != nil {
			<-srv.hold
		}
		io.Copy(io.Discard, r.Body)
		fmt.Fprintf(w, "%x", r.TLS.PeerCertificates[0].SerialNumber)
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			srv.conns.Add(1)
		}
	}
	srv.TLS = s.ServerConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Post(url, "text/plain", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestMutualTLS(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	api, _ := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	srv := serve(t, api)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	client, _ := identity(t, c, ca.Issue(t, clientID, mtlstest.Options{}), ca)
	if code, _ := get(t, client.HTTPClient("localhost", serverID, 5*time.Second), url); code != 200 {
		t.Errorf("status = %d, want 200", code)
	}

	// A client that expects someone else refuses this server.
	if _, err := client.HTTPClient("localhost", "spiffe://"+td+"/impostor", 5*time.Second).Get(url); err == nil ||
		!strings.Contains(err.Error(), "want spiffe://"+td+"/impostor") {
		t.Errorf("wrong server ID: err = %v", err)
	}

	// No certificate, or one from another CA, fails the handshake.
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: api.cur.Load().roots}}}
	if _, err := plain.Get(url); err == nil {
		t.Error("a client with no certificate got through")
	}
	other := mtlstest.NewCA(t, "other")
	stranger, _ := identity(t, c, other.Issue(t, clientID, mtlstest.Options{}), other, ca)
	if _, err := stranger.HTTPClient("localhost", serverID, 5*time.Second).Get(url); err == nil {
		t.Error("a client from another CA got through")
	}
}

func TestRotationIsPickedUpWithoutRestart(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	api, apiDir := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	srv := serve(t, api)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	first := ca.Issue(t, clientID, mtlstest.Options{})
	client, clientDir := identity(t, c, first, ca)
	hc := client.HTTPClient("localhost", serverID, 5*time.Second)

	if _, got := get(t, hc, url); got != first.Cert.SerialNumber.Text(16) {
		t.Fatalf("server saw serial %s, want %x", got, first.Cert.SerialNumber)
	}
	second := ca.Issue(t, clientID, mtlstest.Options{})
	rotate(t, client, clientDir, second, ca)
	if _, got := get(t, hc, url); got != second.Cert.SerialNumber.Text(16) {
		t.Errorf("after the client's rotation the server saw %s, want %x", got, second.Cert.SerialNumber)
	}

	newServer := ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}})
	rotate(t, api, apiDir, newServer, ca)
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), client.clientConfig("localhost", serverID))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().PeerCertificates[0].SerialNumber; got.Cmp(newServer.Cert.SerialNumber) != 0 {
		t.Errorf("server presented %x after its rotation, want %x", got, newServer.Cert.SerialNumber)
	}
}

// dialTwice connects, does one round trip (TLS 1.3 tickets arrive after the
// handshake), then connects again with the same session cache.
func dialTwice(t *testing.T, addr string, cfg *tls.Config, between func()) (resumed bool, err error) {
	t.Helper()
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	round := func() (bool, error) {
		conn, err := tls.Dial("tcp", addr, cfg)
		if err != nil {
			return false, err
		}
		defer conn.Close()
		fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		_, err = io.ReadAll(conn)
		return conn.ConnectionState().DidResume, err
	}
	if _, err := round(); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	between()
	return round()
}

func TestNoSessionResumption(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	api, apiDir := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	srv := serve(t, api)
	addr := srv.Listener.Addr().String()

	t.Run("a second connection is a full handshake", func(t *testing.T) {
		client, _ := identity(t, c, ca.Issue(t, clientID, mtlstest.Options{}), ca)
		resumed, err := dialTwice(t, addr, client.clientConfig("localhost", serverID), func() {})
		if err != nil || resumed {
			t.Errorf("second connection: resumed=%v err=%v; want a full handshake", resumed, err)
		}
	})
	t.Run("an expired client certificate is refused on reconnect", func(t *testing.T) {
		client, _ := identity(t, c, ca.Issue(t, clientID, mtlstest.Options{NotAfter: c.now().Add(10 * time.Minute)}), ca)
		cfg := client.clientConfig("localhost", serverID)
		_, err := dialTwice(t, addr, cfg, func() { c.advance(11 * time.Minute) })
		if err == nil {
			t.Error("reconnecting with an expired certificate succeeded")
		}
		c.advance(-11 * time.Minute)
	})
	t.Run("a certificate from a CA removed from the bundle is refused on reconnect", func(t *testing.T) {
		old := mtlstest.NewCA(t, "old")
		client, _ := identity(t, c, old.Issue(t, clientID, mtlstest.Options{}), old, ca)
		rotate(t, api, apiDir, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca, old)
		_, err := dialTwice(t, addr, client.clientConfig("localhost", serverID), func() {
			rotate(t, api, apiDir, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
		})
		if err == nil {
			t.Error("reconnecting with a certificate from a removed CA succeeded")
		}
	})
}

// A keep-alive connection is authenticated once, at its handshake. The
// per-request check is what stops it outliving its certificate.
func TestKeepAliveConnectionIsRecheckedPerRequest(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	api, _ := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	srv := serve(t, api)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	client, _ := identity(t, c, ca.Issue(t, clientID, mtlstest.Options{NotAfter: c.now().Add(10 * time.Minute)}), ca)
	tr := &http.Transport{DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := tls.Dialer{Config: client.clientConfig("localhost", serverID)}
		return d.DialContext(ctx, network, addr)
	}}
	hc := &http.Client{Transport: tr} // no retry: this test is about the server

	if code, _ := get(t, hc, url); code != 200 {
		t.Fatalf("first request: %d", code)
	}
	c.advance(11 * time.Minute)
	if code, _ := get(t, hc, url); code != http.StatusUnauthorized {
		t.Errorf("request on the same connection after the certificate expired: %d, want 401", code)
	}
	if n := srv.conns.Load(); n != 1 {
		t.Errorf("connections = %d, want both requests on one", n)
	}
}

func TestClientRetriesAStaleConnectionOnce(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	api, _ := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	srv := serve(t, api)
	srv.hold = make(chan struct{})
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	first := ca.Issue(t, clientID, mtlstest.Options{NotAfter: c.now().Add(10 * time.Minute)})
	client, dir := identity(t, c, first, ca)
	hc := client.HTTPClient("localhost", serverID, 5*time.Second)

	// The certificate is rotated while a request is in flight, and another
	// request goes out before it finishes, as on a busy webhook. The
	// transport then returns the first connection to the pool, still
	// carrying the old certificate.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); get(t, hc, url+"/slow") }()
	for srv.conns.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	second := ca.Issue(t, clientID, mtlstest.Options{NotAfter: c.now().Add(time.Hour)})
	rotate(t, client, dir, second, ca)
	if _, got := get(t, hc, url); got != second.Cert.SerialNumber.Text(16) {
		t.Fatalf("request during the slow one used serial %s, want the new %x", got, second.Cert.SerialNumber)
	}
	close(srv.hold)
	wg.Wait()

	c.advance(11 * time.Minute) // the old certificate has expired
	code, got := get(t, hc, url)
	if code != 200 || got != second.Cert.SerialNumber.Text(16) {
		t.Errorf("after retry: %d %s, want 200 with serial %x", code, got, second.Cert.SerialNumber)
	}
	if s := srv.stale.Load(); s != 1 {
		t.Errorf("stale refusals = %d, want 1: the old connection was reused once, then replaced", s)
	}
}

func TestClientDoesNotRetryOtherRefusals(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	client, _ := identity(t, c, ca.Issue(t, clientID, mtlstest.Options{}), ca)
	var calls atomic.Int32
	for name, h := range map[string]http.HandlerFunc{
		"401 without the marker": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) },
		"403 with the marker": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(StaleHeader, StaleValue)
			w.WriteHeader(403)
		},
	} {
		calls.Store(0)
		api, _ := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); h(w, r) }))
		srv.TLS = api.ServerConfig()
		srv.StartTLS()
		url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
		get(t, client.HTTPClient("localhost", serverID, 5*time.Second), url)
		srv.Close()
		if n := calls.Load(); n != 1 {
			t.Errorf("%s: %d requests, want 1 (no retry)", name, n)
		}
	}
}

func TestFilesFromEnv(t *testing.T) {
	vars := []string{"DRAWBRIDGE_SVID_CERT", "DRAWBRIDGE_SVID_KEY", "DRAWBRIDGE_SVID_BUNDLE"}
	for _, v := range vars {
		t.Setenv(v, "/run/"+v)
	}
	f, err := FilesFromEnv()
	if err != nil || f != (Files{"/run/DRAWBRIDGE_SVID_CERT", "/run/DRAWBRIDGE_SVID_KEY", "/run/DRAWBRIDGE_SVID_BUNDLE"}) {
		t.Fatalf("FilesFromEnv() = %+v, %v", f, err)
	}
	// There is no identity to fall back to, so each one is required.
	for _, missing := range vars {
		t.Run(missing, func(t *testing.T) {
			t.Setenv(missing, "")
			if _, err := FilesFromEnv(); err == nil {
				t.Error("FilesFromEnv() = nil error")
			}
		})
	}
}

func TestNewSource(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	cert, key, bundle := mtlstest.Write(t, t.TempDir(), ca.Issue(t, clientID, mtlstest.Options{}), ca)
	files := Files{Cert: cert, Key: key, Bundle: bundle}
	s, err := NewSource(files, td)
	if err != nil {
		t.Fatal(err)
	}
	if s.ID() != clientID || s.TrustDomain() != td {
		t.Errorf("ID, TrustDomain = %q, %q; want %q, %q", s.ID(), s.TrustDomain(), clientID, td)
	}
	if _, err := NewSource(files, "Test.Drawbridge.Internal"); err == nil {
		t.Error("NewSource accepted a malformed trust domain")
	}
}

func TestACertificateFileMayCarryItsChain(t *testing.T) {
	// SPIRE writes the SVID followed by any intermediates. Certificates
	// after the first are offered as intermediates, never trusted as roots.
	ca, other := mtlstest.NewCA(t, "ca"), mtlstest.NewCA(t, "other")
	leaf := ca.Issue(t, clientID, mtlstest.Options{})
	leaf.CertPEM = append(append([]byte{}, leaf.CertPEM...), ca.PEM()...)
	if s, _ := identity(t, newClock(), leaf, ca); s.ID() != clientID {
		t.Errorf("ID = %q, want %q", s.ID(), clientID)
	}
	cert, key, bundle := mtlstest.Write(t, t.TempDir(), leaf, other)
	if _, err := newSource(Files{cert, key, bundle}, td, time.Now); err == nil {
		t.Error("a CA inside the certificate file was trusted")
	}
}

func TestVerifyPeer(t *testing.T) {
	ca, other := mtlstest.NewCA(t, "ca"), mtlstest.NewCA(t, "other")
	api, _ := identity(t, newClock(), ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	if _, err := api.VerifyPeer(nil); err == nil {
		t.Error("VerifyPeer(nil) = nil error")
	}
	client := ca.Issue(t, clientID, mtlstest.Options{})
	if id, err := api.VerifyPeer([]*x509.Certificate{client.Cert, ca.Cert}); err != nil || id != clientID {
		t.Errorf("VerifyPeer(client) = %q, %v", id, err)
	}
	// A peer cannot make its own CA trusted by sending it along.
	stranger := other.Issue(t, clientID, mtlstest.Options{})
	if _, err := api.VerifyPeer([]*x509.Certificate{stranger.Cert, other.Cert}); err == nil {
		t.Error("VerifyPeer trusted a CA the peer sent")
	}
}

// syncBuffer is a log destination shared by Watch's goroutine and the test.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// eventually waits up to two seconds for ok.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestWatch(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	first := ca.Issue(t, clientID, mtlstest.Options{})
	s, dir := identity(t, newClock(), first, ca)
	var logs syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Watch(ctx, 5*time.Millisecond, slog.New(slog.NewTextHandler(&logs, nil)))
	serial := func() string { return s.Certificate().SerialNumber.Text(16) }

	second := ca.Issue(t, clientID, mtlstest.Options{})
	mtlstest.Write(t, dir, second, ca)
	eventually(t, "the renewed certificate", func() bool { return serial() == second.Cert.SerialNumber.Text(16) })
	eventually(t, "the reload to be logged", func() bool { return strings.Contains(logs.String(), "identity reloaded") })

	// A pair that does not match is logged, and the last good one stays.
	mark := len(logs.String())
	third := ca.Issue(t, clientID, mtlstest.Options{})
	mtlstest.Write(t, dir, mtlstest.Leaf{CertPEM: third.CertPEM, KeyPEM: first.KeyPEM}, ca)
	eventually(t, "the failure to be logged", func() bool {
		return strings.Contains(logs.String()[mark:], "identity reload failed")
	})
	if serial() != second.Cert.SerialNumber.Text(16) {
		t.Errorf("serial = %s after a failed reload, want %x", serial(), second.Cert.SerialNumber)
	}

	// Once the context ends, nothing is reloaded.
	cancel()
	time.Sleep(20 * time.Millisecond) // let a tick in progress finish
	mtlstest.Write(t, dir, ca.Issue(t, clientID, mtlstest.Options{}), ca)
	time.Sleep(50 * time.Millisecond)
	if serial() != second.Cert.SerialNumber.Text(16) {
		t.Error("Watch reloaded after its context ended")
	}
}

// alwaysStale answers every request as a stale-certificate refusal and
// counts them.
func alwaysStale(t *testing.T, api *Source) (url string, calls *atomic.Int32) {
	t.Helper()
	calls = &atomic.Int32{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.Copy(io.Discard, r.Body)
		w.Header().Set(StaleHeader, StaleValue)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	srv.TLS = api.ServerConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), calls
}

func TestClientRetriesAtMostOnce(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	api, _ := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	client, _ := identity(t, c, ca.Issue(t, clientID, mtlstest.Options{}), ca)
	hc := client.HTTPClient("localhost", serverID, 5*time.Second)

	url, calls := alwaysStale(t, api)
	if code, _ := get(t, hc, url); code != http.StatusUnauthorized || calls.Load() != 2 {
		t.Errorf("replayable body: %d after %d requests, want 401 after 2", code, calls.Load())
	}

	// A body that cannot be read twice is not sent twice.
	url, calls = alwaysStale(t, api)
	req, err := http.NewRequest("POST", url, io.NopCloser(strings.NewReader("body")))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || calls.Load() != 1 {
		t.Errorf("one-shot body: %d after %d requests, want 401 after 1", resp.StatusCode, calls.Load())
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	api, _ := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	client, _ := identity(t, c, ca.Issue(t, clientID, mtlstest.Options{}), ca)
	srv := httptest.NewUnstartedServer(http.RedirectHandler("https://elsewhere.invalid/", http.StatusFound))
	srv.TLS = api.ServerConfig()
	srv.StartTLS()
	defer srv.Close()
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	if code, _ := get(t, client.HTTPClient("localhost", serverID, 5*time.Second), url); code != http.StatusFound {
		t.Errorf("status = %d, want the 302 itself", code)
	}
}
