package mtls

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls/mtlstest"
)

func TestAllowOnly(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := newClock()
	server, _ := identity(t, c, ca.Issue(t, serverID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	scraperID := "spiffe://" + td + "/prometheus"
	srv := httptest.NewUnstartedServer(server.AllowOnly([]string{scraperID}, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("metrics")) })))
	srv.TLS = server.ServerConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	// No retry: this is about what the server answers.
	plain := func(s *Source) *http.Client {
		return &http.Client{Transport: &http.Transport{DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := tls.Dialer{Config: s.clientConfig("localhost", serverID)}
			return d.DialContext(ctx, network, addr)
		}}}
	}
	status := func(hc *http.Client) int {
		t.Helper()
		resp, err := hc.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	scraper, _ := identity(t, c, ca.Issue(t, scraperID, mtlstest.Options{NotAfter: c.now().Add(10 * time.Minute)}), ca)
	hc := plain(scraper)
	if code := status(hc); code != http.StatusOK {
		t.Errorf("listed scraper: %d, want 200", code)
	}
	other, _ := identity(t, c, ca.Issue(t, clientID, mtlstest.Options{}), ca)
	if code := status(plain(other)); code != http.StatusForbidden {
		t.Errorf("another identity in the trust domain: %d, want 403", code)
	}
	// The same keep-alive connection, after the scraper's certificate expired.
	c.advance(11 * time.Minute)
	if code := status(hc); code != http.StatusUnauthorized {
		t.Errorf("expired certificate on a kept-alive connection: %d, want 401", code)
	}
	// Without TLS at all (a misconfigured listener), nobody is let in.
	rec := httptest.NewRecorder()
	server.AllowOnly([]string{scraperID}, http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no TLS: %d, want 401", rec.Code)
	}
}

func TestParseIDList(t *testing.T) {
	ids, err := ParseIDList(" spiffe://"+td+"/a, spiffe://"+td+"/b ,", td)
	if err != nil || len(ids) != 2 || ids[1] != "spiffe://"+td+"/b" {
		t.Errorf("ParseIDList = %v, %v", ids, err)
	}
	for _, bad := range []string{"", " , ", "spiffe://other.internal/a", "https://" + td + "/a", "spiffe://" + td + "/a,nope"} {
		if _, err := ParseIDList(bad, td); err == nil {
			t.Errorf("ParseIDList(%q) accepted", bad)
		}
	}
}
