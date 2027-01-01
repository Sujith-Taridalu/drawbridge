package inventory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls/mtlstest"
)

const (
	trustDomain = "drawbridge.internal"
	apiID       = "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-api"
	reporterID  = "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-inventory"
)

func identity(t *testing.T, ca *mtlstest.CA, id string, o mtlstest.Options) *mtls.Source {
	t.Helper()
	cert, key, bundle := mtlstest.Write(t, t.TempDir(), ca.Issue(t, id, o), ca)
	s, err := mtls.NewSource(mtls.Files{Cert: cert, Key: key, Bundle: bundle}, trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTheClientSendsTheWholeReportAsItself(t *testing.T) {
	ca := mtlstest.NewCA(t, "test CA")
	var caller, method, path string
	var got Report
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, method, path = r.TLS.PeerCertificates[0].URIs[0].String(), r.Method, r.URL.Path
		json.NewDecoder(r.Body).Decode(&got)
		if len(got.Images) == 0 {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error": "forbidden"}`))
			return
		}
		w.Write([]byte(`{"running": 1, "added": 1, "removed": 0}`))
	}))
	srv.TLS = identity(t, ca, apiID, mtlstest.Options{DNS: []string{"localhost"}}).ServerConfig()
	srv.StartTLS()
	defer srv.Close()
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	c, err := NewClient(url, apiID, identity(t, ca, reporterID, mtlstest.Options{}), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rep := Report{Pods: 1, Images: []Image{{Digest: digest("a"), Repositories: []string{}, Namespaces: []string{"shop"}, NamespaceCount: 1, Pods: 1}}}
	ch, err := c.Send(context.Background(), rep)
	if err != nil {
		t.Fatal(err)
	}
	if ch != (Change{Running: 1, Added: 1}) || caller != reporterID || method != "PUT" || path != "/v1/inventory" ||
		got.Images[0].Digest != digest("a") {
		t.Errorf("change %+v; server saw %s %s from %s, %+v", ch, method, path, caller, got)
	}
	if _, err := c.Send(context.Background(), Report{Images: []Image{}}); err == nil || !strings.Contains(err.Error(), "403: forbidden") {
		t.Errorf("a refusal: %v", err)
	}

	// The API must be the API: another identity from the same CA is not.
	impostor := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the report reached a server that is not the API")
	}))
	impostor.TLS = identity(t, ca, "spiffe://drawbridge.internal/ns/e2e/sa/default", mtlstest.Options{DNS: []string{"localhost"}}).ServerConfig()
	impostor.StartTLS()
	defer impostor.Close()
	c2, _ := NewClient(strings.Replace(impostor.URL, "127.0.0.1", "localhost", 1), apiID, identity(t, ca, reporterID, mtlstest.Options{}), time.Second)
	if _, err := c2.Send(context.Background(), rep); err == nil {
		t.Error("an impostor API was believed")
	}
}

func TestNewClientRefusesBadSettings(t *testing.T) {
	id := identity(t, mtlstest.NewCA(t, "test CA"), reporterID, mtlstest.Options{})
	for _, url := range []string{"http://drawbridge-api:8443", "https://", "https://api/v1", "https://api?x=1"} {
		if _, err := NewClient(url, apiID, id, time.Second); err == nil {
			t.Errorf("%s was accepted", url)
		}
	}
	if _, err := NewClient("https://api:8443", "not-an-id", id, time.Second); err == nil {
		t.Error("a bad API ID was accepted")
	}
}
