package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// serveOnLoopback starts a server on 127.0.0.1 that answers /healthz with
// the given status, and returns its port.
func serveOnLoopback(t *testing.T, status int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestHealthcheck(t *testing.T) {
	port := serveOnLoopback(t, http.StatusOK)

	// A server bound to every interface is checked on loopback, as is one
	// bound to loopback itself.
	for _, addr := range []string{"0.0.0.0:" + port, ":" + port, "127.0.0.1:" + port} {
		if err := healthcheck(addr, time.Second); err != nil {
			t.Errorf("healthcheck(%q) = %v, want nil", addr, err)
		}
	}
}

func TestHealthcheckFails(t *testing.T) {
	sick := serveOnLoopback(t, http.StatusServiceUnavailable)

	// A port nothing listens on: take one, then release it.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closed, _ := net.SplitHostPort(l.Addr().String())
	l.Close()

	for name, addr := range map[string]string{
		"not 200":     "127.0.0.1:" + sick,
		"nothing up":  "127.0.0.1:" + closed,
		"no port":     "127.0.0.1",
		"not an addr": "nonsense",
	} {
		if err := healthcheck(addr, time.Second); err == nil {
			t.Errorf("%s: healthcheck(%q) = nil, want an error", name, addr)
		}
	}
}
