package main

import (
	"io"
	"log/slog"
	"strings"
	"testing"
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
		if err := run(log); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}
