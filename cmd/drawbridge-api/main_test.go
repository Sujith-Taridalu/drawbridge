package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls/mtlstest"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

const (
	td    = "test.drawbridge.internal"
	apiID = "spiffe://" + td + "/api"
)

// source writes leaf (trusting ca) to a new directory and loads it.
func source(t *testing.T, leaf mtlstest.Leaf, ca *mtlstest.CA) *mtls.Source {
	t.Helper()
	cert, key, bundle := mtlstest.Write(t, t.TempDir(), leaf, ca)
	s, err := mtls.NewSource(mtls.Files{Cert: cert, Key: key, Bundle: bundle}, td)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// serveOnLoopback starts a server on 127.0.0.1 that answers /healthz with
// status, over mutual TLS as id (or plain HTTP if id is nil), and returns
// its port.
func serveOnLoopback(t *testing.T, id *mtls.Source, status int) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	if id != nil {
		srv.TLS = id.ServerConfig()
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestHealthcheck(t *testing.T) {
	ca := mtlstest.NewCA(t, "test CA")
	id := source(t, ca.Issue(t, apiID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	port := serveOnLoopback(t, id, http.StatusOK)

	// A server bound to every interface is checked on loopback, as is one
	// bound to loopback itself.
	for _, addr := range []string{"0.0.0.0:" + port, ":" + port, "127.0.0.1:" + port} {
		if err := healthcheck(addr, id, time.Second); err != nil {
			t.Errorf("healthcheck(%q) = %v, want nil", addr, err)
		}
	}
}

func TestHealthcheckFromEnv(t *testing.T) {
	ca := mtlstest.NewCA(t, "test CA")
	cert, key, bundle := mtlstest.Write(t, t.TempDir(), ca.Issue(t, apiID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	id, err := mtls.NewSource(mtls.Files{Cert: cert, Key: key, Bundle: bundle}, td)
	if err != nil {
		t.Fatal(err)
	}
	port := serveOnLoopback(t, id, http.StatusOK)
	t.Setenv("DRAWBRIDGE_SVID_CERT", cert)
	t.Setenv("DRAWBRIDGE_SVID_KEY", key)
	t.Setenv("DRAWBRIDGE_SVID_BUNDLE", bundle)
	t.Setenv("DRAWBRIDGE_TRUST_DOMAIN", td)
	t.Setenv("DRAWBRIDGE_ADDR", "0.0.0.0:"+port)
	if err := healthcheckFromEnv(time.Second); err != nil {
		t.Errorf("healthcheckFromEnv = %v, want nil", err)
	}
	t.Setenv("DRAWBRIDGE_TRUST_DOMAIN", "")
	if err := healthcheckFromEnv(time.Second); err == nil {
		t.Error("healthcheckFromEnv without a trust domain = nil error")
	}
}

func TestHealthcheckFails(t *testing.T) {
	ca := mtlstest.NewCA(t, "test CA")
	id := source(t, ca.Issue(t, apiID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	sick := serveOnLoopback(t, id, http.StatusServiceUnavailable)
	plain := serveOnLoopback(t, nil, http.StatusOK)
	// A server with another identity, from the same CA.
	other := serveOnLoopback(t, source(t, ca.Issue(t, "spiffe://"+td+"/impostor",
		mtlstest.Options{DNS: []string{"localhost"}}), ca), http.StatusOK)

	// A port nothing listens on: take one, then release it.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closed, _ := net.SplitHostPort(l.Addr().String())
	l.Close()

	for name, addr := range map[string]string{
		"not 200":        "127.0.0.1:" + sick,
		"plain HTTP":     "127.0.0.1:" + plain,
		"wrong identity": "127.0.0.1:" + other,
		"nothing up":     "127.0.0.1:" + closed,
		"no port":        "127.0.0.1",
		"not an addr":    "nonsense",
	} {
		if err := healthcheck(addr, id, time.Second); err == nil {
			t.Errorf("%s: healthcheck(%q) = nil, want an error", name, addr)
		}
	}

	// Without a DNS name there is nothing to check the server's name by.
	noDNS := source(t, ca.Issue(t, apiID, mtlstest.Options{}), ca)
	if err := healthcheck("127.0.0.1:"+sick, noDNS, time.Second); err == nil || !strings.Contains(err.Error(), "DNS name") {
		t.Errorf("no DNS SAN: err = %v", err)
	}
}

// The server refuses a configuration it cannot trust before touching the
// database.
func TestRunRefusesBadConfiguration(t *testing.T) {
	ca := mtlstest.NewCA(t, "test CA")
	dir := t.TempDir()
	cert, key, bundle := mtlstest.Write(t, dir, ca.Issue(t, apiID, mtlstest.Options{DNS: []string{"localhost"}}), ca)
	good := map[string]string{
		"DRAWBRIDGE_DATABASE_URL": "postgres://unused.invalid/db",
		"DRAWBRIDGE_SVID_CERT":    cert, "DRAWBRIDGE_SVID_KEY": key, "DRAWBRIDGE_SVID_BUNDLE": bundle,
		"DRAWBRIDGE_TRUST_DOMAIN": td,
		"DRAWBRIDGE_IDENTITIES":   filepath.Join("..", "..", "policy", "identities.json"),
		"DRAWBRIDGE_API_TOKEN":    "",
	}
	for name, c := range map[string]struct{ key, value, want string }{
		"a token is set":      {"DRAWBRIDGE_API_TOKEN", strings.Repeat("t", 40), "no longer accepts tokens"},
		"no certificate":      {"DRAWBRIDGE_SVID_CERT", "", "must all be set"},
		"no trust domain":     {"DRAWBRIDGE_TRUST_DOMAIN", "", "DRAWBRIDGE_TRUST_DOMAIN"},
		"other trust domain":  {"DRAWBRIDGE_TRUST_DOMAIN", "other.internal", "not in trust domain"},
		"no identities file":  {"DRAWBRIDGE_IDENTITIES", "", "DRAWBRIDGE_IDENTITIES"},
		"bad identities file": {"DRAWBRIDGE_IDENTITIES", cert, "identities file"},
		"unverified database": {"DRAWBRIDGE_DATABASE_URL", "postgres://drawbridge_api@db.invalid/db?sslmode=require", "verify-full"},
	} {
		for k, v := range good {
			t.Setenv(k, v)
		}
		t.Setenv(c.key, c.value)
		if err := run(slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

// The pool's numbers are read when scraped. sql.Open does not connect, so
// this needs no database.
func TestRegisterProcessMetrics(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://nobody@127.0.0.1:1/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(7)
	ca := mtlstest.NewCA(t, "test CA")
	reg := metrics.NewRegistry()
	registerProcessMetrics(reg, db, source(t, ca.Issue(t, apiID, mtlstest.Options{}), ca))
	var b strings.Builder
	if _, err := reg.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"drawbridge_db_connections_max 7\n", "drawbridge_db_connections_open 0\n", "drawbridge_db_connections_in_use 0\n",
		"# TYPE drawbridge_db_waits_total counter\ndrawbridge_db_waits_total 0\n", "drawbridge_db_wait_seconds_total 0\n",
		"drawbridge_svid_expiry_timestamp_seconds ",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}

// The server waits for migrations it may not run itself, and gives up only
// when it is stopped.
func TestWaitForSchema(t *testing.T) {
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	answers := [][]string{{"005_runtime_role.sql"}, nil, {}}
	errs := []error{nil, errors.New("connection refused"), nil}
	calls := 0
	pending := func(context.Context) ([]string, error) {
		i := calls
		calls++
		return answers[i], errs[i]
	}
	if err := waitForSchema(context.Background(), pending, log, time.Millisecond); err != nil || calls != 3 {
		t.Fatalf("err = %v after %d calls, want nil after 3", err, calls)
	}
	for _, want := range []string{"waiting for migrations", "005_runtime_role.sql", "cannot read the schema version"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	never := func(context.Context) ([]string, error) { return []string{"999_future.sql"}, nil }
	if err := waitForSchema(ctx, never, log, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: err = %v, want context.Canceled", err)
	}
}

// drawbridge-api migrate applies what is pending, says what it applied,
// and on a second run applies nothing.
func TestMigrateAppliesWhatIsPending(t *testing.T) {
	dsn := os.Getenv("DRAWBRIDGE_TEST_DSN")
	if dsn == "" {
		t.Skip("DRAWBRIDGE_TEST_DSN not set")
	}
	ctx := context.Background()
	admin, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("drawbridge_cmd_migrate_%d", time.Now().UnixNano())
	if _, err := admin.DB().ExecContext(ctx, `CREATE DATABASE `+pq.QuoteIdentifier(name)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.DB().ExecContext(context.Background(), `DROP DATABASE `+pq.QuoteIdentifier(name)+` WITH (FORCE)`)
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	fresh, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	// The roles migration 005 grants to; made by a superuser, as everywhere.
	roles, err := os.ReadFile("../../internal/store/roles.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.DB().ExecContext(ctx, string(roles)); err != nil {
		t.Fatal(err)
	}
	all, err := store.Pending(ctx, fresh.DB())
	if err != nil || len(all) == 0 {
		t.Fatalf("Pending = %v, %v", all, err)
	}

	t.Setenv("DRAWBRIDGE_DATABASE_URL", u.String())
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	if err := migrate(log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "schema is current") || !strings.Contains(logs.String(), all[len(all)-1]) {
		t.Errorf("first run logged %q, want every migration named", logs.String())
	}
	if left, err := store.Pending(ctx, fresh.DB()); err != nil || len(left) != 0 {
		t.Fatalf("after migrate: Pending = %v, %v", left, err)
	}
	logs.Reset()
	if err := migrate(log); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), all[0]) {
		t.Errorf("second run logged %q, want nothing applied", logs.String())
	}
}

func TestMigrateRefusesBadConfiguration(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("DRAWBRIDGE_DATABASE_URL", "")
	if err := migrate(quiet); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Errorf("no URL: err = %v", err)
	}
	t.Setenv("DRAWBRIDGE_DATABASE_URL", "postgres://drawbridge:pw@db.invalid/db?sslmode=verify-full&sslcert=/c&sslkey=/k")
	if err := migrate(quiet); err == nil || !strings.Contains(err.Error(), "remove the password") {
		t.Errorf("password: err = %v", err)
	}
}
