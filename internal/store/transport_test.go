package store

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls/mtlstest"
)

func TestCheckTransport(t *testing.T) {
	const certs = "sslcert=/certs/svid.pem&sslkey=/certs/svid_key.pem&sslrootcert=/certs/svid_bundle.pem"
	remote := "postgres://drawbridge_api@drawbridge-db.drawbridge-system.svc:5432/drawbridge?"
	for _, c := range []struct {
		name, dsn, want string // want "" means accepted
	}{
		{"loopback with a password", "postgres://u:pw@127.0.0.1:5432/db?sslmode=disable", ""},
		{"localhost", "postgres://u:pw@localhost/db?sslmode=disable", ""},
		{"IPv6 loopback", "postgres://u:pw@[::1]:5432/db?sslmode=disable", ""},
		{"Unix socket", "host=/var/run/postgresql user=u dbname=db", ""},
		{"no host is localhost", "user=u dbname=db sslmode=disable", ""},
		{"the cluster's URL", remote + "sslmode=verify-full&" + certs, ""},
		{"remote, no TLS", remote + "sslmode=disable&" + certs, "verify-full"},
		{"remote, TLS unverified", remote + "sslmode=require&" + certs, "verify-full"},
		{"remote, CA only", remote + "sslmode=verify-ca&" + certs, "verify-full"},
		{"remote, default sslmode", remote + certs, "verify-full"},
		{"remote, no client certificate", remote + "sslmode=verify-full&sslrootcert=/certs/b.pem", "client certificate"},
		{"remote, certificate but no key", remote + "sslmode=verify-full&sslcert=/certs/svid.pem", "client certificate"},
		{"remote with a password", "postgres://drawbridge_api:pw@db.example/db?sslmode=verify-full&" + certs, "remove the password"},
		{"remote with a passfile", remote + "sslmode=verify-full&passfile=/p&" + certs, "remove the password"},
		{"loopback host, remote hostaddr", "host=localhost hostaddr=10.0.0.5 user=u dbname=db sslmode=disable", "verify-full"},
		{"remote host, loopback hostaddr", "host=db.example hostaddr=127.0.0.1 user=u dbname=db sslmode=disable", ""},
		{"one remote host of two", "postgres://u:pw@127.0.0.1,db.example/db?sslmode=disable", "verify-full"},
		{"private address", "postgres://u:pw@10.1.2.3/db?sslmode=disable", "verify-full"},
	} {
		cfg, err := pq.NewConfig(c.dsn)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		err = checkTransport(cfg)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}

// Open refuses before it connects, and says nothing of the password.
func TestOpenRefusesAnUnverifiedRemoteDatabase(t *testing.T) {
	_, err := Open(context.Background(), "postgres://drawbridge:s3cret-pw@db.example/drawbridge?sslmode=require")
	if err == nil || !strings.Contains(err.Error(), "verify-full") || strings.Contains(err.Error(), "s3cret-pw") {
		t.Fatalf("err = %v", err)
	}
}

func TestConnMaxAgeFollowsTheCertificate(t *testing.T) {
	ca := mtlstest.NewCA(t, "test CA")
	for _, c := range []struct {
		lifetime, want time.Duration
	}{
		{2 * time.Minute, 40 * time.Second}, // the e2e test's SVIDs
		{time.Hour, 20 * time.Minute},       // SPIRE's default here
		{24 * time.Hour, 30 * time.Minute},  // dev-pki: capped
	} {
		now := time.Now()
		dir := t.TempDir()
		cert, key, _ := mtlstest.Write(t, dir, ca.Issue(t, "spiffe://test.internal/db-client",
			mtlstest.Options{NotBefore: now, NotAfter: now.Add(c.lifetime)}), ca)
		cfg, err := pq.NewConfig("postgres://u@127.0.0.1/db?sslcert=" + cert + "&sslkey=" + key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := connMaxAge(cfg)
		if err != nil || got != c.want {
			t.Errorf("lifetime %v: max age = %v (%v), want %v", c.lifetime, got, err, c.want)
		}
	}
	cfg, _ := pq.NewConfig("postgres://u:pw@127.0.0.1/db?sslmode=disable")
	if got, err := connMaxAge(cfg); err != nil || got != 30*time.Minute {
		t.Errorf("no certificate: %v (%v), want 30m", got, err)
	}
	missing := filepath.Join(t.TempDir(), "absent.pem")
	cfg, _ = pq.NewConfig("postgres://u@127.0.0.1/db?sslcert=" + missing + "&sslkey=" + missing)
	if _, err := connMaxAge(cfg); err == nil {
		t.Error("a missing certificate file was accepted")
	}
	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	os.WriteFile(garbage, []byte("not a certificate"), 0o600)
	cfg, _ = pq.NewConfig("postgres://u@127.0.0.1/db?sslcert=" + garbage + "&sslkey=" + garbage)
	if _, err := connMaxAge(cfg); err == nil {
		t.Error("a file that is not a certificate was accepted")
	}
	// PEM that holds no valid certificate, and a certificate valid for no
	// time at all: an age of zero would mean no limit to database/sql.
	notDER := filepath.Join(t.TempDir(), "not-der.pem")
	os.WriteFile(notDER, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")}), 0o600)
	cfg, _ = pq.NewConfig("postgres://u@127.0.0.1/db?sslcert=" + notDER + "&sslkey=" + notDER)
	if _, err := connMaxAge(cfg); err == nil {
		t.Error("a PEM block that is not a certificate was accepted")
	}
	now := time.Now()
	cert, key, _ := mtlstest.Write(t, t.TempDir(), ca.Issue(t, "spiffe://test.internal/db-client",
		mtlstest.Options{NotBefore: now, NotAfter: now}), ca)
	cfg, _ = pq.NewConfig("postgres://u@127.0.0.1/db?sslcert=" + cert + "&sslkey=" + key)
	if got, err := connMaxAge(cfg); err == nil || !strings.Contains(err.Error(), "no lifetime") {
		t.Errorf("no lifetime: max age = %v, err = %v", got, err)
	}
}

// A server that offers less than TLS 1.3 is refused. This one answers
// lib/pq's SSLRequest the way Postgres does ("S", then TLS), but stops at
// TLS 1.2.
func TestOpenRefusesTLSBelow13(t *testing.T) {
	ca := mtlstest.NewCA(t, "test CA")
	leaf := ca.Issue(t, "spiffe://test.internal/db", mtlstest.Options{DNS: []string{"localhost"}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := io.ReadFull(c, make([]byte, 8)); err != nil { // the SSLRequest
			return
		}
		c.Write([]byte("S"))
		tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf.TLS(t)}, MaxVersion: tls.VersionTLS12}).Handshake()
	}()
	_, err = Open(context.Background(), "postgres://u:pw@"+ln.Addr().String()+"/db?sslmode=require&connect_timeout=5")
	if err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("err = %v, want a protocol version error", err)
	}
}

// The pool retires connections at the age it is given (connMaxAge's, in
// Open), so a connection never outlives the certificate it signed in with.
func TestPoolRetiresConnectionsAtMaxAge(t *testing.T) {
	cfg, err := pq.NewConfig(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	p, err := openPool(context.Background(), cfg, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	time.Sleep(2500 * time.Millisecond)
	if err := p.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if closed := p.DB().Stats().MaxLifetimeClosed; closed < 1 {
		t.Errorf("connections closed for age = %d, want at least 1", closed)
	}
}
