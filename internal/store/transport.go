package store

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"
)

// checkTransport refuses a database URL that would reach a database beyond
// this machine without verified TLS and a client certificate. A database
// on loopback or a Unix socket may still use a password over plain TCP (CI's
// throwaway databases, the load test): nothing leaves the machine.
//
// Beyond loopback there are no exceptions, because each is a downgrade:
// sslmode below verify-full lets anyone on the path pose as the server; a
// password is a secret to steal and replay, where a certificate proves a
// key that never leaves the pod.
func checkTransport(cfg pq.Config) error {
	if onThisMachine(cfg) {
		return nil
	}
	if cfg.SSLMode != pq.SSLModeVerifyFull {
		return errors.New("a database beyond loopback needs sslmode=verify-full")
	}
	if cfg.SSLCert == "" || cfg.SSLKey == "" {
		return errors.New("a database beyond loopback needs a client certificate (sslcert and sslkey)")
	}
	if cfg.Password != "" || cfg.Passfile != "" {
		return errors.New("a database beyond loopback is signed in to with the client certificate; remove the password")
	}
	return nil
}

// onThisMachine reports whether every address the URL may connect to is
// loopback or a Unix socket. hostaddr, when given, is where lib/pq connects,
// whatever host says.
func onThisMachine(cfg pq.Config) bool {
	targets := []struct {
		host string
		addr netip.Addr
	}{{cfg.Host, cfg.Hostaddr}}
	for _, m := range cfg.Multi {
		targets = append(targets, struct {
			host string
			addr netip.Addr
		}{m.Host, m.Hostaddr})
	}
	for _, t := range targets {
		if t.addr.IsValid() {
			if !t.addr.IsLoopback() {
				return false
			}
			continue
		}
		if !localHost(t.host) {
			return false
		}
	}
	return true
}

// localHost: lib/pq's default host is localhost; a path, or a name that
// starts with @, is a Unix socket.
func localHost(h string) bool {
	if h == "" || h == "localhost" || strings.HasPrefix(h, "/") || strings.HasPrefix(h, "@") {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

// connMaxAge is how long the pool keeps a connection. Postgres checks a
// client certificate only when a connection opens, so a pooled connection
// would otherwise go on working after its certificate expired (the spike
// saw one still in use five minutes later). spiffe-helper renews the
// certificate at half its lifetime, so a new connection always carries a
// certificate with at least half its lifetime left; closing connections
// after a third of it retires each one well before its certificate expires,
// with a margin for database/sql, which closes an expired connection only
// when it is next returned to the pool or swept. Without a client
// certificate there is nothing to expire, and the cap is the old 30 minutes.
func connMaxAge(cfg pq.Config) (time.Duration, error) {
	const longest = 30 * time.Minute
	if cfg.SSLCert == "" {
		return longest, nil
	}
	data := []byte(cfg.SSLCert)
	if !cfg.SSLInline {
		var err error
		if data, err = os.ReadFile(cfg.SSLCert); err != nil {
			return 0, fmt.Errorf("the database client certificate: %w", err)
		}
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return 0, errors.New("the database client certificate is not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, fmt.Errorf("the database client certificate: %w", err)
	}
	age := cert.NotAfter.Sub(cert.NotBefore) / 3
	if age <= 0 {
		return 0, errors.New("the database client certificate has no lifetime")
	}
	return min(age, longest), nil
}
