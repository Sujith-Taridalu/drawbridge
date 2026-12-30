package mtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Files names the three files that make up an identity.
type Files struct {
	Cert   string // the certificate, then any intermediates (PEM)
	Key    string // its private key (PEM)
	Bundle string // the trust domain's CA certificates (PEM)
}

// FilesFromEnv reads DRAWBRIDGE_SVID_CERT, DRAWBRIDGE_SVID_KEY and
// DRAWBRIDGE_SVID_BUNDLE. All three are required: there is no identity to
// fall back to.
func FilesFromEnv() (Files, error) {
	f := Files{
		Cert:   os.Getenv("DRAWBRIDGE_SVID_CERT"),
		Key:    os.Getenv("DRAWBRIDGE_SVID_KEY"),
		Bundle: os.Getenv("DRAWBRIDGE_SVID_BUNDLE"),
	}
	if f.Cert == "" || f.Key == "" || f.Bundle == "" {
		return f, errors.New("DRAWBRIDGE_SVID_CERT, DRAWBRIDGE_SVID_KEY and DRAWBRIDGE_SVID_BUNDLE must all be set")
	}
	return f, nil
}

// material is one loaded identity. It is replaced whole, never changed.
type material struct {
	cert  tls.Certificate // Leaf is set
	id    string
	roots *x509.CertPool
	stamp string // what the files looked like when they were read
}

// Source holds this process's identity and trust bundle and reloads them
// when the files change. Handshakes always use the latest good pair.
type Source struct {
	files       Files
	trustDomain string
	now         func() time.Time
	cur         atomic.Pointer[material]

	mu       sync.Mutex
	onReload []func()
}

// NewSource loads the identity, which must be in trustDomain. It fails if
// the files are missing, do not match, are expired or do not chain to the
// bundle: a service that cannot prove who it is should not start.
func NewSource(files Files, trustDomain string) (*Source, error) {
	return newSource(files, trustDomain, time.Now)
}

func newSource(files Files, trustDomain string, now func() time.Time) (*Source, error) {
	if err := CheckTrustDomain(trustDomain); err != nil {
		return nil, err
	}
	s := &Source{files: files, trustDomain: trustDomain, now: now}
	if _, err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// ID is this process's SPIFFE ID.
func (s *Source) ID() string { return s.cur.Load().id }

// Certificate is the certificate currently in use.
func (s *Source) Certificate() *x509.Certificate { return s.cur.Load().cert.Leaf }

// TrustDomain is the trust domain this source accepts peers from.
func (s *Source) TrustDomain() string { return s.trustDomain }

// OnReload registers f to run after each successful reload.
func (s *Source) OnReload(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onReload = append(s.onReload, f)
}

// stamp summarizes the files' sizes and modification times. A change in
// either means "read them again"; reading costs little, so an occasional
// needless reload is fine.
func (s *Source) stamp() (string, error) {
	var out string
	for _, name := range []string{s.files.Cert, s.files.Key, s.files.Bundle} {
		st, err := os.Stat(name)
		if err != nil {
			return "", err
		}
		out += fmt.Sprintf("%d/%d;", st.Size(), st.ModTime().UnixNano())
	}
	return out, nil
}

// Reload rereads the files if they changed and reports whether it swapped
// in a new identity. A set that does not load (spiffe-helper part way
// through writing it, say) is an error, and the previous identity stays in
// use until the next attempt.
func (s *Source) Reload() (bool, error) {
	st, err := s.stamp()
	if err != nil {
		return false, err
	}
	if m := s.cur.Load(); m != nil && m.stamp == st {
		return false, nil
	}
	m, err := s.load()
	if err != nil {
		return false, err
	}
	m.stamp = st
	s.cur.Store(m)
	s.mu.Lock()
	callbacks := slices.Clone(s.onReload)
	s.mu.Unlock()
	for _, f := range callbacks {
		f()
	}
	return true, nil
}

func (s *Source) load() (*material, error) {
	// LoadX509KeyPair also checks that the key belongs to the certificate.
	cert, err := tls.LoadX509KeyPair(s.files.Cert, s.files.Key)
	if err != nil {
		return nil, fmt.Errorf("load certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	cert.Leaf = leaf
	id, err := IDFromCert(leaf, s.trustDomain)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(s.files.Bundle)
	if err != nil {
		return nil, fmt.Errorf("read trust bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("trust bundle holds no certificates")
	}
	// The certificate must chain to the bundle it came with. This catches a
	// new certificate read together with an old bundle, and expiry.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates(cert.Certificate[1:]),
		CurrentTime:   s.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("own certificate does not verify against the bundle: %w", err)
	}
	return &material{cert: cert, id: id, roots: roots}, nil
}

func intermediates(ders [][]byte) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, der := range ders {
		if c, err := x509.ParseCertificate(der); err == nil {
			pool.AddCert(c)
		}
	}
	return pool
}

// Watch reloads every interval until ctx ends. SPIRE renews a certificate
// at half its lifetime, so checking every few seconds is ample. Failures
// are logged and the current identity stays in use.
func (s *Source) Watch(ctx context.Context, every time.Duration, log *slog.Logger) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			changed, err := s.Reload()
			switch {
			case err != nil:
				log.Warn("identity reload failed; keeping the current certificate", "error", err)
			case changed:
				c := s.Certificate()
				log.Info("identity reloaded", "id", s.ID(), "serial", c.SerialNumber.Text(16), "not_after", c.NotAfter)
			}
		}
	}()
}

// VerifyPeer checks a client's certificate chain against the current
// bundle, at the current time, and returns its SPIFFE ID. It repeats what
// the handshake checked, so that a long-lived connection cannot outlive its
// certificate or a CA that has since left the bundle.
func (s *Source) VerifyPeer(chain []*x509.Certificate) (string, error) {
	if len(chain) == 0 {
		return "", errors.New("no client certificate")
	}
	pool := x509.NewCertPool()
	for _, c := range chain[1:] {
		pool.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         s.cur.Load().roots,
		Intermediates: pool,
		CurrentTime:   s.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", err
	}
	return IDFromCert(chain[0], s.trustDomain)
}

// ServerConfig is the TLS configuration for a server that accepts only
// callers with an identity in the trust domain.
//
// Session tickets are off, so every connection gets a full handshake and a
// full certificate check. Go does re-check a resumed session's certificate
// (tested in source_test.go), but resumption saves little when clients keep
// connections open, and without it nothing depends on that.
func (s *Source) ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		// Called for every handshake, so each one sees the current
		// certificate and bundle without a restart.
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			m := s.cur.Load()
			return &tls.Config{
				MinVersion:             tls.VersionTLS13,
				SessionTicketsDisabled: true,
				Time:                   s.now,
				Certificates:           []tls.Certificate{m.cert},
				ClientAuth:             tls.RequireAndVerifyClientCert,
				ClientCAs:              m.roots,
				NextProtos:             []string{"http/1.1"},
				// The chain is verified by the standard library before
				// this runs; this adds the SPIFFE rules.
				VerifyConnection: func(cs tls.ConnectionState) error {
					_, err := IDFromCert(cs.PeerCertificates[0], s.trustDomain)
					return err
				},
			}, nil
		},
	}
}

// clientConfig is the TLS configuration for one connection to a server
// that must present serverID. It is built per connection, so a new
// connection always uses the current certificate and bundle. The server's
// DNS name is checked as usual, and its SPIFFE ID as well.
func (s *Source) clientConfig(serverName, serverID string) *tls.Config {
	m := s.cur.Load()
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ServerName:   serverName,
		RootCAs:      m.roots,
		Certificates: []tls.Certificate{m.cert},
		Time:         s.now,
		VerifyConnection: func(cs tls.ConnectionState) error {
			id, err := IDFromCert(cs.PeerCertificates[0], s.trustDomain)
			if err != nil {
				return err
			}
			if id != serverID {
				return fmt.Errorf("server is %s, want %s", id, serverID)
			}
			return nil
		},
	}
}
