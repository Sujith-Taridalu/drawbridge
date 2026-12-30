// Package mtls gives Drawbridge's services and clients their identities and
// the mutually authenticated TLS between them.
//
// An identity is a SPIFFE ID, spiffe://trust-domain/path, carried as the
// only URI SAN of an X.509 certificate (an X.509-SVID). In the cluster SPIRE
// issues them and spiffe-helper writes them to files; elsewhere
// scripts/dev-pki.sh makes throwaway ones. Either way this package reads
// three files: the certificate, its key and the trust bundle.
package mtls

import (
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The SPIFFE spec's character sets. IDs are compared as exact strings, so
// anything that could spell one name two ways (upper case, percent
// encoding, "..", a port) is refused rather than normalized.
var (
	trustDomainChars = regexp.MustCompile(`^[a-z0-9._-]{1,255}$`)
	segmentChars     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// maxIDLength is the SPIFFE spec's limit.
const maxIDLength = 2048

// CheckTrustDomain reports whether td is a valid trust domain name.
func CheckTrustDomain(td string) error {
	if !trustDomainChars.MatchString(td) {
		return fmt.Errorf("%q is not a valid trust domain (lower-case letters, digits, dots, dashes, underscores)", td)
	}
	return nil
}

// ParseID checks that id is a well-formed SPIFFE ID naming a workload and
// returns its trust domain.
func ParseID(id string) (trustDomain string, err error) {
	if len(id) > maxIDLength {
		return "", errors.New("SPIFFE ID is too long")
	}
	rest, ok := strings.CutPrefix(id, "spiffe://")
	if !ok {
		return "", fmt.Errorf("%q is not a spiffe:// ID", id)
	}
	td, path, _ := strings.Cut(rest, "/")
	if err := CheckTrustDomain(td); err != nil {
		return "", fmt.Errorf("%q: %w", id, err)
	}
	if path == "" {
		return "", fmt.Errorf("%q names a trust domain, not a workload", id)
	}
	for _, seg := range strings.Split(path, "/") {
		if !segmentChars.MatchString(seg) || seg == "." || seg == ".." {
			return "", fmt.Errorf("%q has an invalid path segment %q", id, seg)
		}
	}
	return td, nil
}

// IDFromCert returns the SPIFFE ID in c. An X.509-SVID has exactly one URI
// SAN; a certificate with two could claim two identities, so it has none.
func IDFromCert(c *x509.Certificate, trustDomain string) (string, error) {
	if len(c.URIs) != 1 {
		return "", fmt.Errorf("certificate has %d URI SANs; an X.509-SVID has exactly one", len(c.URIs))
	}
	id := c.URIs[0].String()
	td, err := ParseID(id)
	if err != nil {
		return "", err
	}
	if td != trustDomain {
		return "", fmt.Errorf("%s is not in trust domain %s", id, trustDomain)
	}
	return id, nil
}
