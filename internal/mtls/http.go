package mtls

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"
)

// StaleHeader and StaleValue mark the 401 a server sends when a
// connection's certificate has expired, or its CA has left the bundle,
// since the handshake. The request was refused before anything ran, so a
// client may send it again on a new connection.
const (
	StaleHeader = "Drawbridge-Auth"
	StaleValue  = "stale-certificate"
)

// IsStale reports whether resp is that refusal.
func IsStale(resp *http.Response) bool {
	return resp.StatusCode == http.StatusUnauthorized && resp.Header.Get(StaleHeader) == StaleValue
}

// HTTPClient returns a client that presents this identity and talks only
// to a server presenting serverID under the DNS name serverName.
//
// Connections are pooled, and a pooled connection keeps the certificate it
// was made with. The API re-checks certificates on every request and
// refuses one that has expired, and for the webhook a refusal is a denial.
// So when the certificate is reloaded, idle connections are closed. (The
// transport also closes connections that become idle after that, until
// the next request starts.) A connection busy across a reload while other
// requests keep coming can still go back to the pool; if it is used after
// its certificate expires, the refusal is retried once on a new connection.
func (s *Source) HTTPClient(serverName, serverID string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := tls.Dialer{Config: s.clientConfig(serverName, serverID)}
			return d.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	s.OnReload(tr.CloseIdleConnections)
	return &http.Client{
		Timeout:   timeout,
		Transport: retryStale{tr},
		// The API never redirects; following one would talk to someone else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// retryStale sends a request again, once, if the server refused it as
// coming over a stale connection. Only that refusal is retried: it happens
// before any handler runs, so a retry cannot do anything twice.
type retryStale struct{ next *http.Transport }

func (t retryStale) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil || !IsStale(resp) {
		return resp, err
	}
	if req.Body != nil && req.GetBody == nil {
		return resp, nil // the body cannot be sent twice
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	// The server closed that connection; closing the idle ones too means
	// the retry goes out on a connection made with the current certificate.
	t.next.CloseIdleConnections()
	retry := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		retry.Body = body
	}
	return t.next.RoundTrip(retry)
}
