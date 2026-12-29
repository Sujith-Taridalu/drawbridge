package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// APIClient asks the Drawbridge API for verdicts.
type APIClient struct {
	base  string
	token string
	http  *http.Client
}

// maxVerdictResponse bounds what the webhook reads from the API.
const maxVerdictResponse = 4 << 20

// NewAPIClient checks the URL and token before anything is sent.
//
// Plain HTTP sends the bearer token in clear text. The CLI allows it only
// to loopback. The webhook also allows a cluster-internal Service name
// (*.svc or *.svc.cluster.local): the API has no TLS until phase 4, and
// that traffic stays on the cluster network, where a NetworkPolicy limits
// who can reach the API. Any other host needs https.
func NewAPIClient(base, token string, timeout time.Duration) (*APIClient, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("not an http(s) URL: %q", base)
	}
	if u.Scheme == "http" && !plainHTTPAllowed(u.Hostname()) {
		return nil, fmt.Errorf("refusing to send the API token to %s over plain HTTP; use https or a cluster Service name", u.Hostname())
	}
	if len(token) < 32 {
		return nil, errors.New("the API token must be at least 32 characters")
	}
	return &APIClient{
		base:  strings.TrimRight(base, "/"),
		token: token,
		http: &http.Client{
			Timeout: timeout,
			// The API never redirects; following one would send the
			// token wherever it pointed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func plainHTTPAllowed(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")
}

// Verdicts implements Verdicts with POST /v1/verdicts.
func (c *APIClient) Verdicts(ctx context.Context, digests []string) (map[string]Verdict, error) {
	body, err := json.Marshal(map[string][]string{"digests": digests})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/verdicts", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		// The error names the URL, never the token.
		return nil, fmt.Errorf("Drawbridge API unreachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxVerdictResponse))
	if err != nil {
		return nil, fmt.Errorf("reading the Drawbridge API's answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return nil, fmt.Errorf("Drawbridge API answered %d: %s", resp.StatusCode, truncate(e.Error, 200))
	}
	var out struct {
		Verdicts []Verdict `json:"verdicts"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("the Drawbridge API's answer is not valid JSON: %w", err)
	}
	m := make(map[string]Verdict, len(out.Verdicts))
	for _, v := range out.Verdicts {
		m[v.Digest] = v
	}
	return m, nil
}
