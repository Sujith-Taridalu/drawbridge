package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
)

// APIClient asks the Drawbridge API for verdicts, over mutual TLS.
type APIClient struct {
	base string
	http *http.Client
}

// MaxVerdictResponse bounds what the webhook reads from the API. The API
// keeps its answer below it for the largest request it accepts
// (TestVerdictsFitWhatTheWebhookReads in internal/api).
const MaxVerdictResponse = 4 << 20

// NewAPIClient checks the settings before anything is sent. The webhook
// presents its own identity (id) and talks only to a server that presents
// apiID, over https; there is no plain-HTTP or token mode to fall back to.
//
// The client closes idle connections when id reloads its certificate and
// retries, once, a request refused because its connection's certificate
// went stale (see mtls.Source.HTTPClient). Without that, each rotation
// could turn one admission into a "could not decide" denial.
func NewAPIClient(base, apiID string, id *mtls.Source, timeout time.Duration) (*APIClient, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, fmt.Errorf("the API URL must be https://host[:port], got %q", base)
	}
	if _, err := mtls.ParseID(apiID); err != nil {
		return nil, fmt.Errorf("the API's SPIFFE ID: %w", err)
	}
	return &APIClient{base: strings.TrimRight(base, "/"), http: id.HTTPClient(u.Hostname(), apiID, timeout)}, nil
}

// unavailableError marks a failure that says nothing about the images:
// the API could not be reached, did not finish answering, failed (5xx) or
// was over its budget (429). Only these may be answered from the cache.
// Any other refusal (a 403 because the webhook lost its role, a 400) is
// the API's deliberate answer, and the cache must not overrule it.
type unavailableError struct{ err error }

func (e unavailableError) Error() string { return e.err.Error() }
func (e unavailableError) Unwrap() error { return e.err }

// Unavailable reports whether err means the API could not answer.
func Unavailable(err error) bool {
	var u unavailableError
	return errors.As(err, &u)
}

// Verdicts implements Verdicts with POST /v1/verdicts.
func (c *APIClient) Verdicts(ctx context.Context, digests []string, about Admission) (map[string]Verdict, error) {
	body, err := json.Marshal(struct {
		Digests   []string  `json:"digests"`
		Admission Admission `json:"admission"`
	}{digests, about})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/verdicts", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, unavailableError{fmt.Errorf("Drawbridge API unreachable: %w", err)}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxVerdictResponse))
	if err != nil {
		return nil, unavailableError{fmt.Errorf("reading the Drawbridge API's answer: %w", err)}
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		err := fmt.Errorf("Drawbridge API answered %d: %s", resp.StatusCode, truncate(e.Error, 200))
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return nil, unavailableError{err}
		}
		return nil, err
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
