package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
)

// Client sends reports to the Drawbridge API, over mutual TLS.
type Client struct {
	base string
	http *http.Client
}

// Change is what the API says a report changed.
type Change struct {
	Running int `json:"running"`
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// NewClient checks the settings before anything is sent. The reporter
// presents its own identity (id) and talks only to a server that presents
// apiID, over https.
func NewClient(base, apiID string, id *mtls.Source, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, fmt.Errorf("the API URL must be https://host[:port], got %q", base)
	}
	if _, err := mtls.ParseID(apiID); err != nil {
		return nil, fmt.Errorf("the API's SPIFFE ID: %w", err)
	}
	return &Client{base: strings.TrimRight(base, "/"), http: id.HTTPClient(u.Hostname(), apiID, timeout)}, nil
}

// Send replaces this reporter's inventory with rep.
func (c *Client) Send(ctx context.Context, rep Report) (Change, error) {
	body, err := json.Marshal(rep)
	if err != nil {
		return Change{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/v1/inventory", bytes.NewReader(body))
	if err != nil {
		return Change{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return Change{}, fmt.Errorf("Drawbridge API unreachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Change{}, fmt.Errorf("reading the Drawbridge API's answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return Change{}, fmt.Errorf("Drawbridge API answered %d: %s", resp.StatusCode, truncate(e.Error, 200))
	}
	var ch Change
	if err := json.Unmarshal(data, &ch); err != nil {
		return Change{}, fmt.Errorf("the Drawbridge API's answer is not valid JSON: %w", err)
	}
	return ch, nil
}
