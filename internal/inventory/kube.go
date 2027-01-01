// Package inventory is the reporter of running image digests: it lists the
// cluster's pods through the Kubernetes API, as its own service account,
// and sends the Drawbridge API the digests they run (docs/DESIGN.md,
// "Inventory of running digests").
package inventory

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// serviceAccountDir is where a pod's service account token and the
// cluster's CA are mounted; the reporter's Deployment mounts its own
// short-lived token there.
const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// Bounds on one listing. A page of pageSize pods is well under maxPageBytes
// unless pod specs are enormous; a cluster past either bound is not
// reported at all rather than reported in part.
const (
	pageSize      = 250
	maxPageBytes  = 32 << 20
	maxPods       = 50_000
	maxPages      = 1000
	maxTokenBytes = 64 << 10
)

// Kube lists pods through the Kubernetes API.
type Kube struct {
	base      string
	tokenFile string
	http      *http.Client
	maxPage   int64 // bytes; maxPageBytes outside tests
	maxPods   int
}

// InCluster is the Kubernetes API the pod runs under: the address every
// pod is given in its environment, checked against the cluster's CA.
func InCluster(timeout time.Duration) (*Kube, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set: not running in a pod")
	}
	ca, err := os.ReadFile(filepath.Join(serviceAccountDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("the cluster's CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("the cluster's CA file has no certificates")
	}
	return NewKube("https://"+net.JoinHostPort(host, port), filepath.Join(serviceAccountDir, "token"), roots, timeout), nil
}

// NewKube is a client for the API server at base, trusting roots, sending
// the token in tokenFile.
func NewKube(base, tokenFile string, roots *x509.CertPool, timeout time.Duration) *Kube {
	return &Kube{
		base:      base,
		tokenFile: tokenFile,
		http: &http.Client{
			Timeout:   timeout,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}},
			// The token is for the API server alone: a redirect is an
			// answer, not somewhere to send it.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		maxPage: maxPageBytes,
		maxPods: maxPods,
	}
}

// Pod is what the reporter reads of a pod: its namespace and the image
// reference of every container, init and ephemeral ones included.
type Pod struct {
	Namespace string
	Images    []string
}

type podList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Metadata struct {
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			InitContainers      []container `json:"initContainers"`
			Containers          []container `json:"containers"`
			EphemeralContainers []container `json:"ephemeralContainers"`
		} `json:"spec"`
	} `json:"items"`
}

type container struct {
	Image string `json:"image"`
}

// Pods lists every pod that has not finished (pending or running), in
// pages. The API server serves the pages of one listing from one snapshot,
// so together they are the cluster at one moment; if that snapshot has
// expired (410 Gone) the listing fails, and the next one starts afresh.
func (k *Kube) Pods(ctx context.Context) ([]Pod, error) {
	var out []Pod
	next := ""
	for range maxPages {
		q := url.Values{
			"limit":         {fmt.Sprint(pageSize)},
			"fieldSelector": {"status.phase!=Succeeded,status.phase!=Failed"},
		}
		if next != "" {
			q.Set("continue", next)
		}
		var page podList
		if err := k.get(ctx, "/api/v1/pods?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			p := Pod{Namespace: item.Metadata.Namespace}
			for _, cs := range [][]container{item.Spec.InitContainers, item.Spec.Containers, item.Spec.EphemeralContainers} {
				for _, c := range cs {
					p.Images = append(p.Images, c.Image)
				}
			}
			out = append(out, p)
		}
		if len(out) > k.maxPods {
			return nil, fmt.Errorf("the cluster has more than %d pods; not reporting a part of them", k.maxPods)
		}
		if page.Metadata.Continue == "" {
			return out, nil
		}
		next = page.Metadata.Continue
	}
	return nil, fmt.Errorf("the pod listing did not end within %d pages", maxPages)
}

// get reads one JSON answer into v. The token is read on every request:
// the kubelet replaces it before it expires.
func (k *Kube) get(ctx context.Context, path string, v any) error {
	token, err := readToken(k.tokenFile)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := k.http.Do(req)
	if err != nil {
		return fmt.Errorf("Kubernetes API: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, k.maxPage+1))
	if err != nil {
		return fmt.Errorf("reading the Kubernetes API's answer: %w", err)
	}
	if int64(len(body)) > k.maxPage {
		return fmt.Errorf("a page of pods is over %d bytes; not reporting a part of them", k.maxPage)
	}
	if resp.StatusCode != http.StatusOK {
		var status struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &status)
		if resp.StatusCode == http.StatusGone {
			return errors.New("Kubernetes API: the listing's snapshot expired (410); the next listing starts again")
		}
		return fmt.Errorf("Kubernetes API answered %d: %s", resp.StatusCode, truncate(status.Message, 200))
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("the Kubernetes API's answer is not a pod list: %w", err)
	}
	return nil
}

func readToken(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("service account token: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("service account token: %w", err)
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 || len(b) > maxTokenBytes {
		return "", errors.New("the service account token file is empty or too large")
	}
	return string(b), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
