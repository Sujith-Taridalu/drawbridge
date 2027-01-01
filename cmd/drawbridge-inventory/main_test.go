package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/inventory"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls/mtlstest"
)

func TestInterval(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 30 * time.Second, "10s": 10 * time.Second, "5m": 5 * time.Minute} {
		if got, err := interval(in); err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"9s", "6m", "0", "-1m", "soon"} {
		if _, err := interval(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

// A listing that fails sends nothing, so the API keeps the last complete
// report instead of hearing that everything stopped.
func TestAFailedListingSendsNothing(t *testing.T) {
	sent := 0
	send := func(context.Context, inventory.Report) (inventory.Change, error) {
		sent++
		return inventory.Change{}, nil
	}
	failing := func(context.Context) ([]inventory.Pod, error) { return nil, errors.New("410 Gone") }
	if _, _, err := round(context.Background(), failing, send); err == nil || !strings.Contains(err.Error(), "listing pods") {
		t.Errorf("err = %v", err)
	}
	noNamespace := func(context.Context) ([]inventory.Pod, error) {
		return []inventory.Pod{{Namespace: "", Images: []string{"web"}}}, nil
	}
	if _, _, err := round(context.Background(), noNamespace, send); err == nil {
		t.Error("an uncollectable listing was sent")
	}
	if sent != 0 {
		t.Errorf("sent %d reports", sent)
	}

	ok := func(context.Context) ([]inventory.Pod, error) {
		return []inventory.Pod{{Namespace: "shop", Images: []string{"web@sha256:" + strings.Repeat("a", 64)}}}, nil
	}
	var got inventory.Report
	send = func(_ context.Context, r inventory.Report) (inventory.Change, error) {
		got = r
		return inventory.Change{Running: 1}, nil
	}
	if ch, _, err := round(context.Background(), ok, send); err != nil || ch.Running != 1 || len(got.Images) != 1 {
		t.Errorf("a good round: %+v, %+v, %v", ch, got, err)
	}
}

// The loop keeps reporting after a failed or hung round, gives each round
// at most one interval, logs counts and never the deployers' image names,
// and stops when told to.
func TestTheLoopReportsEveryIntervalAndLogsCountsOnly(t *testing.T) {
	var (
		mu     sync.Mutex
		rounds int
		out    bytes.Buffer
	)
	const every = 20 * time.Millisecond
	pods := func(ctx context.Context) ([]inventory.Pod, error) {
		mu.Lock()
		rounds++
		n := rounds
		mu.Unlock()
		switch n {
		case 1:
			return nil, errors.New("410 Gone")
		case 2: // hangs until the round's own deadline
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []inventory.Pod{{Namespace: "shop", Images: []string{"secret-project/web@sha256:" + strings.Repeat("a", 64)}}}, nil
	}
	send := func(context.Context, inventory.Report) (inventory.Change, error) {
		return inventory.Change{Added: 1}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		report(ctx, slog.New(slog.NewJSONHandler(&lockedWriter{mu: &mu, w: &out}, nil)), every, pods, send)
		close(done)
	}()
	deadline := time.After(5 * time.Second)
	for {
		mu.Lock()
		n := rounds
		mu.Unlock()
		if n >= 4 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("only %d rounds ran; a failed or hung round stopped the loop", n)
		case <-time.After(every):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop when its context ended")
	}
	mu.Lock()
	defer mu.Unlock()
	logged := out.String()
	for _, want := range []string{"inventory not reported", "deadline exceeded", "inventory reported", "shutting down"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log has no %q:\n%s", want, logged)
		}
	}
	if strings.Contains(logged, "secret-project") {
		t.Errorf("an image name reached the log:\n%s", logged)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// Bad configuration stops the reporter before it reports anything.
func TestRunRefusesBadConfiguration(t *testing.T) {
	log := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	t.Setenv("DRAWBRIDGE_INVENTORY_INTERVAL", "1s")
	if err := run(context.Background(), log); err == nil || !strings.Contains(err.Error(), "INTERVAL") {
		t.Errorf("a one-second interval: %v", err)
	}
	t.Setenv("DRAWBRIDGE_INVENTORY_INTERVAL", "")
	t.Setenv("DRAWBRIDGE_SVID_CERT", "")
	if err := run(context.Background(), log); err == nil {
		t.Error("no SVID was accepted")
	}

	ca := mtlstest.NewCA(t, "test CA")
	cert, key, bundle := mtlstest.Write(t, t.TempDir(),
		ca.Issue(t, "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-inventory", mtlstest.Options{}), ca)
	t.Setenv("DRAWBRIDGE_SVID_CERT", cert)
	t.Setenv("DRAWBRIDGE_SVID_KEY", key)
	t.Setenv("DRAWBRIDGE_SVID_BUNDLE", bundle)
	t.Setenv("DRAWBRIDGE_API_ID", "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-api")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	for _, c := range []struct{ domain, url, want string }{
		{"elsewhere.internal", "https://drawbridge-api:8443", "reporter identity"},
		{"drawbridge.internal", "http://drawbridge-api:8443", "https"},
		{"drawbridge.internal", "https://drawbridge-api:8443", "KUBERNETES_SERVICE_HOST"},
	} {
		t.Setenv("DRAWBRIDGE_TRUST_DOMAIN", c.domain)
		t.Setenv("DRAWBRIDGE_API_URL", c.url)
		if err := run(context.Background(), log); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s, %s: %v, want an error about %s", c.domain, c.url, err, c.want)
		}
	}
}
