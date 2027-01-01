package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/inventory"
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
