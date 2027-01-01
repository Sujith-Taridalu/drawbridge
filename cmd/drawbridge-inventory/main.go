// Command drawbridge-inventory tells the Drawbridge API which image
// digests the cluster's pods run. Every interval it lists the pods that
// have not finished, through the Kubernetes API, as its own service account
// (which may list pods and do nothing else), and sends the complete list;
// the API replaces what it knew with it (docs/DESIGN.md, "Inventory of
// running digests").
//
// Configuration comes from the environment:
//
//	DRAWBRIDGE_API_URL            the API, e.g. https://drawbridge-api.drawbridge-system.svc:8443 (required)
//	DRAWBRIDGE_API_ID             the SPIFFE ID the API must present (required)
//	DRAWBRIDGE_SVID_CERT          the reporter's own X.509-SVID, for calling the API (required)
//	DRAWBRIDGE_SVID_KEY           its private key (required)
//	DRAWBRIDGE_SVID_BUNDLE        the trust domain's CA certificates (required)
//	DRAWBRIDGE_TRUST_DOMAIN       the trust domain the API is in (required)
//	DRAWBRIDGE_INVENTORY_INTERVAL how often to report (default 30s, from 10s to 5m)
//
// The Kubernetes API's address comes from the environment every pod gets,
// and the token and CA from the service account volume.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/inventory"
	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
)

// The interval must stay well inside the API's api.InventoryFreshFor (10
// minutes), so that missed reports do not make running images look gone.
const (
	defaultInterval = 30 * time.Second
	minInterval     = 10 * time.Second
	maxInterval     = 5 * time.Minute
	reloadEvery     = 5 * time.Second
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, log); err != nil {
		log.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) error {
	every, err := interval(os.Getenv("DRAWBRIDGE_INVENTORY_INTERVAL"))
	if err != nil {
		return err
	}
	files, err := mtls.FilesFromEnv()
	if err != nil {
		return err
	}
	id, err := mtls.NewSource(files, os.Getenv("DRAWBRIDGE_TRUST_DOMAIN"))
	if err != nil {
		return fmt.Errorf("reporter identity: %w", err)
	}
	api, err := inventory.NewClient(os.Getenv("DRAWBRIDGE_API_URL"), os.Getenv("DRAWBRIDGE_API_ID"), id, 30*time.Second)
	if err != nil {
		return err
	}
	kube, err := inventory.InCluster(30 * time.Second)
	if err != nil {
		return err
	}
	id.Watch(ctx, reloadEvery, log)
	log.Info("reporting", "id", id.ID(), "every", every.String())
	report(ctx, log, every, kube.Pods, api.Send)
	return nil
}

// report runs a round every interval until ctx ends.
func report(ctx context.Context, log *slog.Logger, every time.Duration,
	pods func(context.Context) ([]inventory.Pod, error),
	send func(context.Context, inventory.Report) (inventory.Change, error)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		// Each round gets at most one interval, so a hung call cannot
		// stack rounds up behind it.
		roundCtx, cancel := context.WithTimeout(ctx, every)
		ch, rep, err := round(roundCtx, pods, send)
		cancel()
		// Counts only: image names are the deployers' text, and the
		// inventory itself is in the API.
		if err != nil {
			log.Error("inventory not reported", "error", err)
		} else {
			log.Info("inventory reported", "pods", rep.Pods, "images", len(rep.Images), "unpinned", rep.Unpinned,
				"added", ch.Added, "removed", ch.Removed)
		}
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return
		case <-tick.C:
		}
	}
}

// round lists the pods and sends what they run. A listing that fails sends
// nothing: the API keeps the last complete report until it lapses, rather
// than taking a part for the whole.
func round(ctx context.Context, pods func(context.Context) ([]inventory.Pod, error),
	send func(context.Context, inventory.Report) (inventory.Change, error)) (inventory.Change, inventory.Report, error) {
	list, err := pods(ctx)
	if err != nil {
		return inventory.Change{}, inventory.Report{}, fmt.Errorf("listing pods: %w", err)
	}
	rep, err := inventory.Collect(list)
	if err != nil {
		return inventory.Change{}, inventory.Report{}, err
	}
	ch, err := send(ctx, rep)
	if err != nil {
		return inventory.Change{}, rep, fmt.Errorf("sending the inventory: %w", err)
	}
	return ch, rep, nil
}

// interval reads DRAWBRIDGE_INVENTORY_INTERVAL. One out of range is
// refused rather than clamped, so a typo cannot quietly make the
// inventory lapse between reports.
func interval(s string) (time.Duration, error) {
	if s == "" {
		return defaultInterval, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < minInterval || d > maxInterval {
		return 0, fmt.Errorf("DRAWBRIDGE_INVENTORY_INTERVAL must be a duration from %s to %s, got %q", minInterval, maxInterval, s)
	}
	return d, nil
}
