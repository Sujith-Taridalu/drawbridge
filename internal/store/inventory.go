package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lib/pq"

	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
)

// Bounds on one inventory report. The largest report they allow fits the
// API's body limit (TestTheLargestInventoryFitsTheBodyLimit in
// internal/api). A cluster running more distinct digests than
// MaxRunningImages cannot report: its reporter sends nothing rather than a
// part, and the inventory goes stale, which is visible and alerts.
const (
	MaxRunningImages    = 5000
	MaxRepositories     = 4   // names kept per digest
	MaxRepositoryLength = 255 // bytes
	MaxNamespaces       = 8   // namespaces kept per digest; the rest are counted
	maxReportedPods     = 1_000_000
)

// RunningImage is one image digest that pods in a cluster run.
type RunningImage struct {
	Digest string `json:"digest"`
	// Names pods use for the digest (the reference without @digest or
	// tag), sorted, at most MaxRepositories. It may be empty: a name the
	// reporter could not vouch for is left out, not sent.
	Repositories []string `json:"repositories"`
	// Namespaces running it, sorted, at most MaxNamespaces, and how many
	// there are in all.
	Namespaces     []string `json:"namespaces"`
	NamespaceCount int      `json:"namespace_count"`
	Pods           int      `json:"pods"`
}

// InventoryReport is one reporter's complete list of what its cluster
// runs. It is always the whole list: a report replaces the last one.
type InventoryReport struct {
	Pods     int            `json:"pods"`     // pods listed
	Unpinned int            `json:"unpinned"` // containers whose image is named by tag
	Images   []RunningImage `json:"images"`
}

var namespaceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// ValidRepository reports whether name may be stored as a repository: a
// short, printable name with no digest or whitespace. Pods name their
// images, so this is text anyone who can create a pod chose.
func ValidRepository(name string) bool {
	return name != "" && len(name) <= MaxRepositoryLength && utf8.ValidString(name) &&
		!strings.ContainsAny(name, "@") && strings.IndexFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) < 0
}

// Validate checks a report before it replaces the last one. Every bound
// the table has is checked here first, so a violation is a clear 400.
func (r InventoryReport) Validate() error {
	switch {
	case r.Pods < 0 || r.Pods > maxReportedPods:
		return fmt.Errorf("pods must be between 0 and %d", maxReportedPods)
	case r.Unpinned < 0:
		return errors.New("unpinned must be zero or more")
	case len(r.Images) > MaxRunningImages:
		return fmt.Errorf("a report may list at most %d images", MaxRunningImages)
	}
	seen := make(map[string]bool, len(r.Images))
	for i, img := range r.Images {
		where := fmt.Sprintf("images[%d]", i)
		switch {
		case !policy.ValidDigest(img.Digest):
			return fmt.Errorf("%s.digest must look like sha256: followed by 64 lower-case hex digits", where)
		case seen[img.Digest]:
			return fmt.Errorf("%s.digest is listed twice", where)
		case img.Pods < 1 || img.Pods > r.Pods:
			return fmt.Errorf("%s.pods must be between 1 and the report's pods", where)
		case len(img.Repositories) > MaxRepositories:
			return fmt.Errorf("%s has more than %d repositories", where, MaxRepositories)
		case len(img.Namespaces) < 1 || len(img.Namespaces) > MaxNamespaces:
			return fmt.Errorf("%s must list 1 to %d namespaces", where, MaxNamespaces)
		case img.NamespaceCount < len(img.Namespaces):
			return fmt.Errorf("%s.namespace_count is less than the namespaces listed", where)
		}
		seen[img.Digest] = true
		for _, repo := range img.Repositories {
			if !ValidRepository(repo) {
				return fmt.Errorf("%s has a repository that is not a printable name of at most %d bytes without @", where, MaxRepositoryLength)
			}
		}
		for _, ns := range img.Namespaces {
			if !namespaceName.MatchString(ns) {
				return fmt.Errorf("%s has a namespace that is not a namespace name", where)
			}
		}
	}
	return nil
}

// InventoryChange is what a report changed: how many digests are running
// now, and how many started or stopped since the reporter's last report.
type InventoryChange struct {
	Running int `json:"running"`
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// maxEventDigests is how many added or removed digests an audit event
// names; the counts are always complete.
const maxEventDigests = 20

// ReplaceInventory makes reporter's list of running digests the one in
// rep, at now. The audit log gets an event only when a digest started or
// stopped running: a report that changes nothing is a heartbeat, and the
// chain would otherwise gain one for every report, all day.
func (p *Postgres) ReplaceInventory(ctx context.Context, reporter string, rep InventoryReport, by Actor, now time.Time) (InventoryChange, error) {
	// An empty list must reach jsonb_to_recordset as [], not null.
	images, err := json.Marshal(append([]RunningImage{}, rep.Images...))
	if err != nil {
		return InventoryChange{}, err
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return InventoryChange{}, err
	}
	defer tx.Rollback()

	// The upsert comes first: it locks the reporter's row until commit, so
	// two reports from one reporter take turns instead of mixing.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO inventory_reports (reporter, reported_at, pods, unpinned) VALUES ($1, $2, $3, $4)
		ON CONFLICT (reporter) DO UPDATE
			SET reported_at = EXCLUDED.reported_at, pods = EXCLUDED.pods, unpinned = EXCLUDED.unpinned`,
		reporter, now, rep.Pods, rep.Unpinned); err != nil {
		return InventoryChange{}, fmt.Errorf("inventory report: %w", err)
	}

	var before pq.StringArray
	if err := tx.QueryRowContext(ctx, `
		SELECT coalesce(array_agg(digest), '{}') FROM running_images WHERE reporter = $1`, reporter).Scan(&before); err != nil {
		return InventoryChange{}, fmt.Errorf("running images: %w", err)
	}
	digests := make([]string, 0, len(rep.Images))
	for _, img := range rep.Images {
		digests = append(digests, img.Digest)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM running_images WHERE reporter = $1 AND NOT (digest = ANY($2))`, reporter, pq.Array(digests)); err != nil {
		return InventoryChange{}, fmt.Errorf("stopped images: %w", err)
	}
	// jsonb_to_recordset turns the report's JSON arrays into text[]. A
	// digest already running keeps its first_seen.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO running_images (reporter, digest, repositories, namespaces, namespace_count, pods, first_seen)
		SELECT $1, x.digest, coalesce(x.repositories, '{}'), x.namespaces, x.namespace_count, x.pods, $3
		FROM jsonb_to_recordset($2::jsonb)
			AS x(digest text, repositories text[], namespaces text[], namespace_count integer, pods integer)
		ON CONFLICT (reporter, digest) DO UPDATE
			SET repositories = EXCLUDED.repositories, namespaces = EXCLUDED.namespaces,
				namespace_count = EXCLUDED.namespace_count, pods = EXCLUDED.pods`,
		reporter, string(images), now); err != nil {
		return InventoryChange{}, fmt.Errorf("running images: %w", err)
	}

	added, removed := difference(digests, before), difference(before, digests)
	change := InventoryChange{Running: len(digests), Added: len(added), Removed: len(removed)}
	if len(added) == 0 && len(removed) == 0 {
		return change, tx.Commit()
	}
	return change, commitWithAudit(ctx, tx, Event{Kind: "inventory.changed", By: by, Subject: "inventory", Details: struct {
		Running        int      `json:"running"`
		Added          int      `json:"added"`
		Removed        int      `json:"removed"`
		AddedDigests   []string `json:"added_digests"`
		RemovedDigests []string `json:"removed_digests"`
		Pods           int      `json:"pods"`
		Unpinned       int      `json:"unpinned"`
	}{change.Running, change.Added, change.Removed, added[:min(len(added), maxEventDigests)],
		removed[:min(len(removed), maxEventDigests)], rep.Pods, rep.Unpinned}})
}

// difference returns the members of a that are not in b, sorted.
func difference(a, b []string) []string {
	out := []string{}
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// Current is what "current" means for an image digest: scanned since
// ScannedSince, or running, in an inventory reported since ReportedSince.
// Findings on other digests are left out of the default view.
type Current struct {
	ScannedSince  time.Time
	ReportedSince time.Time
}

// InventoryEntry is a running digest as GET /v1/inventory lists it.
type InventoryEntry struct {
	RunningImage
	Reporter   string     `json:"reporter"`
	FirstSeen  time.Time  `json:"first_seen"`
	ReportedAt time.Time  `json:"reported_at"`
	ScannedAt  *time.Time `json:"scanned_at"` // the digest's latest scan, under any name
	// current: scanned within the scan age; stale: scanned, but not since;
	// unscanned: never scanned. The last two are what to rescan.
	State string `json:"state"`
}

// InventoryStates are the states an entry can be in, for filtering.
var InventoryStates = []string{"current", "stale", "unscanned"}

// Inventory lists the digests running in inventories reported since
// cur.ReportedSince, unscanned first, then stale, then current. state, if
// set, keeps only that state. It returns one page and the total.
func (p *Postgres) Inventory(ctx context.Context, cur Current, state string, limit, offset int) ([]InventoryEntry, int, error) {
	// The same rows twice, each query written out whole so that no SQL is
	// put together at run time: the total counts them, the page orders and
	// cuts them. TestTheInventoryIsPaged checks that the two agree.
	var total int
	if err := p.db.QueryRowContext(ctx, `
		SELECT count(*) FROM (
			SELECT CASE WHEN sc.scanned_at IS NULL THEN 'unscanned'
				WHEN sc.scanned_at < $2 THEN 'stale' ELSE 'current' END AS state
			FROM running_images ri JOIN inventory_reports r ON r.reporter = ri.reporter
			LEFT JOIN LATERAL (
				SELECT max(s.received_at) AS scanned_at FROM scan_assets sa JOIN scans s ON s.id = sa.scan_id
				WHERE sa.asset_type = 'image' AND sa.digest = ri.digest) sc ON true
			WHERE r.reported_at >= $1) inv
		WHERE $3 = '' OR state = $3`,
		cur.ReportedSince, cur.ScannedSince, state).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count inventory: %w", err)
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT * FROM (
			SELECT ri.digest, ri.repositories, ri.namespaces, ri.namespace_count, ri.pods, ri.reporter,
				ri.first_seen, r.reported_at, sc.scanned_at,
				CASE WHEN sc.scanned_at IS NULL THEN 'unscanned'
					WHEN sc.scanned_at < $2 THEN 'stale' ELSE 'current' END AS state
			FROM running_images ri JOIN inventory_reports r ON r.reporter = ri.reporter
			LEFT JOIN LATERAL (
				SELECT max(s.received_at) AS scanned_at FROM scan_assets sa JOIN scans s ON s.id = sa.scan_id
				WHERE sa.asset_type = 'image' AND sa.digest = ri.digest) sc ON true
			WHERE r.reported_at >= $1) inv
		WHERE $3 = '' OR state = $3
		ORDER BY CASE state WHEN 'unscanned' THEN 0 WHEN 'stale' THEN 1 ELSE 2 END, digest, reporter
		LIMIT $4 OFFSET $5`, cur.ReportedSince, cur.ScannedSince, state, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("inventory: %w", err)
	}
	defer rows.Close()
	out := []InventoryEntry{}
	for rows.Next() {
		var (
			e           InventoryEntry
			repos, nses pq.StringArray
			scanned     *time.Time
		)
		if err := rows.Scan(&e.Digest, &repos, &nses, &e.NamespaceCount, &e.Pods, &e.Reporter,
			&e.FirstSeen, &e.ReportedAt, &scanned, &e.State); err != nil {
			return nil, 0, err
		}
		e.Repositories, e.Namespaces, e.ScannedAt = []string(repos), []string(nses), scanned
		if e.Repositories == nil {
			e.Repositories = []string{}
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// runningCounts fills in the summary's inventory counts: digests running
// in an inventory reported since cur.ReportedSince, those never scanned,
// and those not scanned since cur.ScannedSince; and the latest report.
func (p *Postgres) runningCounts(ctx context.Context, cur Current, s *Summary) error {
	err := p.db.QueryRowContext(ctx, `
		WITH running AS (
			SELECT DISTINCT ri.digest FROM running_images ri JOIN inventory_reports r ON r.reporter = ri.reporter
			WHERE r.reported_at >= $1),
		scanned AS (
			SELECT sa.digest, max(s.received_at) AS at FROM scan_assets sa JOIN scans s ON s.id = sa.scan_id
			WHERE sa.asset_type = 'image' AND sa.digest IN (SELECT digest FROM running)
			GROUP BY sa.digest)
		SELECT count(*), count(*) FILTER (WHERE scanned.at IS NULL), count(*) FILTER (WHERE scanned.at < $2),
			(SELECT max(reported_at) FROM inventory_reports)
		FROM running LEFT JOIN scanned ON scanned.digest = running.digest`,
		cur.ReportedSince, cur.ScannedSince).Scan(&s.RunningImages, &s.RunningUnscanned, &s.RunningStale, &s.InventoryReportedAt)
	if err != nil {
		return fmt.Errorf("running images: %w", err)
	}
	return nil
}
