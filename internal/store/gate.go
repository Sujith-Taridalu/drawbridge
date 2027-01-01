package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
)

// currentImageCondition is the "current image" filter as a WHERE fragment.
// A finding is hidden only if it is on an image named by digest that was
// not scanned since the cut-off and is not running. Other assets, and
// images known only by name, are always current: nothing about them says
// "superseded". %[1]d and %[2]d are the parameter numbers of
// Current.ScannedSince and Current.ReportedSince. Summary writes the same
// condition out with $2 and $3; TestCurrentImageFilter checks that the two
// agree.
const currentImageCondition = `(f.asset_type <> 'image' OR strpos(f.asset, '@') = 0 OR EXISTS (
		SELECT 1 FROM scan_assets sa JOIN scans s ON s.id = sa.scan_id
		WHERE sa.asset_type = f.asset_type AND sa.asset = f.asset AND s.received_at >= $%[1]d) OR EXISTS (
		SELECT 1 FROM running_images ri JOIN inventory_reports r ON r.reporter = ri.reporter
		WHERE ri.digest = split_part(f.asset, '@', 2) AND r.reported_at >= $%[2]d))`

// staleImageAssets counts images named by digest whose latest scan is older
// than the cut-off and that are not running: the ones the current view
// leaves out.
func (p *Postgres) staleImageAssets(ctx context.Context, cur Current) (int, error) {
	var n int
	err := p.db.QueryRowContext(ctx, `
		SELECT count(*) FROM (
			SELECT sa.asset FROM scan_assets sa JOIN scans s ON s.id = sa.scan_id
			WHERE sa.asset_type = 'image' AND strpos(sa.asset, '@') > 0
			GROUP BY sa.asset
			HAVING max(s.received_at) < $1) stale
		WHERE NOT EXISTS (
			SELECT 1 FROM running_images ri JOIN inventory_reports r ON r.reporter = ri.reporter
			WHERE ri.digest = split_part(stale.asset, '@', 2) AND r.reported_at >= $2)`,
		cur.ScannedSince, cur.ReportedSince).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count stale images: %w", err)
	}
	return n, nil
}

// scanPolicyFindings reads the columns that OpenFindings and ImageEvidence
// select, in that order. Each query is written out in full: SQL built by
// joining strings, even constant ones, has to be read twice to be trusted.
func scanPolicyFindings(rows *sql.Rows) ([]policy.Finding, error) {
	defer rows.Close()
	out := []policy.Finding{}
	for rows.Next() {
		var (
			f        policy.Finding
			risk     sql.NullFloat64
			enriched sql.NullTime
		)
		if err := rows.Scan(&f.ID, &f.Kind, &f.Asset, &f.VulnID, &f.Component, &f.Severity, &risk, &f.KEV, &enriched); err != nil {
			return nil, err
		}
		f.RiskScore = floatPtr(risk)
		f.EnrichedAt = timePtr(enriched)
		out = append(out, f)
	}
	return out, rows.Err()
}

// OpenFindings returns every open finding, for the CI gate. CI's database
// holds one run, so this is small there.
func (p *Postgres) OpenFindings(ctx context.Context) ([]policy.Finding, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT f.id, f.kind, f.asset, f.vuln_id, f.component, f.severity, f.risk_score, f.kev, f.enriched_at
		FROM findings f WHERE f.status = 'open' ORDER BY f.id`)
	if err != nil {
		return nil, fmt.Errorf("open findings: %w", err)
	}
	return scanPolicyFindings(rows)
}

// ImageEvidence returns what Drawbridge knows about each digest: its latest
// scan and that asset's open findings. Every requested digest is in the
// result; one never scanned has an empty Asset.
func (p *Postgres) ImageEvidence(ctx context.Context, digests []string) (map[string]policy.ImageEvidence, error) {
	out := make(map[string]policy.ImageEvidence, len(digests))
	for _, d := range digests {
		out[d] = policy.ImageEvidence{Digest: d, Findings: []policy.Finding{}}
	}

	// DISTINCT ON keeps the first row per digest in ORDER BY order: the
	// newest scan. The same digest pushed under two names is the same
	// content, so whichever name was scanned last speaks for it.
	rows, err := p.db.QueryContext(ctx, `
		SELECT DISTINCT ON (sa.digest) sa.digest, sa.asset, s.received_at, s.covered
		FROM scan_assets sa JOIN scans s ON s.id = sa.scan_id
		WHERE sa.asset_type = 'image' AND sa.digest = ANY($1)
		ORDER BY sa.digest, s.received_at DESC, s.id DESC`, pq.Array(digests))
	if err != nil {
		return nil, fmt.Errorf("image scans: %w", err)
	}
	assets := []string{}
	byAsset := map[string]string{} // asset -> digest
	for rows.Next() {
		var (
			ev      policy.ImageEvidence
			covered pq.StringArray
		)
		if err := rows.Scan(&ev.Digest, &ev.Asset, &ev.ScannedAt, &covered); err != nil {
			rows.Close()
			return nil, err
		}
		ev.Covered = append([]string{}, covered...)
		ev.Findings = []policy.Finding{}
		out[ev.Digest] = ev
		assets = append(assets, ev.Asset)
		byAsset[ev.Asset] = ev.Digest
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(assets) == 0 {
		return out, nil
	}

	rows, err = p.db.QueryContext(ctx, `
		SELECT f.id, f.kind, f.asset, f.vuln_id, f.component, f.severity, f.risk_score, f.kev, f.enriched_at
		FROM findings f
		WHERE f.asset_type = 'image' AND f.status = 'open' AND f.asset = ANY($1) ORDER BY f.id`, pq.Array(assets))
	if err != nil {
		return nil, fmt.Errorf("image findings: %w", err)
	}
	fs, err := scanPolicyFindings(rows)
	if err != nil {
		return nil, err
	}
	for _, f := range fs {
		d := byAsset[f.Asset]
		ev := out[d]
		ev.Findings = append(ev.Findings, f)
		out[d] = ev
	}
	return out, nil
}

// scanWaiver reads the waiver columns every waiver query selects or
// returns, in this order: id, file key, repository, kind, vuln ID,
// component, owner, reason, granted, expires, created, revoked, created by,
// revoked by, source commit.
func scanWaiver(row rowScanner, now time.Time) (StoredWaiver, error) {
	var (
		w       StoredWaiver
		revoked sql.NullTime
	)
	err := row.Scan(&w.ID, &w.Key, &w.Repository, &w.Kind, &w.VulnID, &w.Component, &w.Owner, &w.Reason,
		&w.Granted, &w.Expires, &w.CreatedAt, &revoked, &w.CreatedBy, &w.RevokedBy, &w.SourceCommit)
	if err != nil {
		return StoredWaiver{}, err
	}
	w.RevokedAt = timePtr(revoked)
	w.Source = "api"
	if w.Key != "" {
		w.Source = "file"
	}
	w.Active = w.RevokedAt == nil && now.Before(w.Expires)
	return w, nil
}

// ActiveWaivers returns the waivers that apply at time now.
func (p *Postgres) ActiveWaivers(ctx context.Context, now time.Time) ([]policy.Waiver, error) {
	ws, err := p.ListWaivers(ctx, false, now)
	if err != nil {
		return nil, err
	}
	out := make([]policy.Waiver, len(ws))
	for i, w := range ws {
		out[i] = policy.Waiver{ID: w.ID, Key: w.Key, Repository: w.Repository, Kind: w.Kind, VulnID: w.VulnID,
			Component: w.Component, GrantedAt: w.Granted, ExpiresAt: w.Expires, RevokedAt: w.RevokedAt}
	}
	return out, nil
}

// ListWaivers returns active waivers, or every waiver ever recorded.
func (p *Postgres) ListWaivers(ctx context.Context, all bool, now time.Time) ([]StoredWaiver, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, COALESCE(file_key, ''), repository, kind, vuln_id, component, owner, reason,
			granted_at, expires_at, created_at, revoked_at, created_by, revoked_by, source_commit
		FROM waivers WHERE $1 OR (revoked_at IS NULL AND expires_at > $2) ORDER BY id`, all, now)
	if err != nil {
		return nil, fmt.Errorf("list waivers: %w", err)
	}
	defer rows.Close()
	out := []StoredWaiver{}
	for rows.Next() {
		w, err := scanWaiver(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// CreateWaiver records an ad-hoc waiver (one with no file key), created by
// by.
func (p *Postgres) CreateWaiver(ctx context.Context, in WaiverInput, by Actor, now time.Time) (StoredWaiver, error) {
	if in.Key != "" {
		return StoredWaiver{}, errors.New("ad-hoc waivers have no file key")
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return StoredWaiver{}, err
	}
	defer tx.Rollback()
	w, err := scanWaiver(tx.QueryRowContext(ctx, `
		INSERT INTO waivers (repository, kind, vuln_id, component, owner, reason, granted_at, expires_at, created_at, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id, COALESCE(file_key, ''), repository, kind, vuln_id, component, owner, reason,
			granted_at, expires_at, created_at, revoked_at, created_by, revoked_by, source_commit`,
		in.Repository, in.Kind, in.VulnID, in.Component, in.Owner, in.Reason, in.Granted, in.Expires, now, by.ID), now)
	if err != nil {
		return StoredWaiver{}, err
	}
	// The reason stays in the waivers table; the log says what was waived,
	// by whom and until when.
	ev := Event{Kind: "waiver.created", By: by, Subject: fmt.Sprintf("waiver %d", w.ID), Details: struct {
		ID         int64     `json:"waiver_id"`
		Repository string    `json:"repository"`
		Kind       string    `json:"kind"`
		VulnID     string    `json:"vuln_id"`
		Component  string    `json:"component"`
		Owner      string    `json:"owner"`
		Expires    time.Time `json:"expires"`
	}{w.ID, w.Repository, w.Kind, w.VulnID, w.Component, w.Owner, w.Expires}}
	return w, commitWithAudit(ctx, tx, ev)
}

// RevokeWaiver ends a waiver now, on behalf of by. Revoking twice keeps the
// first time and the first revoker, and records only the first.
func (p *Postgres) RevokeWaiver(ctx context.Context, id int64, by Actor, now time.Time) (StoredWaiver, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return StoredWaiver{}, err
	}
	defer tx.Rollback()
	w, err := scanWaiver(tx.QueryRowContext(ctx, `
		UPDATE waivers SET revoked_at = $2, revoked_by = $3
		WHERE id = $1 AND revoked_at IS NULL
		RETURNING id, COALESCE(file_key, ''), repository, kind, vuln_id, component, owner, reason,
			granted_at, expires_at, created_at, revoked_at, created_by, revoked_by, source_commit`, id, now, by.ID), now)
	if errors.Is(err, sql.ErrNoRows) {
		// Already revoked, or no such waiver: nothing changes, so there is
		// nothing to record.
		w, err = scanWaiver(tx.QueryRowContext(ctx, `
			SELECT id, COALESCE(file_key, ''), repository, kind, vuln_id, component, owner, reason,
			granted_at, expires_at, created_at, revoked_at, created_by, revoked_by, source_commit
			FROM waivers WHERE id = $1`, id), now)
		if errors.Is(err, sql.ErrNoRows) {
			return StoredWaiver{}, ErrNotFound
		}
		return w, err
	}
	if err != nil {
		return StoredWaiver{}, err
	}
	ev := Event{Kind: "waiver.revoked", By: by, Subject: fmt.Sprintf("waiver %d", w.ID), Details: struct {
		ID  int64  `json:"waiver_id"`
		Key string `json:"key"`
	}{w.ID, w.Key}}
	return w, commitWithAudit(ctx, tx, ev)
}

// waiverSyncLockID serializes waiver file loads: two at once could both
// decide a key is new.
const waiverSyncLockID = 727_002

// SyncWaiverFile makes the file-sourced waivers match the waiver file, in
// one transaction. New keys are created. A key already stored must be
// unchanged: a waiver is a decision someone made, so changing one means
// a new key, and the old one expires or is removed. A key no longer in the
// file is revoked. A revoked key cannot come back. A waiver keeps the
// commit it first arrived in: that is the change that was reviewed.
func (p *Postgres) SyncWaiverFile(ctx context.Context, entries []WaiverInput, src WaiverFileSource, now time.Time) (WaiverSync, error) {
	var res WaiverSync
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, waiverSyncLockID); err != nil {
		return res, fmt.Errorf("waiver lock: %w", err)
	}

	keys := make([]string, 0, len(entries))
	for _, in := range entries {
		if in.Key == "" {
			return WaiverSync{}, errors.New("waiver file entries need a key")
		}
		keys = append(keys, in.Key)
		old, err := scanWaiver(tx.QueryRowContext(ctx, `
			SELECT id, COALESCE(file_key, ''), repository, kind, vuln_id, component, owner, reason,
				granted_at, expires_at, created_at, revoked_at, created_by, revoked_by, source_commit
			FROM waivers WHERE file_key = $1`, in.Key), now)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO waivers (file_key, repository, kind, vuln_id, component, owner, reason, granted_at, expires_at,
					created_at, created_by, source_commit)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
				in.Key, in.Repository, in.Kind, in.VulnID, in.Component, in.Owner, in.Reason, in.Granted, in.Expires,
				now, src.By.ID, src.Commit); err != nil {
				return WaiverSync{}, fmt.Errorf("insert waiver %s: %w", in.Key, err)
			}
			res.Created++
		case err != nil:
			return WaiverSync{}, err
		case old.RevokedAt != nil:
			return WaiverSync{}, fmt.Errorf("%w: waiver %s was revoked on %s; give a new waiver a new key",
				ErrConflict, in.Key, old.RevokedAt.UTC().Format(time.DateOnly))
		case !sameWaiver(old.WaiverInput, in):
			return WaiverSync{}, fmt.Errorf("%w: waiver %s is already recorded with different content; "+
				"a changed waiver needs a new key", ErrConflict, in.Key)
		default:
			res.Unchanged++
		}
	}

	r, err := tx.ExecContext(ctx, `
		UPDATE waivers SET revoked_at = $1, revoked_by = $3
		WHERE file_key IS NOT NULL AND revoked_at IS NULL AND NOT (file_key = ANY($2))`, now, pq.Array(keys), src.By.ID)
	if err != nil {
		return WaiverSync{}, fmt.Errorf("revoke removed waivers: %w", err)
	}
	n, _ := r.RowsAffected()
	res.Revoked = int(n)
	// Recorded even when nothing changed: who asserted the file, and at
	// which commit, is the point.
	ev := Event{Kind: "waivers.file_synced", By: src.By, Subject: "waiver file", Details: struct {
		Commit    string `json:"commit"`
		Entries   int    `json:"entries"`
		Created   int    `json:"created"`
		Unchanged int    `json:"unchanged"`
		Revoked   int    `json:"revoked"`
	}{src.Commit, len(entries), res.Created, res.Unchanged, res.Revoked}}
	if err := commitWithAudit(ctx, tx, ev); err != nil {
		return WaiverSync{}, err
	}
	return res, nil
}

func sameWaiver(a, b WaiverInput) bool {
	return a.Repository == b.Repository && a.Kind == b.Kind && a.VulnID == b.VulnID && a.Component == b.Component &&
		a.Owner == b.Owner && a.Reason == b.Reason && a.Granted.Equal(b.Granted) && a.Expires.Equal(b.Expires)
}
