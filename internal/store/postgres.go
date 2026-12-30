package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// Postgres is the Postgres-backed store. It is safe for concurrent use
// because *sql.DB is a connection pool, not a single connection.
type Postgres struct {
	db *sql.DB
}

// Open connects to Postgres and verifies the connection works.
func Open(ctx context.Context, dsn string) (*Postgres, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	// Bound the pool so a traffic spike queues inside this service instead
	// of exhausting the database's connection limit for everyone else.
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)

	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}
	return &Postgres{db: db}, nil
}

// DB exposes the pool for migrations and tests.
func (p *Postgres) DB() *sql.DB { return p.db }

// Close releases the pool.
func (p *Postgres) Close() error { return p.db.Close() }

// Ping reports whether the database is reachable.
func (p *Postgres) Ping(ctx context.Context) error { return p.db.PingContext(ctx) }

// IngestScan writes one scan and updates the state of every finding on the
// assets it covered. It all happens in one transaction: either the scan is
// fully applied or the database is untouched.
func (p *Postgres) IngestScan(ctx context.Context, in ScanInput) (ScanSummary, error) {
	// Coverage limits what the scan may resolve. A scan that covers nothing
	// would resolve nothing and record a meaningless row: a caller bug.
	if len(in.Covered) == 0 {
		return ScanSummary{}, errors.New("scan input has no coverage")
	}
	covered := make([]string, len(in.Covered))
	for i, k := range in.Covered {
		covered[i] = string(k)
	}

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return ScanSummary{}, err
	}
	// Rollback after a successful Commit is a no-op, so deferring it covers
	// every early return below.
	defer tx.Rollback()

	sum := ScanSummary{
		Source: in.Source, ReceivedAt: in.ReceivedAt,
		Assets: len(in.Assets), Findings: len(in.Findings), Covered: covered,
		UploadedBy: in.UploadedBy,
	}

	// 1. Record the scan. If the idempotency key was used before, the insert
	//    does nothing and returns no row: report the original result.
	err = tx.QueryRowContext(ctx, `
		INSERT INTO scans (source, idempotency_key, payload_sha256, received_at, asset_count, finding_count, covered, uploaded_by)
		VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7, $8)
		ON CONFLICT (idempotency_key) DO NOTHING
		RETURNING id`,
		in.Source, in.IdempotencyKey, in.PayloadSHA256, in.ReceivedAt, len(in.Assets), len(in.Findings),
		pq.Array(covered), in.UploadedBy,
	).Scan(&sum.ScanID)
	if errors.Is(err, sql.ErrNoRows) {
		return p.scanByKey(ctx, in.IdempotencyKey)
	}
	if err != nil {
		return ScanSummary{}, fmt.Errorf("insert scan: %w", err)
	}

	// 2. Take a lock per asset so two scans of the same asset cannot
	//    interleave. Locks are taken in sorted order: if two transactions
	//    took them in different orders they could deadlock. The locks are
	//    released automatically when the transaction ends.
	keys := make([]string, 0, len(in.Assets))
	for _, a := range in.Assets {
		keys = append(keys, a.Key())
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, k); err != nil {
			return ScanSummary{}, fmt.Errorf("lock asset: %w", err)
		}
	}

	for _, a := range in.Assets {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO scan_assets (scan_id, asset_type, asset, digest) VALUES ($1, $2, $3, $4)
			ON CONFLICT DO NOTHING`,
			sum.ScanID, a.Type, a.Name, a.Digest); err != nil {
			return ScanSummary{}, fmt.Errorf("insert scan asset: %w", err)
		}
	}

	// 3. Look up what we already know, in one query, so each finding can be
	//    counted as new, reopened or unchanged.
	fingerprints := make([]string, len(in.Findings))
	for i, f := range in.Findings {
		fingerprints[i] = f.Fingerprint()
	}
	prior := make(map[string]string, len(in.Findings)) // fingerprint -> status
	rows, err := tx.QueryContext(ctx,
		`SELECT fingerprint, status FROM findings WHERE fingerprint = ANY($1)`, pq.Array(fingerprints))
	if err != nil {
		return ScanSummary{}, fmt.Errorf("load prior findings: %w", err)
	}
	for rows.Next() {
		var fp, status string
		if err := rows.Scan(&fp, &status); err != nil {
			rows.Close()
			return ScanSummary{}, err
		}
		prior[fp] = status
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return ScanSummary{}, err
	}

	// 4. Upsert every finding and record that this scanner sees it.
	//    Preparing the statements once lets Postgres parse and plan them
	//    once instead of once per finding.
	upsert, err := tx.PrepareContext(ctx, `
		INSERT INTO findings (
			fingerprint, kind, asset_type, asset, vuln_id, cves, component, location,
			installed_version, fixed_version, title, description, severity, cvss,
			first_seen, last_seen)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15)
		ON CONFLICT (fingerprint) DO UPDATE SET
			cves              = EXCLUDED.cves,
			installed_version = EXCLUDED.installed_version,
			fixed_version     = EXCLUDED.fixed_version,
			title             = EXCLUDED.title,
			description       = EXCLUDED.description,
			severity          = EXCLUDED.severity,
			cvss              = COALESCE(EXCLUDED.cvss, findings.cvss),
			last_seen         = EXCLUDED.last_seen,
			status            = 'open',
			resolved_at       = NULL
		RETURNING id`)
	if err != nil {
		return ScanSummary{}, err
	}
	defer upsert.Close()

	sight, err := tx.PrepareContext(ctx, `
		INSERT INTO sightings (finding_id, source, scan_id) VALUES ($1, $2, $3)
		ON CONFLICT (finding_id, source) DO UPDATE SET scan_id = EXCLUDED.scan_id`)
	if err != nil {
		return ScanSummary{}, err
	}
	defer sight.Close()

	for i, f := range in.Findings {
		cves := f.CVEs
		if cves == nil {
			cves = []string{} // a nil slice would be sent as NULL, which the column rejects
		}
		var id int64
		err := upsert.QueryRowContext(ctx,
			fingerprints[i], f.Kind, f.AssetType, f.Asset, f.VulnID, pq.Array(cves), f.Component, f.Location,
			f.InstalledVersion, f.FixedVersion, f.Title, f.Description, f.Severity, f.CVSS,
			in.ReceivedAt,
		).Scan(&id)
		if err != nil {
			return ScanSummary{}, fmt.Errorf("upsert finding %s: %w", f.VulnID, err)
		}
		if _, err := sight.ExecContext(ctx, id, in.Source, sum.ScanID); err != nil {
			return ScanSummary{}, fmt.Errorf("record sighting: %w", err)
		}
		switch status, known := prior[fingerprints[i]]; {
		case !known:
			sum.New++
		case status == "resolved":
			sum.Reopened++
		}
	}

	// 5. For each covered asset: this scanner no longer vouches for anything
	//    it did not report this time, and a finding nobody vouches for is
	//    resolved. A finding that another scanner still reports stays open.
	//    Only kinds the scan looked for count: a config scan's silence about
	//    secrets is not evidence that a secret was removed.
	for _, a := range in.Assets {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM sightings s USING findings f
			WHERE s.finding_id = f.id
			  AND f.asset_type = $1 AND f.asset = $2
			  AND s.source = $3 AND s.scan_id <> $4
			  AND f.kind = ANY($5)`,
			a.Type, a.Name, in.Source, sum.ScanID, pq.Array(covered)); err != nil {
			return ScanSummary{}, fmt.Errorf("drop stale sightings: %w", err)
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE findings f SET status = 'resolved', resolved_at = $3
			WHERE f.asset_type = $1 AND f.asset = $2 AND f.status = 'open'
			  AND f.kind = ANY($4)
			  AND NOT EXISTS (SELECT 1 FROM sightings s WHERE s.finding_id = f.id)`,
			a.Type, a.Name, in.ReceivedAt, pq.Array(covered))
		if err != nil {
			return ScanSummary{}, fmt.Errorf("resolve findings: %w", err)
		}
		n, _ := res.RowsAffected()
		sum.Resolved += int(n)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE scans SET new_count = $2, reopened_count = $3, resolved_count = $4 WHERE id = $1`,
		sum.ScanID, sum.New, sum.Reopened, sum.Resolved); err != nil {
		return ScanSummary{}, err
	}
	if err := tx.Commit(); err != nil {
		return ScanSummary{}, fmt.Errorf("commit scan: %w", err)
	}
	return sum, nil
}

// scanByKey returns the summary of the scan that already used a key.
func (p *Postgres) scanByKey(ctx context.Context, key string) (ScanSummary, error) {
	sum, err := scanSummary(p.db.QueryRowContext(ctx, `
		SELECT id, source, received_at, asset_count, finding_count, new_count, reopened_count, resolved_count, covered, uploaded_by
		FROM scans WHERE idempotency_key = $1`, key))
	if err != nil {
		return ScanSummary{}, fmt.Errorf("load scan for idempotency key: %w", err)
	}
	sum.Duplicate = true
	return sum, nil
}

// GetScan returns one recorded scan, including who uploaded it.
func (p *Postgres) GetScan(ctx context.Context, id int64) (ScanSummary, error) {
	sum, err := scanSummary(p.db.QueryRowContext(ctx, `
		SELECT id, source, received_at, asset_count, finding_count, new_count, reopened_count, resolved_count, covered, uploaded_by
		FROM scans WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ScanSummary{}, ErrNotFound
	}
	return sum, err
}

// scanSummary reads the scan columns scanByKey and GetScan select.
func scanSummary(row rowScanner) (ScanSummary, error) {
	var (
		sum     ScanSummary
		covered pq.StringArray
	)
	err := row.Scan(&sum.ScanID, &sum.Source, &sum.ReceivedAt, &sum.Assets, &sum.Findings,
		&sum.New, &sum.Reopened, &sum.Resolved, &covered, &sum.UploadedBy)
	sum.Covered = append([]string{}, covered...)
	return sum, err
}

const findingColumns = `
	f.id, f.fingerprint, f.kind, f.asset_type, f.asset, f.vuln_id, f.cves, f.component, f.location,
	f.installed_version, f.fixed_version, f.title, f.description, f.severity, f.cvss, f.status,
	f.first_seen, f.last_seen, f.resolved_at,
	f.epss, f.epss_percentile, f.kev, f.kev_due_date, f.risk_score, f.sla_due, f.enriched_at,
	ARRAY(SELECT s.source FROM sightings s WHERE s.finding_id = f.id ORDER BY s.source)`

// rowScanner is satisfied by both *sql.Row and *sql.Rows, so one function
// can read a finding from either.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanFinding(row rowScanner) (StoredFinding, error) {
	var (
		f                                 StoredFinding
		cves, sources                     pq.StringArray
		cvss, epss, epssPct, risk         sql.NullFloat64
		resolvedAt, kevDue, sla, enriched sql.NullTime
	)
	err := row.Scan(
		&f.ID, &f.Fingerprint, &f.Kind, &f.AssetType, &f.Asset, &f.VulnID, &cves, &f.Component, &f.Location,
		&f.InstalledVersion, &f.FixedVersion, &f.Title, &f.Description, &f.Severity, &cvss, &f.Status,
		&f.FirstSeen, &f.LastSeen, &resolvedAt,
		&epss, &epssPct, &f.KEV, &kevDue, &risk, &sla, &enriched,
		&sources,
	)
	if err != nil {
		return StoredFinding{}, err
	}
	// Empty slices, not nil ones, so the JSON says [] rather than null.
	f.CVEs = append([]string{}, cves...)
	f.Sources = append([]string{}, sources...)
	f.CVSS = floatPtr(cvss)
	f.EPSS = floatPtr(epss)
	f.EPSSPercentile = floatPtr(epssPct)
	f.RiskScore = floatPtr(risk)
	f.ResolvedAt = timePtr(resolvedAt)
	f.SLADue = timePtr(sla)
	f.EnrichedAt = timePtr(enriched)
	if kevDue.Valid {
		f.KEVDueDate = kevDue.Time.Format(time.DateOnly)
	}
	return f, nil
}

func floatPtr(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	return &n.Float64
}

func timePtr(n sql.NullTime) *time.Time {
	if !n.Valid {
		return nil
	}
	return &n.Time
}

// GetFinding returns one finding by ID, or ErrNotFound.
func (p *Postgres) GetFinding(ctx context.Context, id int64) (StoredFinding, error) {
	f, err := scanFinding(p.db.QueryRowContext(ctx,
		`SELECT `+findingColumns+` FROM findings f WHERE f.id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return StoredFinding{}, ErrNotFound
	}
	return f, err
}

// ListFindings returns one page of findings, riskiest first, and the total
// number that match the filter.
func (p *Postgres) ListFindings(ctx context.Context, flt Filter) ([]StoredFinding, int, error) {
	// The WHERE clause is assembled from fixed fragments. User input only
	// ever travels as a numbered parameter ($1, $2, ...), never as part of
	// the SQL text, which is what rules out SQL injection.
	var (
		conds []string
		args  []any
	)
	add := func(cond string, arg any) {
		args = append(args, arg)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if flt.Status != "" {
		add("f.status = $%d", flt.Status)
	}
	if len(flt.Severities) > 0 {
		add("f.severity = ANY($%d)", pq.Array(flt.Severities))
	}
	if flt.Asset != "" {
		add("f.asset = $%d", flt.Asset)
	}
	if flt.CVE != "" {
		add("$%d = ANY(f.cves)", strings.ToUpper(flt.CVE))
	}
	if flt.Source != "" {
		add("EXISTS (SELECT 1 FROM sightings s WHERE s.finding_id = f.id AND s.source = $%d)", flt.Source)
	}
	if flt.MinRisk != nil {
		add("f.risk_score >= $%d", *flt.MinRisk)
	}
	if flt.KEVOnly {
		conds = append(conds, "f.kev")
	}
	if flt.CurrentSince != nil {
		add(currentImageCondition, *flt.CurrentSince)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := p.db.QueryRowContext(ctx, `SELECT count(*) FROM findings f `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count findings: %w", err)
	}

	args = append(args, flt.Limit, flt.Offset)
	query := `SELECT ` + findingColumns + ` FROM findings f ` + where +
		fmt.Sprintf(` ORDER BY f.risk_score DESC NULLS LAST, f.cvss DESC NULLS LAST, f.id LIMIT $%d OFFSET $%d`,
			len(args)-1, len(args))
	rows, err := p.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()

	out := []StoredFinding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// ApplyEnrichment stores threat context for a batch of findings and returns
// how many rows were updated. IDs that no longer exist are skipped.
func (p *Postgres) ApplyEnrichment(ctx context.Context, items []Enrichment, at time.Time) (int, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
		UPDATE findings SET
			epss = $2, epss_percentile = $3, kev = $4, kev_due_date = $5::date,
			risk_score = $6, sla_due = $7, enriched_at = $8
		WHERE id = $1`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	updated := 0
	for _, e := range items {
		res, err := stmt.ExecContext(ctx, e.ID, e.EPSS, e.EPSSPercentile, e.KEV, e.KEVDueDate, e.RiskScore, e.SLADue, at)
		if err != nil {
			return 0, fmt.Errorf("enrich finding %d: %w", e.ID, err)
		}
		n, _ := res.RowsAffected()
		updated += int(n)
	}
	return updated, tx.Commit()
}

// Summary returns the headline counts in a single pass over the table.
// With currentSince set, findings on image digests not scanned since then
// are left out of the counts, and counted as stale images instead.
func (p *Postgres) Summary(ctx context.Context, now time.Time, currentSince *time.Time) (Summary, error) {
	s := Summary{OpenBySeverity: make(map[string]int)}
	var crit, high, med, low, info int
	err := p.db.QueryRowContext(ctx, `
		SELECT
			count(*) FILTER (WHERE status = 'open'),
			count(*) FILTER (WHERE status = 'resolved'),
			count(*) FILTER (WHERE status = 'open' AND severity = 'critical'),
			count(*) FILTER (WHERE status = 'open' AND severity = 'high'),
			count(*) FILTER (WHERE status = 'open' AND severity = 'medium'),
			count(*) FILTER (WHERE status = 'open' AND severity = 'low'),
			count(*) FILTER (WHERE status = 'open' AND severity = 'info'),
			count(*) FILTER (WHERE status = 'open' AND kev),
			count(*) FILTER (WHERE status = 'open' AND sla_due < $1),
			count(*) FILTER (WHERE status = 'open' AND enriched_at IS NULL),
			count(DISTINCT (asset_type, asset)) FILTER (WHERE status = 'open')
		FROM findings f
		WHERE $2::timestamptz IS NULL OR (f.asset_type <> 'image' OR strpos(f.asset, '@') = 0 OR EXISTS (
			SELECT 1 FROM scan_assets sa JOIN scans s ON s.id = sa.scan_id
			WHERE sa.asset_type = f.asset_type AND sa.asset = f.asset AND s.received_at >= $2))`, now, currentSince,
	).Scan(&s.Open, &s.Resolved, &crit, &high, &med, &low, &info, &s.OpenKEV, &s.Overdue, &s.Unenriched, &s.AffectedAssets)
	if err != nil {
		return Summary{}, fmt.Errorf("summary: %w", err)
	}
	s.OpenBySeverity[string(finding.Critical)] = crit
	s.OpenBySeverity[string(finding.High)] = high
	s.OpenBySeverity[string(finding.Medium)] = med
	s.OpenBySeverity[string(finding.Low)] = low
	s.OpenBySeverity[string(finding.Info)] = info
	if currentSince != nil {
		if s.StaleImageAssets, err = p.staleImageAssets(ctx, *currentSince); err != nil {
			return Summary{}, err
		}
	}
	return s, nil
}
