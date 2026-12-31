package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// Actor is who asked for something, as the audit log records it.
type Actor struct {
	ID        string // the caller's SPIFFE ID
	RequestID string // the API's request ID, which finds the request in the logs
}

// Event is one entry for the audit log (migration 006).
type Event struct {
	Kind    string // scan.ingested, waiver.revoked, admission.denied, ...
	By      Actor
	Subject string // what it is about: "scan 12", "waiver 3", a route
	// Details is marshalled to JSON. It holds identifiers and counts, never
	// a report's contents: the log is read by auditors, kept for good, and
	// cannot be edited to take something out.
	Details any
}

// AuditEvent is an event as the chain holds it, in the form a verifier
// hashes: At and Details are the exact text that went into the hash.
type AuditEvent struct {
	Seq       int64  `json:"seq"`
	At        string `json:"at"`
	Kind      string `json:"kind"`
	Actor     string `json:"actor"`
	RequestID string `json:"request_id"`
	Subject   string `json:"subject"`
	Details   string `json:"details"`
	PrevHash  string `json:"prev_hash"` // hex
	Hash      string `json:"hash"`      // hex
}

// AuditHead is the latest event's place in the chain: what a verifier
// keeps as its anchor. An empty log has seq 0 and a hash of zeros.
type AuditHead struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// maxEventDetails matches the table's limit, so an oversized event fails
// here with a clear error instead of as a constraint violation.
const maxEventDetails = 64 << 10

// How long a write waits for the chain lock. An action's own event (an
// ingest, a waiver) waits a few seconds: giving up throws the action away.
// An event recorded beside an answer (a denial) waits 100 ms: the answer
// must not wait for the log (docs/DESIGN.md, "Audit log").
const (
	actionLockWait = "5s"
	sideLockWait   = "100ms"
)

// insertEvent adds ev to the chain inside tx. The trigger fills in the
// sequence number, time and hashes, and holds the chain lock from here
// until tx ends.
func insertEvent(ctx context.Context, tx *sql.Tx, ev Event, lockWait string) error {
	details, err := json.Marshal(ev.Details)
	if err != nil {
		return fmt.Errorf("audit details: %w", err)
	}
	if len(details) > maxEventDetails {
		return fmt.Errorf("audit details are %d bytes; the limit is %d", len(details), maxEventDetails)
	}
	// set_config with true is SET LOCAL: this transaction only.
	if _, err := tx.ExecContext(ctx, `SELECT set_config('lock_timeout', $1, true)`, lockWait); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit_events (kind, actor, request_id, subject, details) VALUES ($1, $2, $3, $4, $5)`,
		ev.Kind, ev.By.ID, ev.By.RequestID, ev.Subject, string(details))
	return err
}

// commitWithAudit records ev and commits tx. It is how every action that
// changes something records itself: in the same transaction, so the event
// exists exactly when the change does, and last, so the chain lock is held
// only while the transaction commits. A long ingest that took the lock
// first would hold up every other event, deploy denials included, for as
// long as it ran (the phase 5 spike measured 4.4 s waits).
func commitWithAudit(ctx context.Context, tx *sql.Tx, ev Event) error {
	if err := insertEvent(ctx, tx, ev, actionLockWait); err != nil {
		return fmt.Errorf("record %s: %w", ev.Kind, err)
	}
	return tx.Commit()
}

// AppendAudit records an event that goes with no change of its own: a
// deploy denial, a refused request. It is its own short transaction and
// gives up after 100 ms waiting for the chain lock.
func (p *Postgres) AppendAudit(ctx context.Context, ev Event) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertEvent(ctx, tx, ev, sideLockWait); err != nil {
		return fmt.Errorf("record %s: %w", ev.Kind, err)
	}
	return tx.Commit()
}

// AuditEvents returns up to limit events after seq after, oldest first.
func (p *Postgres) AuditEvents(ctx context.Context, after int64, limit int) ([]AuditEvent, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT seq, audit_time(at), kind, actor, request_id, subject, details,
			encode(prev_hash, 'hex'), encode(hash, 'hex')
		FROM audit_events WHERE seq > $1 ORDER BY seq LIMIT $2`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("audit events: %w", err)
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.Seq, &e.At, &e.Kind, &e.Actor, &e.RequestID, &e.Subject, &e.Details,
			&e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditHead returns the latest event's sequence number and hash.
func (p *Postgres) AuditHead(ctx context.Context) (AuditHead, error) {
	var h AuditHead
	err := p.db.QueryRowContext(ctx, `SELECT seq, encode(hash, 'hex') FROM audit_events ORDER BY seq DESC LIMIT 1`).
		Scan(&h.Seq, &h.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditHead{Hash: zeroHash}, nil
	}
	return h, err
}

// zeroHash is the first event's prev_hash, and an empty log's head.
const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"
