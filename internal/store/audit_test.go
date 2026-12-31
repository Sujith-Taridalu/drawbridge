package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// hashOf recomputes an event's hash in Go, independently of the SQL that
// made it, for these tests. The verifier people run is the CLI's
// (python/drawbridge/audit.py); testdata/audit_vector.json pins all three.
func hashOf(t *testing.T, e AuditEvent) string {
	t.Helper()
	prev, err := hex.DecodeString(e.PrevHash)
	if err != nil {
		t.Fatalf("seq %d: prev_hash is not hex", e.Seq)
	}
	h := sha256.New()
	binary.Write(h, binary.BigEndian, e.Seq)
	for _, f := range []string{e.At, e.Kind, e.Actor, e.RequestID, e.Subject, e.Details} {
		binary.Write(h, binary.BigEndian, uint32(len(f)))
		h.Write([]byte(f))
	}
	h.Write(prev)
	return hex.EncodeToString(h.Sum(nil))
}

// checkChain fails the test unless events continue the chain from
// (seq, hash) without a gap, a broken link or a wrong hash.
func checkChain(t *testing.T, events []AuditEvent, seq int64, hash string) {
	t.Helper()
	for _, e := range events {
		switch {
		case e.Seq != seq+1:
			t.Fatalf("after seq %d comes seq %d", seq, e.Seq)
		case e.PrevHash != hash:
			t.Fatalf("seq %d does not link to seq %d", e.Seq, seq)
		case hashOf(t, e) != e.Hash:
			t.Fatalf("seq %d: hash does not match its fields", e.Seq)
		}
		seq, hash = e.Seq, e.Hash
	}
}

// since returns every event after head.
func since(t *testing.T, p *Postgres, head AuditHead) []AuditEvent {
	t.Helper()
	events, err := p.AuditEvents(context.Background(), head.Seq, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func head(t *testing.T, p *Postgres) AuditHead {
	t.Helper()
	h, err := p.AuditHead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestAuditHashMatchesTheVector(t *testing.T) {
	p := testStore(t)
	raw, err := os.ReadFile("testdata/audit_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v AuditEvent
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := p.DB().QueryRowContext(context.Background(), `
		SELECT encode(audit_hash($1, $2, $3, $4, $5, $6, $7, decode($8, 'hex')), 'hex')`,
		v.Seq, v.At, v.Kind, v.Actor, v.RequestID, v.Subject, v.Details, v.PrevHash).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != v.Hash {
		t.Errorf("SQL audit_hash = %s, want %s", got, v.Hash)
	}
	if h := hashOf(t, v); h != v.Hash {
		t.Errorf("Go hash = %s, want %s", h, v.Hash)
	}
}

// Every action that changes something records itself, with who asked and
// the request, and an action that changes nothing records nothing.
func TestEveryActionRecordsItsEvent(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	start := head(t, p)
	op := Actor{ID: "spiffe://drawbridge.internal/operator/kubernetes-admin", RequestID: "req-1"}

	in := ScanInput{
		Source: "trivy", IdempotencyKey: "ci-run-1", PayloadSHA256: strings.Repeat("ab", 32), ReceivedAt: t0,
		Assets: []finding.Asset{image}, Covered: []finding.Kind{finding.KindVulnerability},
		Findings:   []finding.Finding{vuln(image, "CVE-2024-1", "openssl", finding.High)},
		UploadedBy: op.ID, RequestID: op.RequestID,
	}
	sum, err := p.IngestScan(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.IngestScan(ctx, in); err != nil || !again.Duplicate {
		t.Fatalf("replay: %+v, %v", again, err)
	}
	var id int64
	p.DB().QueryRowContext(ctx, `SELECT id FROM findings LIMIT 1`).Scan(&id)
	if _, err := p.ApplyEnrichment(ctx, []Enrichment{{ID: id, RiskScore: 10, SLADue: t0}}, t0, op); err != nil {
		t.Fatal(err)
	}
	w, err := p.CreateWaiver(ctx, adhoc(), op, t0)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second revoke changes nothing
		if _, err := p.RevokeWaiver(ctx, w.ID, op, t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.SyncWaiverFile(ctx, []WaiverInput{fileWaiver("W-0001", "CVE-2024-1")},
		WaiverFileSource{By: op, Commit: commitA}, t0); err != nil {
		t.Fatal(err)
	}

	events := since(t, p, start)
	want := []struct{ kind, subject, detail string }{
		{"scan.ingested", fmt.Sprintf("scan %d", sum.ScanID), `"payload_sha256":"` + in.PayloadSHA256 + `"`},
		{"enrichment.applied", "findings", `"updated":1`},
		{"waiver.created", fmt.Sprintf("waiver %d", w.ID), `"vuln_id":"CVE-2023-4911"`},
		{"waiver.revoked", fmt.Sprintf("waiver %d", w.ID), fmt.Sprintf(`"waiver_id":%d`, w.ID)},
		{"waivers.file_synced", "waiver file", `"commit":"` + commitA + `"`},
	}
	if len(events) != len(want) {
		t.Fatalf("recorded %d events, want %d: %+v", len(events), len(want), events)
	}
	for i, e := range events {
		if e.Kind != want[i].kind || e.Subject != want[i].subject || !strings.Contains(e.Details, want[i].detail) ||
			e.Actor != op.ID || e.RequestID != op.RequestID {
			t.Errorf("event %d = %+v, want %s on %q with %s", i, e, want[i].kind, want[i].subject, want[i].detail)
		}
	}
	checkChain(t, events, start.Seq, start.Hash)
	if h := head(t, p); h.Seq != events[len(events)-1].Seq || h.Hash != events[len(events)-1].Hash {
		t.Errorf("head = %+v, want the last event", h)
	}
}

// The event and the action stand or fall together: an ingest whose event
// cannot be written is not ingested.
func TestAnActionWithoutItsEventIsRolledBack(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	start := head(t, p)
	in := ScanInput{
		Source: "trivy", PayloadSHA256: strings.Repeat("cd", 32), ReceivedAt: t0,
		Assets: []finding.Asset{image}, Covered: []finding.Kind{finding.KindVulnerability},
		Findings: []finding.Finding{vuln(image, "CVE-2024-2", "zlib", finding.High)},
		// Over the table's 2,048-character limit, so the event's insert fails.
		UploadedBy: "spiffe://drawbridge.internal/" + strings.Repeat("x", 2048),
	}
	if _, err := p.IngestScan(ctx, in); err == nil {
		t.Fatal("an ingest whose audit event failed was committed")
	}
	var scans int
	p.DB().QueryRowContext(ctx, `SELECT count(*) FROM scans`).Scan(&scans)
	if scans != 0 || len(since(t, p, start)) != 0 {
		t.Errorf("after a failed event: %d scans, %d events; want none", scans, len(since(t, p, start)))
	}
}

// The API's role may read the log and add to it, nothing more: no edits,
// no deletes, no choosing its own sequence number or hash, and no way
// around the triggers.
func TestAPIRoleCannotRewriteTheLog(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	if err := p.AppendAudit(ctx, Event{Kind: "test.event", By: Actor{ID: "spiffe://t/a"}, Details: map[string]int{}}); err != nil {
		t.Fatal(err)
	}
	conn, err := p.DB().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, stmt := range []string{
		`UPDATE audit_events SET details = '{}'`,
		`DELETE FROM audit_events`,
		`TRUNCATE audit_events`,
		`INSERT INTO audit_events (seq, kind, actor, request_id, subject, details, at, prev_hash, hash)
			VALUES (1, 'test.event', '', '', '', '{}', now(), '\x00', '\x00')`,
		`ALTER TABLE audit_events DISABLE TRIGGER audit_chain`,
		`SET session_replication_role = replica`,
		`CREATE OR REPLACE FUNCTION public.audit_hash(bigint, text, text, text, text, text, text, bytea)
			RETURNS bytea LANGUAGE sql AS 'SELECT ''\x00''::bytea'`,
	} {
		_, err := conn.ExecContext(ctx, stmt)
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || pqErr.Code != "42501" {
			t.Errorf("%s: err = %v, want permission denied", strings.Fields(stmt)[0], err)
		}
	}

	// A temporary table of the same name, which would come first on the
	// session's search path, does not fool the trigger into linking to a
	// row of the session's choosing.
	before := head(t, p)
	if _, err := conn.ExecContext(ctx, `CREATE TEMP TABLE audit_events (seq bigint, hash bytea)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO pg_temp.audit_events VALUES (999, sha256('forged'))`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `
		INSERT INTO public.audit_events (kind, actor, request_id, subject, details)
		VALUES ('test.event', 'spiffe://t/a', '', '', '{}')`); err != nil {
		t.Fatal(err)
	}
	after := since(t, p, before)
	if len(after) != 1 {
		t.Fatalf("events = %+v", after)
	}
	checkChain(t, after, before.Seq, before.Hash)
}

// The owner is stopped by the triggers. It could drop them; that, and the
// superuser, is what the hashes and an outside anchor are for.
func TestOwnerIsStoppedByTheTriggers(t *testing.T) {
	owner := ownerStore(t)
	ctx := context.Background()
	if err := owner.AppendAudit(ctx, Event{Kind: "test.event", Details: map[string]int{}}); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{`UPDATE audit_events SET details = '{}'`, `DELETE FROM audit_events`, `TRUNCATE audit_events`} {
		if _, err := owner.DB().ExecContext(ctx, stmt); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s as the owner: err = %v, want append-only", stmt, err)
		}
	}
}

// Concurrent writers get one sequence each, in one unbroken chain.
func TestChainHoldsUnderConcurrentWriters(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	start := head(t, p)
	var wg sync.WaitGroup
	errs := make(chan error, 8*25)
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 25 {
				errs <- p.AppendAudit(ctx, Event{Kind: "test.event", By: Actor{ID: fmt.Sprintf("spiffe://t/%d", g)},
					Subject: fmt.Sprint(i), Details: map[string]int{"i": i}})
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	events := since(t, p, start)
	if len(events) != 200 {
		t.Fatalf("recorded %d events, want 200", len(events))
	}
	checkChain(t, events, start.Seq, start.Hash)
}

// An event recorded beside an answer gives up quickly when the chain lock
// is held; an action's own event waits longer for it.
func TestLockWaits(t *testing.T) {
	p := testStore(t)
	owner := ownerStore(t)
	ctx := context.Background()
	hold := func(d time.Duration) {
		t.Helper()
		tx, err := owner.DB().BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(727003)`); err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(d, func() { tx.Rollback() })
	}

	hold(2 * time.Second)
	began := time.Now()
	err := p.AppendAudit(ctx, Event{Kind: "admission.denied", Details: map[string]int{}})
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "55P03" || time.Since(began) > time.Second {
		t.Errorf("side event with the lock held: err = %v after %v, want lock_not_available within a second", err, time.Since(began))
	}
	time.Sleep(2 * time.Second)

	hold(500 * time.Millisecond)
	if _, err := p.CreateWaiver(ctx, adhoc(), Actor{ID: operator}, t0); err != nil {
		t.Errorf("an action waiting half a second for the lock failed: %v", err)
	}
}

func TestEventDetailsAreBounded(t *testing.T) {
	p := testStore(t)
	start := head(t, p)
	err := p.AppendAudit(context.Background(), Event{Kind: "test.event", Details: strings.Repeat("x", maxEventDetails)})
	if err == nil || len(since(t, p, start)) != 0 {
		t.Errorf("oversized details: err = %v, events %d", err, len(since(t, p, start)))
	}
}
