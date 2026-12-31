package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/lib/pq"
)

// The API's role reads and writes rows and nothing more.
func TestRuntimeRoleCannotChangeTheSchema(t *testing.T) {
	p := testStore(t)
	ctx := context.Background()
	conn, err := p.DB().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var user string
	if err := conn.QueryRowContext(ctx, `SELECT current_user`).Scan(&user); err != nil || user != "drawbridge_api" {
		t.Fatalf("current_user = %q (%v): the test would prove nothing", user, err)
	}
	for _, stmt := range []string{
		`CREATE TABLE probe (x int)`,
		`ALTER TABLE findings ADD COLUMN probe int`,
		`CREATE INDEX probe ON findings (title)`,
		`DROP TABLE waivers`,
		`TRUNCATE findings`,
		`INSERT INTO schema_migrations (version) VALUES ('999_probe.sql')`,
		`DELETE FROM schema_migrations`,
	} {
		_, err := conn.ExecContext(ctx, stmt)
		var pqErr *pq.Error
		// 42501, insufficient_privilege, is also the code of "must be owner".
		if !errors.As(err, &pqErr) || pqErr.Code != "42501" {
			t.Errorf("%s: err = %v, want permission denied", stmt, err)
		}
	}
}

// Pending names exactly what Migrate has still to apply, including on a
// database that has never been migrated.
func TestPendingListsWhatMigrateHasNotApplied(t *testing.T) {
	owner := ownerStore(t)
	ctx := context.Background()
	name := fmt.Sprintf("drawbridge_pending_%d", time.Now().UnixNano())
	if _, err := owner.DB().ExecContext(ctx, `CREATE DATABASE `+pq.QuoteIdentifier(name)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		owner.DB().ExecContext(context.Background(), `DROP DATABASE `+pq.QuoteIdentifier(name)+` WITH (FORCE)`)
	})
	u, err := url.Parse(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	fresh, err := Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()

	all, err := migrationNames()
	if err != nil || len(all) < 5 {
		t.Fatalf("migrationNames = %v, %v", all, err)
	}
	if got, err := Pending(ctx, fresh.DB()); err != nil || !slices.Equal(got, all) {
		t.Fatalf("never migrated: Pending = %v, %v; want %v", got, err, all)
	}
	if err := Migrate(ctx, fresh.DB()); err != nil {
		t.Fatal(err)
	}
	if got, err := Pending(ctx, fresh.DB()); err != nil || len(got) != 0 {
		t.Fatalf("migrated: Pending = %v, %v; want none", got, err)
	}
	last := all[len(all)-1]
	if _, err := fresh.DB().ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = $1`, last); err != nil {
		t.Fatal(err)
	}
	if got, err := Pending(ctx, fresh.DB()); err != nil || !slices.Equal(got, []string{last}) {
		t.Fatalf("one forgotten: Pending = %v, %v; want [%s]", got, err, last)
	}
	// Unable to ask is an error, never "nothing pending": the API would
	// then serve against a schema it has not checked.
	fresh.Close()
	if got, err := Pending(ctx, fresh.DB()); err == nil {
		t.Fatalf("closed pool: Pending = %v, want an error", got)
	}
}
