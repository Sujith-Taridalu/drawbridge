package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

func TestSessionsRunWithoutJIT(t *testing.T) {
	p := testStore(t)
	// Every connection the pool opens, not just the first.
	conns := make([]*sql.Conn, 3)
	for i := range conns {
		c, err := p.DB().Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns[i] = c
		var jit string
		if err := c.QueryRowContext(context.Background(), `SHOW jit`).Scan(&jit); err != nil || jit != "off" {
			t.Errorf("connection %d: jit = %q (%v), want off", i, jit, err)
		}
	}
}

// A database URL that does not parse must not come back in the error,
// since the error is logged and the URL can hold a password.
func TestOpenDoesNotEchoTheURL(t *testing.T) {
	_, err := Open(context.Background(), "postgres://drawbridge:s3cret-pw@db.example:notaport/drawbridge")
	if err == nil || strings.Contains(err.Error(), "s3cret-pw") {
		t.Fatalf("err = %v", err)
	}
}
