package state

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Two processes (for example the MCP server and the editor) open the same
// state. A write while the other side holds the write lock must wait, not
// fail with SQLITE_BUSY.
func TestConcurrentWritersWaitForTheLock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "private", "state.db")
	first, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	var mode string
	if err := second.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("expected WAL journal mode, got %q: %v", mode, err)
	}

	tx, err := first.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO hosts (id, environment, ssh_alias, host, port, user,
		identity_file, known_hosts_file, timeout_seconds, created_at)
		VALUES ('a', 'staging', 'a', 'h', 22, 'u', '', '', 10, CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = tx.Commit()
		close(released)
	}()

	// Reads are not blocked by the open write transaction.
	if _, err := second.ListHosts(ctx); err != nil {
		t.Fatalf("read during a write failed: %v", err)
	}
	started := time.Now()
	if err := second.UpsertHost(ctx, Host{Environment: "staging", SSHAlias: "b", Host: "h", User: "u"}); err != nil {
		t.Fatalf("concurrent write failed instead of waiting: %v", err)
	}
	<-released
	if time.Since(started) < 200*time.Millisecond {
		t.Fatal("expected the second writer to wait for the first transaction")
	}
	hosts, err := first.ListHosts(ctx)
	if err != nil || len(hosts) != 2 {
		t.Fatalf("expected both writes to persist: %v %v", hosts, err)
	}
}
