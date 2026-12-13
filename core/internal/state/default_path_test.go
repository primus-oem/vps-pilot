package state

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestStateDirectoryOverrideIsUsedAndPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profile")
	t.Setenv(StateDirEnv, dir)
	path, err := DefaultPath()
	if err != nil || path != filepath.Join(dir, "state.db") {
		t.Fatalf("unexpected default path %q: %v", path, err)
	}
	store, err := OpenDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected private state directory: %v %v", info, err)
	}
}

func TestStateDirectoryOverrideMustBeAbsolute(t *testing.T) {
	t.Setenv(StateDirEnv, "relative/dir")
	if _, err := DefaultPath(); err == nil {
		t.Fatal("expected a relative override to be rejected")
	}
}
