package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
	"time"
)

type memEntry struct {
	mode os.FileMode
	data []byte
}

// memFS emulates the SFTP semantics the broker relies on: Lstat does not
// follow links, O_EXCL create, and rename refuses to replace a target.
type memFS struct {
	entries     map[string]*memEntry
	failWrite   bool
	failRename  bool
	renameCalls int
}

func newMemFS() *memFS {
	return &memFS{entries: map[string]*memEntry{"/": {mode: fs.ModeDir | 0755}}}
}

type memInfo struct {
	name string
	mode os.FileMode
	size int64
}

func (i memInfo) Name() string       { return i.name }
func (i memInfo) Size() int64        { return i.size }
func (i memInfo) Mode() os.FileMode  { return i.mode }
func (i memInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (i memInfo) IsDir() bool        { return i.mode.IsDir() }
func (i memInfo) Sys() any           { return nil }

func (m *memFS) Lstat(name string) (os.FileInfo, error) {
	entry, ok := m.entries[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return memInfo{name: path.Base(name), mode: entry.mode, size: int64(len(entry.data))}, nil
}

func (m *memFS) Mkdir(name string) error {
	if _, ok := m.entries[name]; ok {
		return os.ErrExist
	}
	m.entries[name] = &memEntry{mode: fs.ModeDir | 0755}
	return nil
}

func (m *memFS) Chmod(name string, mode os.FileMode) error {
	entry, ok := m.entries[name]
	if !ok {
		return os.ErrNotExist
	}
	entry.mode = entry.mode&fs.ModeType | mode
	return nil
}

func (m *memFS) CreateExclusive(name string) (remoteFile, error) {
	if _, ok := m.entries[name]; ok {
		return nil, os.ErrExist
	}
	entry := &memEntry{mode: 0644}
	m.entries[name] = entry
	return &memFile{fs: m, entry: entry}, nil
}

func (m *memFS) Rename(oldName, newName string) error {
	m.renameCalls++
	if m.failRename {
		return errors.New("injected rename failure")
	}
	if _, ok := m.entries[newName]; ok {
		return os.ErrExist
	}
	m.entries[newName] = m.entries[oldName]
	delete(m.entries, oldName)
	return nil
}

func (m *memFS) Remove(name string) error {
	if _, ok := m.entries[name]; !ok {
		return os.ErrNotExist
	}
	delete(m.entries, name)
	return nil
}

type memFile struct {
	fs    *memFS
	entry *memEntry
}

func (f *memFile) Write(value []byte) (int, error) {
	if f.fs.failWrite {
		return 0, errors.New("injected write failure")
	}
	f.entry.data = append(f.entry.data, value...)
	return len(value), nil
}

func (f *memFile) Chmod(mode os.FileMode) error {
	f.entry.mode = mode
	return nil
}

func (f *memFile) Close() error { return nil }

var request = ProvisionRequest{Project: "shop", Environment: "staging", Service: "api", Name: "DB_PASSWORD", Version: "v1"}

const value = "correct horse battery staple"

func (m *memFS) tempFiles() []string {
	var names []string
	for name := range m.entries {
		if strings.HasPrefix(path.Base(name), ".secret-") {
			names = append(names, name)
		}
	}
	return names
}

func TestProvisionWritesPrivateFileAtomically(t *testing.T) {
	memory := newMemFS()
	receipt, err := provision(memory, request, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	target, _ := request.TargetPath()
	entry := memory.entries[target]
	if entry == nil || string(entry.data) != value || entry.mode.Perm() != 0600 {
		t.Fatalf("unexpected secret file: %#v", entry)
	}
	for dir := path.Dir(target); dir != "/srv"; dir = path.Dir(dir) {
		if memory.entries[dir].mode.Perm() != 0700 {
			t.Fatalf("directory %s is not private: %v", dir, memory.entries[dir].mode)
		}
	}
	if len(memory.tempFiles()) != 0 || memory.renameCalls != 1 {
		t.Fatalf("expected one atomic activation without leftovers: %v", memory.tempFiles())
	}
	if receipt.Digest != ReferenceDigest(target) || receipt.Version != "v1" {
		t.Fatalf("unexpected receipt: %#v", receipt)
	}
	encoded, _ := json.Marshal(receipt)
	if bytes.Contains(encoded, []byte(value)) {
		t.Fatal("receipt contains the secret value")
	}
}

func TestProvisionRefusesToOverwriteExistingVersion(t *testing.T) {
	memory := newMemFS()
	if _, err := provision(memory, request, []byte(value)); err != nil {
		t.Fatal(err)
	}
	if _, err := provision(memory, request, []byte("replacement")); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected existing version to be protected, got %v", err)
	}
	target, _ := request.TargetPath()
	if string(memory.entries[target].data) != value {
		t.Fatal("existing secret version was modified")
	}
}

func TestProvisionCleansUpAfterFailures(t *testing.T) {
	for name, inject := range map[string]func(*memFS){
		"write":  func(m *memFS) { m.failWrite = true },
		"rename": func(m *memFS) { m.failRename = true },
	} {
		t.Run(name, func(t *testing.T) {
			memory := newMemFS()
			inject(memory)
			_, err := provision(memory, request, []byte(value))
			if err == nil {
				t.Fatal("expected injected failure")
			}
			if strings.Contains(err.Error(), value) {
				t.Fatal("error message contains the secret value")
			}
			if len(memory.tempFiles()) != 0 {
				t.Fatalf("staging file left behind: %v", memory.tempFiles())
			}
			target, _ := request.TargetPath()
			if _, ok := memory.entries[target]; ok {
				t.Fatal("target activated despite failure")
			}
		})
	}
}

func TestProvisionRejectsUnsafeDirectoryTree(t *testing.T) {
	memory := newMemFS()
	memory.entries["/srv"] = &memEntry{mode: fs.ModeDir | 0755}
	memory.entries["/srv/vps-pilot"] = &memEntry{mode: fs.ModeSymlink | 0777}
	if _, err := provision(memory, request, []byte(value)); err == nil {
		t.Fatal("expected symlinked secret root to be rejected")
	}
	memory = newMemFS()
	memory.entries["/srv"] = &memEntry{mode: fs.ModeDir | 0755}
	memory.entries["/srv/vps-pilot"] = &memEntry{mode: fs.ModeDir | 0755}
	if _, err := provision(memory, request, []byte(value)); err == nil || !strings.Contains(err.Error(), "too broad") {
		t.Fatalf("expected group/world-accessible secret root to be rejected, got %v", err)
	}
}

func TestRevokeRemovesOnlyRegularFiles(t *testing.T) {
	memory := newMemFS()
	if _, err := provision(memory, request, []byte(value)); err != nil {
		t.Fatal(err)
	}
	target, _ := request.TargetPath()
	if err := revoke(memory, target); err != nil {
		t.Fatal(err)
	}
	if _, ok := memory.entries[target]; ok {
		t.Fatal("secret file still present after revoke")
	}
	memory.entries[target] = &memEntry{mode: fs.ModeSymlink | 0777}
	if err := revoke(memory, target); err == nil {
		t.Fatal("expected symlink revoke target to be rejected")
	}
}

func TestBrokerPathHelpersAgree(t *testing.T) {
	target, err := TargetPathFor("shop", "staging", "api", "DB_PASSWORD", "v2")
	if err != nil {
		t.Fatal(err)
	}
	if !IsManagedSecretPath(target) || !strings.HasPrefix(target, SecretRoot+"/") {
		t.Fatalf("unexpected managed path %q", target)
	}
	if _, err := TargetPathFor("shop", "staging", "api", "../x", "v2"); err == nil {
		t.Fatal("expected traversal in secret name to be rejected")
	}
}
