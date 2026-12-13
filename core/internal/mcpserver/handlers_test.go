package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/primus-oem/vps-pilot/core/internal/application"
	"github.com/primus-oem/vps-pilot/core/internal/state"
)

const handlerManifest = `apiVersion: vpspilot.dev/v1alpha1
kind: Application
metadata:
  name: mcp-test
environments:
  staging:
    hosts: [staging]
    allowedRegistries: [registry.example.test]
hosts:
  staging:
    sshAlias: staging-ssh
    allowedRoot: /srv/apps/mcp
    hostKeyRef: known_hosts/staging
services:
  database:
    stateful: true
    image:
      registry: registry.example.test/acme/postgres
      digest: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    health:
      type: compose
      urlRef: db
    deploy:
      driver: compose
      project: mcp
      file: /srv/apps/mcp/compose.yaml
      service: postgres
      hosts: [staging]
`

func handlerStore(t *testing.T) *state.Store {
	t.Helper()
	ctx := context.Background()
	store, err := state.Open(ctx, filepath.Join(t.TempDir(), "private", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	dir := t.TempDir()
	knownHosts := filepath.Join(dir, "known_hosts")
	identity := filepath.Join(dir, "id_test")
	if err := os.WriteFile(knownHosts, []byte("staging-ssh ssh-ed25519 AAAATEST\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identity, []byte("placeholder"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	if err := store.UpsertHost(ctx, state.Host{
		Environment: "staging", SSHAlias: "staging-ssh", Host: "127.0.0.1", User: "deploy",
		IdentityFile: identity, KnownHostsFile: knownHosts, Port: 22, TimeoutSeconds: 10,
	}); err != nil {
		t.Fatal(err)
	}
	manifest, err := application.Parse([]byte(handlerManifest))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(manifest)
	if err := store.SaveApplication(ctx, state.Application{
		ID: "mcp-test", Name: "mcp-test", Digest: application.ManifestDigest(manifest), Manifest: string(encoded),
	}); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestPlanToolAcceptsOverridesAndStatusReportsThem(t *testing.T) {
	ctx := context.Background()
	store := handlerStore(t)
	_, plan, err := createApplicationReleasePlan(ctx, nil, releasePlanInput{
		ID: "mcp-test", Environment: "staging", Services: []string{"database"},
		AllowStateful: []string{"database"}, BackupReference: "snap-42",
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Risk.Level != "critical" || plan.Overrides == nil || plan.Overrides.BackupReference != "snap-42" {
		t.Fatalf("expected critical override plan: %#v", plan.Risk)
	}
	_, status, err := getReleaseStatus(ctx, nil, releaseDigestInput{Digest: plan.Digest}, store)
	if err != nil || status.Status != "ok" {
		t.Fatalf("unexpected status: %#v %v", status, err)
	}
	if status.Release.Phase != "planned" || !status.Release.Overrides || status.Release.Approval.State != "none" {
		t.Fatalf("unexpected release status: %#v", status.Release)
	}
	encoded, _ := json.Marshal(status)
	if strings.Contains(string(encoded), "APPROVE") {
		t.Fatal("status output must not hand the approval phrase to the model")
	}
}

func TestPlanToolRejectsOverrideWithoutBackup(t *testing.T) {
	_, _, err := createApplicationReleasePlan(context.Background(), nil, releasePlanInput{
		ID: "mcp-test", Environment: "staging", Services: []string{"database"},
		AllowStateful: []string{"database"},
	}, handlerStore(t))
	if err == nil || !strings.Contains(err.Error(), "backup reference") {
		t.Fatalf("expected backup reference requirement, got %v", err)
	}
}

func TestStatusToolReportsUnknownPlan(t *testing.T) {
	_, status, err := getReleaseStatus(context.Background(), nil, releaseDigestInput{Digest: "sha256:missing"}, handlerStore(t))
	if err != nil || status.Status != "error" {
		t.Fatalf("expected structured error, got %#v %v", status, err)
	}
}
