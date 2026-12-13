package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/primus-oem/vps-pilot/core/internal/application"
	"github.com/primus-oem/vps-pilot/core/internal/approval"
	"github.com/primus-oem/vps-pilot/core/internal/planning"
	"github.com/primus-oem/vps-pilot/core/internal/secrets"
	"github.com/primus-oem/vps-pilot/core/internal/state"
)

const digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

const policyManifest = `apiVersion: vpspilot.dev/v1alpha1
kind: Application
metadata:
  name: shop
environments:
  staging:
    hosts: [staging]
    allowedRegistries: [registry.example.test]
hosts:
  staging:
    sshAlias: staging-ssh
    allowedRoot: /srv/apps/shop
    hostKeyRef: known_hosts/staging
services:
  database:
    stateful: true
    image:
      registry: registry.example.test/acme/postgres
      digest: ` + digestB + `
    health:
      type: compose
      urlRef: database-health
    deploy:
      driver: compose
      project: shop
      file: /srv/apps/shop/compose.yaml
      service: postgres
      hosts: [staging]
  api:
    image:
      registry: registry.example.test/acme/api
      digest: ` + digestA + `
    health:
      type: compose
      urlRef: api-health
    secrets:
      DB_PASSWORD:
        ref: secret://shop/staging/db-password
        injection: file
    deploy:
      driver: compose
      project: shop
      file: /srv/apps/shop/compose.yaml
      service: api
      hosts: [staging]
    dependsOn: [database]
`

const secretValue = "s3cr3t-value-that-must-never-leak"

func secretPath(t *testing.T, version string) string {
	t.Helper()
	target, err := secrets.TargetPathFor("shop", "staging", "api", "DB_PASSWORD", version)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

// composeFor renders a normalized `docker compose config --format json`
// document. apiExtra and dbExtra are spliced into the service objects.
func composeFor(secretFile, apiExtra, dbExtra string) string {
	return `{
  "services": {
    "postgres": {
      "image": "registry.example.test/acme/postgres@` + digestB + `",
      "healthcheck": {"test": ["CMD", "pg_isready"]},
      "volumes": [{"type": "volume", "source": "pgdata", "target": "/var/lib/postgresql/data"}]` + dbExtra + `
    },
    "api": {
      "image": "registry.example.test/acme/api@` + digestA + `",
      "healthcheck": {"test": ["CMD", "/health"]},
      "secrets": [{"source": "db_password", "target": "/run/secrets/db_password"}]` + apiExtra + `
    }
  },
  "secrets": {"db_password": {"name": "shop_db_password", "file": "` + secretFile + `"}}
}`
}

type policyFixture struct {
	store    *state.Store
	remote   *fakeRemote
	executor *Executor
}

func newPolicyFixture(t *testing.T, config string) policyFixture {
	t.Helper()
	ctx := context.Background()
	store, err := state.Open(ctx, filepath.Join(t.TempDir(), "private", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHosts, []byte("staging-ssh ssh-ed25519 AAAATEST\n"), 0600); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(t.TempDir(), "id_test")
	if err := os.WriteFile(identity, []byte("test identity placeholder"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertHost(ctx, state.Host{
		Environment: "staging", SSHAlias: "staging-ssh", Host: "127.0.0.1",
		User: "deploy", IdentityFile: identity, KnownHostsFile: knownHosts, Port: 22, TimeoutSeconds: 10,
	}); err != nil {
		t.Fatal(err)
	}
	manifest, err := application.Parse([]byte(policyManifest))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveApplication(ctx, state.Application{
		ID: "shop", Name: "shop", Digest: application.ManifestDigest(manifest), Manifest: string(encoded),
	}); err != nil {
		t.Fatal(err)
	}
	remote := &fakeRemote{
		config: []byte(config),
		status: []byte(`[{"Service":"postgres","State":"running","Health":"healthy"},{"Service":"api","State":"running","Health":"healthy"}]`),
		secretFiles: map[string]SecretFileInfo{
			secretPath(t, "v1"): {Regular: true, Mode: 0600, Size: int64(len(secretValue)), ModTime: 1700000000},
		},
	}
	return policyFixture{store: store, remote: remote, executor: NewExecutor(store, remote)}
}

func (f policyFixture) bindSecret(t *testing.T, version string) {
	t.Helper()
	if err := f.store.UpsertSecretBinding(context.Background(), state.SecretBinding{
		Application: "shop", Environment: "staging", Host: "staging-ssh", Service: "api",
		Name: "DB_PASSWORD", Reference: secrets.ReferenceDigest(secretPath(t, version)),
		Version: version, Status: "present",
	}); err != nil {
		t.Fatal(err)
	}
}

func (f policyFixture) plan(t *testing.T, services []string, overrides application.ReleaseOverrides) application.ReleasePlan {
	t.Helper()
	plan, err := planning.New(f.store).Create(context.Background(), "shop", "staging", services, overrides)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func (f policyFixture) preflightAndApprove(t *testing.T, plan application.ReleasePlan) application.ReleasePlan {
	t.Helper()
	ctx := context.Background()
	preflighted, err := f.executor.Preflight(ctx, plan.Digest, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if err := approval.ApprovePlan(ctx, f.store, preflighted.Digest, "operator"); err != nil {
		t.Fatal(err)
	}
	return preflighted
}

func TestPlanRequiresProvisionedSecretBinding(t *testing.T) {
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	_, err := planning.New(f.store).Create(context.Background(), "shop", "staging", []string{"api"}, application.ReleaseOverrides{})
	if err == nil || !strings.Contains(err.Error(), "vps-pilot secret bind") {
		t.Fatalf("expected missing secret binding to stop planning with guidance, got %v", err)
	}
}

func TestSecretBoundDeploymentRunsEndToEnd(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	f.bindSecret(t, "v1")
	plan := f.plan(t, []string{"api"}, application.ReleaseOverrides{})
	if len(plan.Secrets) != 1 || plan.Secrets[0].Version != "v1" || plan.Secrets[0].Target != "staging" {
		t.Fatalf("expected secret version to be bound into the plan: %#v", plan.Secrets)
	}
	preflighted := f.preflightAndApprove(t, plan)
	if preflighted.Preflight[0].SecretsDigest == "" {
		t.Fatal("expected secret file evidence in preflight")
	}
	if len(preflighted.Impact) != 1 || strings.Join(preflighted.Impact[0].Secrets, ",") != "DB_PASSWORD@v1" {
		t.Fatalf("expected impact to list the mounted secret: %#v", preflighted.Impact)
	}
	result, err := f.executor.Execute(ctx, preflighted.Digest, "operator")
	if err != nil || result.Status != "ok" {
		t.Fatalf("expected deployment to succeed: %#v %v", result, err)
	}
	assertNoSecretMaterial(t, f.store, preflighted.Digest)
}

func TestPreflightRejectsMissingOrForeignSecretFiles(t *testing.T) {
	cases := map[string]struct {
		config string
		mutate func(*fakeRemote)
		want   string
	}{
		"missing remote file": {
			config: composeFor(secretPath(t, "v1"), "", ""),
			mutate: func(r *fakeRemote) { r.secretFiles = nil },
			want:   "not present",
		},
		"world readable file": {
			config: composeFor(secretPath(t, "v1"), "", ""),
			mutate: func(r *fakeRemote) {
				r.secretFiles[secretPath(t, "v1")] = SecretFileInfo{Regular: true, Mode: 0644}
			},
			want: "private regular file",
		},
		"unbound managed version": {
			config: composeFor(secretPath(t, "v2"), "", ""),
			want:   "did not bind",
		},
		"file outside broker": {
			config: composeFor("/srv/apps/shop/db_password.txt", "", ""),
			want:   "not provided by the VPS Pilot broker",
		},
		"environment sourced secret": {
			config: strings.Replace(composeFor(secretPath(t, "v1"), "", ""), `"file": "`+secretPath(t, "v1")+`"`, `"environment": "DB_PASSWORD"`, 1),
			want:   "must be file-backed",
		},
		"bound secret not mounted": {
			config: strings.Replace(composeFor(secretPath(t, "v1"), "", ""), `,
      "secrets": [{"source": "db_password", "target": "/run/secrets/db_password"}]`, "", 1),
			want: "is not mounted",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPolicyFixture(t, tc.config)
			if tc.mutate != nil {
				tc.mutate(f.remote)
			}
			f.bindSecret(t, "v1")
			plan := f.plan(t, []string{"api"}, application.ReleaseOverrides{})
			_, err := f.executor.Preflight(context.Background(), plan.Digest, "operator")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestRotationAfterApprovalBlocksExecution(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	f.bindSecret(t, "v1")
	preflighted := f.preflightAndApprove(t, f.plan(t, []string{"api"}, application.ReleaseOverrides{}))
	f.bindSecret(t, "v2")
	if _, err := f.executor.Execute(ctx, preflighted.Digest, "operator"); err == nil || !strings.Contains(err.Error(), "changed or was revoked") {
		t.Fatalf("expected rotated secret to invalidate the plan, got %v", err)
	}
	if len(f.remote.upCalls) != 0 {
		t.Fatalf("Compose ran after secret rotation: %#v", f.remote.upCalls)
	}
	// The approval must still be unconsumed: denial happened before authorization.
	approvalState, err := f.store.GetApprovalState(ctx, preflighted.Digest)
	if err != nil || approvalState.State != "active" {
		t.Fatalf("expected approval to remain unconsumed, got %#v %v", approvalState, err)
	}
}

func TestRemoteSecretFileChangeAfterPreflightBlocksExecution(t *testing.T) {
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	f.bindSecret(t, "v1")
	preflighted := f.preflightAndApprove(t, f.plan(t, []string{"api"}, application.ReleaseOverrides{}))
	f.remote.secretFiles[secretPath(t, "v1")] = SecretFileInfo{Regular: true, Mode: 0600, Size: 99, ModTime: 1800000000}
	if _, err := f.executor.Execute(context.Background(), preflighted.Digest, "operator"); err == nil {
		t.Fatal("expected replaced secret file to be rejected")
	}
	if len(f.remote.upCalls) != 0 {
		t.Fatalf("Compose ran after secret file change: %#v", f.remote.upCalls)
	}
}

func TestStatefulServiceRequiresExplicitOverride(t *testing.T) {
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	plan := f.plan(t, []string{"database"}, application.ReleaseOverrides{})
	_, err := f.executor.Preflight(context.Background(), plan.Digest, "operator")
	if err == nil || !strings.Contains(err.Error(), "--allow-stateful database") {
		t.Fatalf("expected stateful denial with override guidance, got %v", err)
	}
}

func TestStatefulOverrideValidation(t *testing.T) {
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	f.bindSecret(t, "v1")
	cases := map[string]struct {
		services  []string
		overrides application.ReleaseOverrides
		want      string
	}{
		"missing backup":      {[]string{"database"}, application.ReleaseOverrides{StatefulServices: []string{"database"}}, "backup reference"},
		"unsafe backup":       {[]string{"database"}, application.ReleaseOverrides{StatefulServices: []string{"database"}, BackupReference: "x; rm -rf /"}, "backup reference"},
		"not selected":        {[]string{"api"}, application.ReleaseOverrides{StatefulServices: []string{"database"}, BackupReference: "snap-1"}, "explicitly selected"},
		"not stateful":        {[]string{"api"}, application.ReleaseOverrides{StatefulServices: []string{"api"}, BackupReference: "snap-1"}, "not stateful"},
		"backup without flag": {[]string{"api"}, application.ReleaseOverrides{BackupReference: "snap-1"}, "only accepted"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := planning.New(f.store).Create(context.Background(), "shop", "staging", tc.services, tc.overrides)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestStatefulOverrideDeploysWithCriticalApprovalAndImpact(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	plan := f.plan(t, []string{"database"}, application.ReleaseOverrides{
		StatefulServices: []string{"database"}, BackupReference: "pg-snapshot-2026-12-09",
	})
	if plan.Risk.Level != "critical" {
		t.Fatalf("expected critical risk, got %q", plan.Risk.Level)
	}
	if !strings.HasPrefix(application.ApprovalPhrase(plan), "APPROVE HIGH-RISK ") {
		t.Fatalf("expected high-risk approval phrase, got %q", application.ApprovalPhrase(plan))
	}
	preflighted := f.preflightAndApprove(t, plan)
	if preflighted.Risk.Level != "critical" {
		t.Fatal("preflight must not lower the override risk level")
	}
	if len(preflighted.Impact) != 1 {
		t.Fatalf("expected impact for the stateful service: %#v", preflighted.Impact)
	}
	impact := preflighted.Impact[0]
	joined := strings.Join(impact.Consequences, "\n")
	if strings.Join(impact.Overrides, ",") != "stateful" || !strings.Contains(joined, "pg-snapshot-2026-12-09") ||
		!strings.Contains(joined, "not rolled back") || strings.Join(impact.Volumes, ",") != "volume:pgdata->/var/lib/postgresql/data (rw)" {
		t.Fatalf("unexpected stateful impact: %#v", impact)
	}
	result, err := f.executor.Execute(ctx, preflighted.Digest, "operator")
	if err != nil || result.Status != "ok" {
		t.Fatalf("expected stateful override deployment to succeed: %#v %v", result, err)
	}
	if len(f.remote.upWaits) != 1 || f.remote.upWaits[0] != 180 {
		t.Fatalf("expected extended health wait for stateful service: %#v", f.remote.upWaits)
	}
}

func TestStatefulOverrideStillDeniesUnsafeStorage(t *testing.T) {
	cases := map[string]struct {
		dbVolumes string
		want      string
	}{
		"anonymous volume": {`[{"type": "volume", "target": "/var/lib/postgresql/data"}]`, "anonymous volume"},
		"no volume":        {`[]`, "no persistent volume"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			config := strings.Replace(composeFor(secretPath(t, "v1"), "", ""),
				`[{"type": "volume", "source": "pgdata", "target": "/var/lib/postgresql/data"}]`, tc.dbVolumes, 1)
			f := newPolicyFixture(t, config)
			plan := f.plan(t, []string{"database"}, application.ReleaseOverrides{
				StatefulServices: []string{"database"}, BackupReference: "snap-1",
			})
			_, err := f.executor.Preflight(context.Background(), plan.Digest, "operator")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestBindMountAndPortOverrides(t *testing.T) {
	bind := `,
      "volumes": [{"type": "bind", "source": "/srv/apps/shop/uploads", "target": "/uploads", "read_only": true}]`
	socket := `,
      "volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}]`
	ports := `,
      "ports": [{"mode": "ingress", "host_ip": "127.0.0.1", "target": 8080, "published": "8080", "protocol": "tcp"}]`
	privileged := `,
      "privileged": true`
	cases := map[string]struct {
		apiExtra  string
		overrides application.ReleaseOverrides
		want      string
		impact    string
	}{
		"bind denied by default":       {bind, application.ReleaseOverrides{}, "--allow-bind-mounts api", ""},
		"bind allowed by override":     {bind, application.ReleaseOverrides{BindMountServices: []string{"api"}}, "", "bind:/srv/apps/shop/uploads->/uploads (ro)"},
		"docker socket never allowed":  {socket, application.ReleaseOverrides{BindMountServices: []string{"api"}}, "protected host path", ""},
		"ports denied by default":      {ports, application.ReleaseOverrides{}, "--allow-published-ports api", ""},
		"ports allowed by override":    {ports, application.ReleaseOverrides{PublishedPortServices: []string{"api"}}, "", "127.0.0.1:8080->8080/tcp"},
		"privileged never overridable": {privileged, application.ReleaseOverrides{BindMountServices: []string{"api"}, PublishedPortServices: []string{"api"}}, "outside the deployment policy", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), tc.apiExtra, ""))
			f.bindSecret(t, "v1")
			plan := f.plan(t, []string{"api"}, tc.overrides)
			preflighted, err := f.executor.Preflight(context.Background(), plan.Digest, "operator")
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("expected %q, got %v", tc.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if preflighted.Risk.Level != "critical" {
				t.Fatalf("expected override to raise risk to critical, got %q", preflighted.Risk.Level)
			}
			impact := preflighted.Impact[0]
			all := strings.Join(append(append([]string{}, impact.Volumes...), impact.PublishedPorts...), ",")
			if !strings.Contains(all, tc.impact) {
				t.Fatalf("expected impact %q, got %#v", tc.impact, impact)
			}
		})
	}
}

func TestOverridesAreBoundIntoApproval(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	plain := f.plan(t, []string{"database"}, application.ReleaseOverrides{
		StatefulServices: []string{"database"}, BackupReference: "snap-1",
	})
	other := f.plan(t, []string{"database"}, application.ReleaseOverrides{
		StatefulServices: []string{"database"}, BackupReference: "snap-2",
	})
	if plain.Digest == other.Digest {
		t.Fatal("backup reference must be part of the plan digest")
	}
	preflighted := f.preflightAndApprove(t, plain)
	if err := approval.AuthorizePlan(ctx, f.store, other.Digest, "operator"); err == nil {
		t.Fatal("approval for one override must not authorize another")
	}
	if _, err := f.executor.Execute(ctx, preflighted.Digest, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.executor.Execute(ctx, preflighted.Digest, "operator"); !errors.Is(err, state.ErrApprovalUnavailable) {
		t.Fatalf("expected approval replay denial, got %v", err)
	}
}

// assertNoSecretMaterial checks every persisted plan and journal row for the
// plan: none may contain the secret value or a raw broker path.
func assertNoSecretMaterial(t *testing.T, store *state.Store, digest string) {
	t.Helper()
	ctx := context.Background()
	snapshot, err := store.GetReleasePlan(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	events, err := store.ListOperationEvents(ctx, digest, 1000)
	if err != nil {
		t.Fatal(err)
	}
	haystack := []string{snapshot.PlanJSON}
	for _, event := range events {
		haystack = append(haystack, event.MetadataJSON, event.EventType)
	}
	for _, text := range haystack {
		if strings.Contains(text, secretValue) || strings.Contains(text, secrets.SecretRoot) {
			t.Fatalf("secret material leaked into persisted state: %s", text)
		}
	}
}

var errInjected = errors.New("injected Compose failure")
