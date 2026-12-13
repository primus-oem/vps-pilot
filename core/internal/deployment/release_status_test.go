package deployment

import (
	"context"
	"testing"

	"github.com/primus-oem/vps-pilot/core/internal/application"
	"github.com/primus-oem/vps-pilot/core/internal/releasestatus"
)

func TestReleaseStatusFollowsLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	f.bindSecret(t, "v1")
	plan := f.plan(t, []string{"api"}, application.ReleaseOverrides{})
	expectPhase := func(digest, want string) releasestatus.Status {
		t.Helper()
		status, err := releasestatus.Load(ctx, f.store, digest)
		if err != nil {
			t.Fatal(err)
		}
		if status.Phase != want {
			t.Fatalf("expected phase %q, got %q (%#v)", want, status.Phase, status.Events)
		}
		return status
	}
	expectPhase(plan.Digest, "planned")
	preflighted, err := f.executor.Preflight(ctx, plan.Digest, "operator")
	if err != nil {
		t.Fatal(err)
	}
	status := expectPhase(preflighted.Digest, "preflighted")
	if status.Approval.State != "none" || !status.Preflighted {
		t.Fatalf("unexpected approval state: %#v", status)
	}
	f.preflightAndApprove(t, plan)
	status = expectPhase(preflighted.Digest, "approved")
	if status.Approval.State != "active" || status.Approval.Actor != "operator" {
		t.Fatalf("expected active approval: %#v", status.Approval)
	}
	if _, err := f.executor.Execute(ctx, preflighted.Digest, "operator"); err != nil {
		t.Fatal(err)
	}
	status = expectPhase(preflighted.Digest, "succeeded")
	sawService := false
	for _, event := range status.Events {
		if event.Type == "compose.up.completed" && event.Service == "api" && event.Target == "staging" {
			sawService = true
		}
	}
	if !sawService || status.Approval.State != "consumed" {
		t.Fatalf("expected per-service progress and consumed approval: %#v", status)
	}

	history, err := releasestatus.List(ctx, f.store, "shop", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].Digest != preflighted.Digest || history[0].Phase != "succeeded" ||
		len(history[0].Services) != 1 || history[0].Services[0] != "api" || history[0].LastEventAt == "" {
		t.Fatalf("expected one collapsed release in history: %#v", history)
	}
	if other, err := releasestatus.List(ctx, f.store, "shop", "production", 10); err != nil || len(other) != 0 {
		t.Fatalf("expected environment filter to exclude staging: %#v %v", other, err)
	}
}

func TestReleaseStatusReportsPartialFailure(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	f.bindSecret(t, "v1")
	preflighted := f.preflightAndApprove(t, f.plan(t, []string{"api"}, application.ReleaseOverrides{}))
	f.remote.upError = errInjected
	if _, err := f.executor.Execute(ctx, preflighted.Digest, "operator"); err == nil {
		t.Fatal("expected injected failure")
	}
	status, err := releasestatus.Load(ctx, f.store, preflighted.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if status.Phase != "partial" {
		t.Fatalf("expected partial phase, got %q", status.Phase)
	}
}

func TestReleaseDiffReportsSecretRotation(t *testing.T) {
	f := newPolicyFixture(t, composeFor(secretPath(t, "v1"), "", ""))
	f.bindSecret(t, "v1")
	f.plan(t, []string{"api"}, application.ReleaseOverrides{})
	f.bindSecret(t, "v2")
	rotated := f.plan(t, []string{"api"}, application.ReleaseOverrides{})
	found := false
	for _, change := range rotated.Diff.Changes {
		if change.Resource == "secret:api/DB_PASSWORD@staging" && change.Action == "rotated" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected rotation in diff: %#v", rotated.Diff)
	}
}
