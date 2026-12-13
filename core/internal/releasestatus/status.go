// Package releasestatus derives a read-only progress view of a release plan
// from the local plan store, approval records and the append-only journal.
package releasestatus

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/primus-oem/vps-pilot/core/internal/application"
	"github.com/primus-oem/vps-pilot/core/internal/state"
)

const maxEvents = 500

type Status struct {
	Digest      string              `json:"digest"`
	Application string              `json:"application"`
	Environment string              `json:"environment"`
	RiskLevel   string              `json:"risk_level"`
	Preflighted bool                `json:"preflighted"`
	Overrides   bool                `json:"overrides"`
	Phase       string              `json:"phase"`
	Approval    state.ApprovalState `json:"approval"`
	Events      []Event             `json:"events"`
}

type Event struct {
	Type       string `json:"type"`
	Status     string `json:"status"`
	OccurredAt string `json:"occurred_at"`
	Service    string `json:"service,omitempty"`
	Target     string `json:"target,omitempty"`
}

// Load returns the status of one stored plan. It reveals metadata only:
// event types, statuses, timestamps and service/target names.
func Load(ctx context.Context, store *state.Store, digest string) (Status, error) {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		return Status{}, errors.New("plan digest is required")
	}
	snapshot, err := store.GetReleasePlan(ctx, digest)
	if err != nil {
		return Status{}, err
	}
	var plan application.ReleasePlan
	if err := json.Unmarshal([]byte(snapshot.PlanJSON), &plan); err != nil || plan.Digest != digest || !application.HasValidDigest(plan) {
		return Status{}, errors.New("stored release plan failed integrity validation")
	}
	approvalState, err := store.GetApprovalState(ctx, digest)
	if err != nil {
		return Status{}, err
	}
	journal, err := store.ListOperationEvents(ctx, digest, maxEvents)
	if err != nil {
		return Status{}, err
	}
	status := Status{
		Digest: plan.Digest, Application: plan.Application, Environment: plan.Environment,
		RiskLevel: plan.Risk.Level, Preflighted: len(plan.Preflight) > 0,
		Overrides: plan.Overrides != nil, Approval: approvalState, Events: make([]Event, 0, len(journal)),
	}
	for _, entry := range journal {
		event := Event{Type: entry.EventType, Status: entry.Status, OccurredAt: entry.OccurredAt}
		var metadata struct {
			Service string `json:"service"`
			Target  string `json:"target"`
		}
		if json.Unmarshal([]byte(entry.MetadataJSON), &metadata) == nil {
			event.Service, event.Target = metadata.Service, metadata.Target
		}
		status.Events = append(status.Events, event)
	}
	status.Phase = phase(status)
	return status, nil
}

// Summary is one entry of the release history.
type Summary struct {
	Digest      string   `json:"digest"`
	Environment string   `json:"environment"`
	CreatedAt   string   `json:"created_at"`
	RiskLevel   string   `json:"risk_level"`
	Services    []string `json:"services"`
	Overrides   bool     `json:"overrides"`
	Phase       string   `json:"phase"`
	LastEventAt string   `json:"last_event_at,omitempty"`
}

// List returns the release history of one application, newest first. A
// preflight stores a new plan for the same release, so only the newest plan
// of every release (same core digest) is listed.
func List(ctx context.Context, store *state.Store, applicationID, environment string, limit int) ([]Summary, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	snapshots, err := store.ListReleasePlans(ctx, applicationID, environment, limit*4)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(snapshots))
	result := make([]Summary, 0, limit)
	for _, snapshot := range snapshots {
		if seen[snapshot.CoreDigest] || len(result) >= limit {
			continue
		}
		seen[snapshot.CoreDigest] = true
		status, err := Load(ctx, store, snapshot.Digest)
		if err != nil {
			continue
		}
		var plan application.ReleasePlan
		if err := json.Unmarshal([]byte(snapshot.PlanJSON), &plan); err != nil {
			continue
		}
		summary := Summary{
			Digest: status.Digest, Environment: status.Environment, CreatedAt: snapshot.CreatedAt,
			RiskLevel: status.RiskLevel, Services: plan.Selected, Overrides: status.Overrides,
			Phase: status.Phase,
		}
		if summary.Services == nil {
			summary.Services = []string{}
		}
		if n := len(status.Events); n > 0 {
			summary.LastEventAt = status.Events[n-1].OccurredAt
		}
		result = append(result, summary)
	}
	return result, nil
}

func phase(status Status) string {
	current := "planned"
	if status.Preflighted {
		current = "preflighted"
	}
	for _, event := range status.Events {
		switch {
		case event.Type == "approval.created":
			current = "approved"
		case event.Type == "approval.consumed", event.Type == "deployment.execution.started",
			strings.HasPrefix(event.Type, "compose.up."):
			current = "executing"
		case event.Type == "deployment.execution.completed":
			current = "succeeded"
		case event.Type == "deployment.execution.failed":
			current = "failed"
			if event.Status == "partial" {
				current = "partial"
			}
		case strings.HasPrefix(event.Type, "deployment.") && event.Status == "denied":
			current = "denied"
		}
	}
	if current == "approved" && status.Approval.State == "expired" {
		current = "approval_expired"
	}
	if current == "preflighted" && status.Approval.State == "active" {
		current = "approved"
	}
	return current
}
