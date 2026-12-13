package application

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ReleaseOverrides are explicit, plan-bound exceptions to the base deployment
// policy. They exist for already-running applications whose Compose services
// cannot satisfy the default stateless policy. Every override raises the plan
// to critical risk and requires the stronger approval phrase.
type ReleaseOverrides struct {
	StatefulServices      []string `json:"stateful_services,omitempty"`
	BindMountServices     []string `json:"bind_mount_services,omitempty"`
	PublishedPortServices []string `json:"published_port_services,omitempty"`
	BackupReference       string   `json:"backup_reference,omitempty"`
}

// ReleaseSecret binds one file-backed secret version to a selected service on
// one target. It carries metadata only: never a value or a raw reference.
type ReleaseSecret struct {
	Service         string `json:"service"`
	Target          string `json:"target"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	ReferenceDigest string `json:"reference_digest"`
}

// ServiceImpact describes what executing the plan will do to one selected
// service on one target. It is derived from the preflighted Compose config.
type ServiceImpact struct {
	Service        string   `json:"service"`
	Target         string   `json:"target"`
	Overrides      []string `json:"overrides"`
	Volumes        []string `json:"volumes"`
	PublishedPorts []string `json:"published_ports"`
	Secrets        []string `json:"secrets"`
	Consequences   []string `json:"consequences"`
}

const (
	OverrideStateful       = "stateful"
	OverrideBindMount      = "bind_mount"
	OverridePublishedPorts = "published_ports"
)

var backupReferencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`)

// IsEmpty reports whether no override was requested.
func (o ReleaseOverrides) IsEmpty() bool {
	return len(o.StatefulServices) == 0 && len(o.BindMountServices) == 0 &&
		len(o.PublishedPortServices) == 0 && o.BackupReference == ""
}

// Allows reports whether the plan explicitly permits kind for service.
func (o *ReleaseOverrides) Allows(kind, service string) bool {
	if o == nil {
		return false
	}
	var values []string
	switch kind {
	case OverrideStateful:
		values = o.StatefulServices
	case OverrideBindMount:
		values = o.BindMountServices
	case OverridePublishedPorts:
		values = o.PublishedPortServices
	}
	for _, value := range values {
		if value == service {
			return true
		}
	}
	return false
}

// ServiceOverrides lists override kinds granted to service, sorted.
func (o *ReleaseOverrides) ServiceOverrides(service string) []string {
	result := []string{}
	for _, kind := range []string{OverrideBindMount, OverridePublishedPorts, OverrideStateful} {
		if o.Allows(kind, service) {
			result = append(result, kind)
		}
	}
	return result
}

func normalizeOverrides(manifest *Manifest, selected map[string]bool, overrides ReleaseOverrides) (*ReleaseOverrides, error) {
	if overrides.IsEmpty() {
		return nil, nil
	}
	normalized := ReleaseOverrides{BackupReference: strings.TrimSpace(overrides.BackupReference)}
	var err error
	if normalized.StatefulServices, err = normalizeOverrideServices(OverrideStateful, overrides.StatefulServices, selected); err != nil {
		return nil, err
	}
	if normalized.BindMountServices, err = normalizeOverrideServices(OverrideBindMount, overrides.BindMountServices, selected); err != nil {
		return nil, err
	}
	if normalized.PublishedPortServices, err = normalizeOverrideServices(OverridePublishedPorts, overrides.PublishedPortServices, selected); err != nil {
		return nil, err
	}
	for _, name := range normalized.StatefulServices {
		service := manifest.Services[name]
		if !service.Stateful && !service.Managed {
			return nil, fmt.Errorf("stateful override for %q is invalid: the service is not stateful or managed", name)
		}
		if service.Image == nil || !digestPattern.MatchString(service.Image.Digest) {
			return nil, fmt.Errorf("stateful override for %q requires an immutable image digest in the manifest", name)
		}
	}
	if len(normalized.StatefulServices) > 0 {
		if !backupReferencePattern.MatchString(normalized.BackupReference) {
			return nil, fmt.Errorf("stateful override requires a backup reference (letters, digits and ._:/@+- up to 128 characters)")
		}
	} else if normalized.BackupReference != "" {
		return nil, fmt.Errorf("a backup reference is only accepted together with a stateful override")
	}
	if normalized.IsEmpty() {
		return nil, nil
	}
	return &normalized, nil
}

func normalizeOverrideServices(kind string, values []string, selected map[string]bool) ([]string, error) {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		if !selected[value] {
			return nil, fmt.Errorf("%s override for %q requires the service to be explicitly selected", kind, value)
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	if len(result) == 0 {
		return nil, nil
	}
	return result, nil
}

// ApprovalPhrase is the exact text an operator must type in a trusted local
// terminal to approve plan. Critical plans use a distinct, longer phrase.
func ApprovalPhrase(plan ReleasePlan) string {
	short := strings.TrimPrefix(plan.Digest, "sha256:")
	if len(short) > 12 {
		short = short[:12]
	}
	if plan.Risk.Level == "critical" {
		return "APPROVE HIGH-RISK " + short
	}
	return "APPROVE " + short
}
