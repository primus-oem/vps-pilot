package deployment

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/primus-oem/vps-pilot/core/internal/application"
	"github.com/primus-oem/vps-pilot/core/internal/state"
)

type composeConfig struct {
	Services map[string]composeConfigService `json:"services"`
	Secrets  map[string]composeTopSecret     `json:"secrets"`
}

type composeTopSecret struct {
	File        string          `json:"file"`
	Environment string          `json:"environment"`
	External    json.RawMessage `json:"external"`
}

type composeVolume struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

type composeConfigService struct {
	Image       string            `json:"image"`
	Build       json.RawMessage   `json:"build"`
	Privileged  bool              `json:"privileged"`
	NetworkMode string            `json:"network_mode"`
	PID         string            `json:"pid"`
	IPC         string            `json:"ipc"`
	CapAdd      []string          `json:"cap_add"`
	Devices     []json.RawMessage `json:"devices"`
	Volumes     []composeVolume   `json:"volumes"`
	Ports       []json.RawMessage `json:"ports"`
	Secrets     []json.RawMessage `json:"secrets"`
	Healthcheck json.RawMessage   `json:"healthcheck"`
	SecurityOpt []string          `json:"security_opt"`
	Environment json.RawMessage   `json:"environment"`
}

type composeStatus struct {
	Service string `json:"Service"`
	State   string `json:"State"`
	Health  string `json:"Health"`
}

type composeGroup struct {
	target   application.ReleaseTarget
	project  string
	file     string
	services []application.ReleaseService
}

func (e *Executor) inspectPlan(ctx context.Context, plan application.ReleasePlan, beforeCommand func() error) ([]application.ComposePreflight, []application.ServiceImpact, error) {
	groups := groupsFor(plan)
	if len(groups) == 0 {
		return nil, nil, errors.New("release plan contains no Compose targets")
	}
	impacts := []application.ServiceImpact{}
	selected := make(map[string]bool, len(plan.Selected))
	for _, name := range plan.Selected {
		selected[name] = true
	}
	evidence := make([]application.ComposePreflight, 0, len(groups))
	for _, group := range groups {
		host, err := e.store.GetHost(ctx, group.target.SSHAlias)
		if err != nil {
			return nil, nil, errors.New("configured SSH target is unavailable")
		}
		if err := validateRemoteTarget(group.target.AllowedRoot, group.file); err != nil {
			return nil, nil, err
		}
		if beforeCommand != nil {
			if err := beforeCommand(); err != nil {
				return nil, nil, err
			}
		}
		if err := e.remote.CheckComposeFile(ctx, host, group.target.AllowedRoot, group.file); err != nil {
			return nil, nil, err
		}
		if beforeCommand != nil {
			if err := beforeCommand(); err != nil {
				return nil, nil, err
			}
		}
		configData, err := e.remote.ComposeConfig(ctx, host, group.project, group.file)
		if err != nil {
			return nil, nil, errors.New("remote Compose configuration preflight failed")
		}
		configDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(configData))
		config, err := decodeComposeConfig(configData)
		clear(configData)
		if err != nil {
			return nil, nil, err
		}
		rules, err := rulesFor(plan, group.target.ID)
		if err != nil {
			clearComposeConfig(&config)
			return nil, nil, err
		}
		groupImpacts, err := validateComposeConfig(config, group.services, selected, group.target.ID, rules)
		clearComposeConfig(&config)
		if err != nil {
			return nil, nil, err
		}
		impacts = append(impacts, groupImpacts...)
		secretsDigest, err := e.inspectSecretFiles(ctx, host, rules, group, selected, beforeCommand)
		if err != nil {
			return nil, nil, err
		}
		if beforeCommand != nil {
			if err := beforeCommand(); err != nil {
				return nil, nil, err
			}
		}
		statusData, err := e.remote.ComposeStatus(ctx, host, group.project, group.file)
		if err != nil {
			return nil, nil, errors.New("remote Compose service status is unavailable")
		}
		statuses, err := parseComposeStatus(statusData)
		clear(statusData)
		if err != nil {
			return nil, nil, err
		}
		if err := validateDependenciesReady(group.services, selected, statuses); err != nil {
			return nil, nil, err
		}
		runtimeDigest, err := composeRuntimeDigest(statuses)
		if err != nil {
			return nil, nil, err
		}
		evidence = append(evidence, application.ComposePreflight{
			TargetID: group.target.ID, Project: group.project, File: group.file,
			ConfigDigest: configDigest, RuntimeDigest: runtimeDigest, SecretsDigest: secretsDigest,
		})
	}
	return evidence, impacts, nil
}

func groupsFor(plan application.ReleasePlan) []composeGroup {
	groups := make(map[string]*composeGroup)
	for _, target := range plan.Targets {
		for _, service := range plan.Services {
			if !contains(service.Hosts, target.ID) {
				continue
			}
			key := target.ID + "\x00" + service.ComposeProject + "\x00" + service.ComposeFile
			group := groups[key]
			if group == nil {
				group = &composeGroup{target: target, project: service.ComposeProject, file: service.ComposeFile}
				groups[key] = group
			}
			group.services = append(group.services, service)
		}
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]composeGroup, 0, len(keys))
	for _, key := range keys {
		result = append(result, *groups[key])
	}
	return result
}

// inspectSecretFiles verifies every secret file bound for the group's selected
// services and returns a digest of their metadata (never their contents).
func (e *Executor) inspectSecretFiles(ctx context.Context, host state.Host, rules serviceRules, group composeGroup, selected map[string]bool, beforeCommand func() error) (string, error) {
	type secretEvidence struct {
		Path    string `json:"path"`
		Mode    string `json:"mode"`
		Size    int64  `json:"size"`
		ModTime int64  `json:"mod_time"`
	}
	var items []secretEvidence
	for _, service := range group.services {
		if !selected[service.Name] {
			continue
		}
		for file, label := range rules.secretPaths[service.Name] {
			if beforeCommand != nil {
				if err := beforeCommand(); err != nil {
					return "", err
				}
			}
			info, err := e.remote.SecretFileStatus(ctx, host, file)
			if err != nil {
				return "", fmt.Errorf("secret %s for service %q is not present on its target: %w", label, service.Name, err)
			}
			if !info.Regular || info.Mode&0077 != 0 {
				return "", fmt.Errorf("secret %s for service %q must be a private regular file", label, service.Name)
			}
			items = append(items, secretEvidence{Path: file, Mode: fmt.Sprintf("%04o", info.Mode), Size: info.Size, ModTime: info.ModTime})
		}
	}
	if len(items) == 0 {
		return "", nil
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	encoded, err := json.Marshal(items)
	if err != nil {
		return "", fmt.Errorf("canonicalize secret evidence: %w", err)
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(encoded)), nil
}
