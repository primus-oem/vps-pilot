package deployment

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/primus-oem/vps-pilot/core/internal/application"
	"github.com/primus-oem/vps-pilot/core/internal/secrets"
)

func decodeComposeConfig(data []byte) (composeConfig, error) {
	var config composeConfig
	if err := json.Unmarshal(data, &config); err != nil {
		clearComposeConfig(&config)
		return composeConfig{}, errors.New("remote Compose configuration is not valid bounded JSON")
	}
	if len(config.Services) == 0 {
		clearComposeConfig(&config)
		return composeConfig{}, errors.New("remote Compose configuration contains no services")
	}
	return config, nil
}

// serviceRules carries the plan-bound policy inputs for one Compose group.
type serviceRules struct {
	overrides *application.ReleaseOverrides
	// secretPaths maps a service name to the managed secret paths bound by
	// the plan for that service on this target, each labelled NAME@version.
	secretPaths map[string]map[string]string
}

func rulesFor(plan application.ReleasePlan, targetID string) (serviceRules, error) {
	rules := serviceRules{overrides: plan.Overrides, secretPaths: map[string]map[string]string{}}
	for _, secret := range plan.Secrets {
		if secret.Target != targetID {
			continue
		}
		target, err := secrets.TargetPathFor(plan.Application, plan.Environment, secret.Service, secret.Name, secret.Version)
		if err != nil {
			return serviceRules{}, fmt.Errorf("secret %q for service %q has an invalid scope", secret.Name, secret.Service)
		}
		if rules.secretPaths[secret.Service] == nil {
			rules.secretPaths[secret.Service] = map[string]string{}
		}
		rules.secretPaths[secret.Service][target] = secret.Name + "@" + secret.Version
	}
	return rules, nil
}

func validateComposeConfig(config composeConfig, services []application.ReleaseService, selected map[string]bool, targetID string, rules serviceRules) ([]application.ServiceImpact, error) {
	impacts := []application.ServiceImpact{}
	for _, planned := range services {
		configured, ok := config.Services[planned.ComposeService]
		if !ok {
			return nil, fmt.Errorf("Compose service %q is missing from remote configuration", planned.Name)
		}
		if planned.Image != "" && configured.Image != planned.Image {
			return nil, fmt.Errorf("Compose service %q image does not match the immutable release plan", planned.Name)
		}
		if !selected[planned.Name] {
			continue
		}
		impact, err := validateSelectedService(config, configured, planned, targetID, rules)
		if err != nil {
			return nil, err
		}
		impacts = append(impacts, impact)
	}
	return impacts, nil
}

func validateSelectedService(config composeConfig, configured composeConfigService, planned application.ReleaseService, targetID string, rules serviceRules) (application.ServiceImpact, error) {
	name := planned.Name
	stateful := planned.Stateful || planned.Managed
	if stateful && !rules.overrides.Allows(application.OverrideStateful, name) {
		return application.ServiceImpact{}, fmt.Errorf("service %q is stateful; plan it with an explicit stateful override and backup reference (--allow-stateful %s --backup-ref <ref>)", name, name)
	}
	if hasEnvironmentEntries(configured.Environment) {
		return application.ServiceImpact{}, fmt.Errorf("service %q has unclassified environment values; move secrets to Compose file secrets", name)
	}
	if planned.Image == "" || !planned.HealthCheck || !hasEffectiveHealthcheck(configured.Healthcheck) {
		return application.ServiceImpact{}, fmt.Errorf("service %q requires an immutable image and configured health check", name)
	}
	// These capabilities are never covered by an override: each one gives
	// the container effective control over the host.
	if !isEmptyJSON(configured.Build) || configured.Privileged ||
		strings.EqualFold(configured.NetworkMode, "host") ||
		strings.EqualFold(configured.PID, "host") || strings.EqualFold(configured.IPC, "host") ||
		len(configured.CapAdd) > 0 || len(configured.Devices) > 0 {
		return application.ServiceImpact{}, fmt.Errorf("service %q uses a Compose capability outside the deployment policy", name)
	}
	for _, option := range configured.SecurityOpt {
		lower := strings.ToLower(option)
		if strings.Contains(lower, "unconfined") || strings.Contains(lower, "label:disable") || strings.Contains(lower, "label=disable") {
			return application.ServiceImpact{}, fmt.Errorf("service %q relaxes container security options", name)
		}
	}
	impact := application.ServiceImpact{
		Service: name, Target: targetID,
		Overrides: rules.overrides.ServiceOverrides(name),
		Volumes:   []string{}, PublishedPorts: []string{}, Secrets: []string{}, Consequences: []string{},
	}
	ports, err := describePorts(configured.Ports)
	if err != nil {
		return application.ServiceImpact{}, fmt.Errorf("service %q: %w", name, err)
	}
	if len(ports) > 0 && !rules.overrides.Allows(application.OverridePublishedPorts, name) {
		return application.ServiceImpact{}, fmt.Errorf("service %q publishes host ports; plan it with --allow-published-ports %s", name, name)
	}
	impact.PublishedPorts = ports
	persistent := false
	for _, volume := range configured.Volumes {
		source := strings.TrimSpace(volume.Source)
		access := "rw"
		if volume.ReadOnly {
			access = "ro"
		}
		switch strings.ToLower(volume.Type) {
		case "bind":
			if dangerousBindSource(source) {
				return application.ServiceImpact{}, fmt.Errorf("service %q mounts a protected host path; this is never allowed", name)
			}
			if !rules.overrides.Allows(application.OverrideBindMount, name) {
				return application.ServiceImpact{}, fmt.Errorf("service %q has a host bind mount; plan it with --allow-bind-mounts %s", name, name)
			}
			persistent = true
			impact.Volumes = append(impact.Volumes, fmt.Sprintf("bind:%s->%s (%s)", source, volume.Target, access))
		case "volume":
			if source == "" {
				if stateful {
					return application.ServiceImpact{}, fmt.Errorf("stateful service %q keeps data in an anonymous volume; use a named volume first", name)
				}
				impact.Volumes = append(impact.Volumes, fmt.Sprintf("anonymous->%s (%s)", volume.Target, access))
				continue
			}
			persistent = true
			impact.Volumes = append(impact.Volumes, fmt.Sprintf("volume:%s->%s (%s)", source, volume.Target, access))
		case "tmpfs":
			impact.Volumes = append(impact.Volumes, fmt.Sprintf("tmpfs->%s", volume.Target))
		default:
			return application.ServiceImpact{}, fmt.Errorf("service %q uses an unsupported mount type", name)
		}
	}
	if stateful && !persistent {
		return application.ServiceImpact{}, fmt.Errorf("stateful service %q has no persistent volume; recreating it would discard its data", name)
	}
	mounted, err := validateServiceSecrets(config.Secrets, configured.Secrets, rules.secretPaths[name])
	if err != nil {
		return application.ServiceImpact{}, fmt.Errorf("service %q: %w", name, err)
	}
	impact.Secrets = mounted
	impact.Consequences = consequencesFor(planned, impact, stateful, rules.overrides)
	sort.Strings(impact.Volumes)
	sort.Strings(impact.PublishedPorts)
	return impact, nil
}

func consequencesFor(planned application.ReleaseService, impact application.ServiceImpact, stateful bool, overrides *application.ReleaseOverrides) []string {
	result := []string{
		fmt.Sprintf("recreates the %s container with %s", planned.ComposeService, planned.Image),
		"in-flight requests and connections to this container are dropped during the restart",
	}
	if stateful {
		result = append(result,
			"existing data in persistent volumes is reused as-is; data and schema changes are not rolled back automatically",
			"recovery from a failed upgrade relies on the operator backup "+overrides.BackupReference,
		)
	}
	for _, volume := range impact.Volumes {
		if strings.HasPrefix(volume, "bind:") {
			result = append(result, "the container can read or write host path "+strings.TrimPrefix(volume, "bind:"))
		}
	}
	for _, port := range impact.PublishedPorts {
		result = append(result, "publishes "+port+" on the host network")
	}
	if len(impact.Secrets) > 0 {
		result = append(result, "mounts secret files "+strings.Join(impact.Secrets, ", ")+"; host files are not encrypted at rest")
	}
	return result
}

var protectedBindRoots = []string{
	"/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/usr", "/bin", "/sbin", "/lib", "/lib64",
	"/var/run", "/run", "/var/lib/docker", "/var/lib/containerd", secrets.SecretRoot, "/srv/vps-pilot",
}

func dangerousBindSource(source string) bool {
	if source == "" || !path.IsAbs(source) {
		return true
	}
	clean := path.Clean(source)
	if clean == "/" || strings.Contains(clean, "docker.sock") || strings.Contains(clean, "containerd.sock") {
		return true
	}
	for _, root := range protectedBindRoots {
		if clean == root || strings.HasPrefix(clean, root+"/") {
			return true
		}
	}
	return false
}

func describePorts(raw []json.RawMessage) ([]string, error) {
	ports := make([]string, 0, len(raw))
	for _, item := range raw {
		var port struct {
			HostIP    string          `json:"host_ip"`
			Target    json.RawMessage `json:"target"`
			Published json.RawMessage `json:"published"`
			Protocol  string          `json:"protocol"`
		}
		if err := json.Unmarshal(item, &port); err != nil {
			return nil, errors.New("published port is not in normalized Compose form")
		}
		hostIP := port.HostIP
		if hostIP == "" {
			hostIP = "0.0.0.0"
		}
		protocol := port.Protocol
		if protocol == "" {
			protocol = "tcp"
		}
		published := strings.Trim(string(port.Published), `"`)
		if published == "" || published == "null" {
			published = "ephemeral"
		}
		ports = append(ports, fmt.Sprintf("%s:%s->%s/%s", hostIP, published, strings.Trim(string(port.Target), `"`), protocol))
	}
	return ports, nil
}

func validateServiceSecrets(top map[string]composeTopSecret, refs []json.RawMessage, expected map[string]string) ([]string, error) {
	consumed := make(map[string]bool, len(expected))
	mounted := []string{}
	for _, raw := range refs {
		source, err := secretSource(raw)
		if err != nil {
			return nil, err
		}
		definition, ok := top[source]
		if !ok {
			return nil, fmt.Errorf("Compose secret %q is not defined", source)
		}
		if definition.Environment != "" || !isFalseJSON(definition.External) || definition.File == "" {
			return nil, fmt.Errorf("Compose secret %q must be file-backed by the VPS Pilot broker", source)
		}
		file := definition.File
		label, bound := expected[file]
		switch {
		case bound:
		case path.Clean(file) == file && secrets.IsManagedSecretPath(file):
			return nil, fmt.Errorf("Compose secret %q points to a secret version that this plan did not bind; update the Compose file or re-plan after rotation", source)
		default:
			return nil, fmt.Errorf("Compose secret %q is not provided by the VPS Pilot broker", source)
		}
		if !consumed[file] {
			consumed[file] = true
			mounted = append(mounted, label)
		}
	}
	for file, label := range expected {
		if !consumed[file] {
			return nil, fmt.Errorf("bound secret %s is not mounted by the Compose service", label)
		}
	}
	sort.Strings(mounted)
	return mounted, nil
}

func secretSource(raw json.RawMessage) (string, error) {
	var short string
	if err := json.Unmarshal(raw, &short); err == nil && short != "" {
		return short, nil
	}
	var long struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal(raw, &long); err != nil || long.Source == "" {
		return "", errors.New("Compose service secret reference is malformed")
	}
	return long.Source, nil
}

func isFalseJSON(value json.RawMessage) bool {
	trimmed := bytes.TrimSpace(value)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("false"))
}

func validateDependenciesReady(services []application.ReleaseService, selected map[string]bool, statuses []composeStatus) error {
	byService := make(map[string][]composeStatus)
	for _, status := range statuses {
		byService[status.Service] = append(byService[status.Service], status)
	}
	for _, service := range services {
		if selected[service.Name] {
			continue
		}
		entries := byService[service.ComposeService]
		if len(entries) == 0 {
			return fmt.Errorf("dependency %q is not running on its target", service.Name)
		}
		for _, entry := range entries {
			if !strings.EqualFold(entry.State, "running") || !strings.EqualFold(entry.Health, "healthy") {
				return fmt.Errorf("dependency %q is not healthy", service.Name)
			}
		}
	}
	return nil
}

func parseComposeStatus(data []byte) ([]composeStatus, error) {
	var statuses []composeStatus
	if err := json.Unmarshal(data, &statuses); err == nil {
		return statuses, nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), commandOutputLimit)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var status composeStatus
		if err := json.Unmarshal(line, &status); err != nil {
			return nil, errors.New("remote Compose status is not valid bounded JSON")
		}
		statuses = append(statuses, status)
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("remote Compose status exceeded its output limit")
	}
	return statuses, nil
}

func composeRuntimeDigest(statuses []composeStatus) (string, error) {
	sort.Slice(statuses, func(i, j int) bool {
		if statuses[i].Service != statuses[j].Service {
			return statuses[i].Service < statuses[j].Service
		}
		if statuses[i].State != statuses[j].State {
			return statuses[i].State < statuses[j].State
		}
		return statuses[i].Health < statuses[j].Health
	})
	encoded, err := json.Marshal(statuses)
	if err != nil {
		return "", fmt.Errorf("canonicalize remote Compose status: %w", err)
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(encoded)), nil
}

func isEmptyJSON(value json.RawMessage) bool {
	trimmed := bytes.TrimSpace(value)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func hasEnvironmentEntries(value json.RawMessage) bool {
	if isEmptyJSON(value) {
		return false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(value, &object); err == nil {
		for _, raw := range object {
			clear(raw)
		}
		return len(object) > 0
	}
	var array []json.RawMessage
	if err := json.Unmarshal(value, &array); err == nil {
		for _, raw := range array {
			clear(raw)
		}
		return len(array) > 0
	}
	return true
}

func hasEffectiveHealthcheck(value json.RawMessage) bool {
	return !isEmptyJSON(value)
}

func clearComposeConfig(config *composeConfig) {
	for key, service := range config.Services {
		clear(service.Build)
		clear(service.Healthcheck)
		clear(service.Environment)
		for i := range service.Devices {
			clear(service.Devices[i])
		}
		for i := range service.Ports {
			clear(service.Ports[i])
		}
		for i := range service.Secrets {
			clear(service.Secrets[i])
		}
		config.Services[key] = service
	}
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
