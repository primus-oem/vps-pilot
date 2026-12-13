package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/primus-oem/vps-pilot/core/internal/application"
	"github.com/primus-oem/vps-pilot/core/internal/secrets"
	"github.com/primus-oem/vps-pilot/core/internal/state"
	sshtransport "github.com/primus-oem/vps-pilot/core/internal/transport/ssh"
	"golang.org/x/term"
)

func runSecretCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vps-pilot secret <list|bind|rotate|revoke>")
	}
	store, err := state.OpenDefault(ctx)
	if err != nil {
		return err
	}
	defer store.Close()

	switch args[0] {
	case "list":
		return listSecretBindings(ctx, store, args[1:])
	case "bind", "rotate":
		return provisionSecret(ctx, store, args[0], args[1:])
	case "revoke":
		return revokeSecret(ctx, store, args[1:])
	default:
		return fmt.Errorf("unknown secret command %q", args[0])
	}
}

func listSecretBindings(ctx context.Context, store *state.Store, args []string) error {
	fs := flag.NewFlagSet("secret list", flag.ContinueOnError)
	applicationID := fs.String("application", "", "application ID")
	environment := fs.String("environment", "", "environment")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bindings, err := store.ListSecretBindings(ctx, *applicationID, *environment)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	output := make([]map[string]string, 0, len(bindings))
	for _, binding := range bindings {
		output = append(output, map[string]string{
			"application": binding.Application, "environment": binding.Environment,
			"host": binding.Host, "service": binding.Service, "name": binding.Name,
			"reference_digest": binding.Reference, "version": binding.Version, "status": binding.Status,
		})
	}
	return encoder.Encode(output)
}

func provisionSecret(ctx context.Context, store *state.Store, operation string, args []string) error {
	fs := flag.NewFlagSet("secret "+operation, flag.ContinueOnError)
	applicationID := fs.String("application", "", "application ID")
	environment := fs.String("environment", "", "environment")
	hostAlias := fs.String("host", "", "SSH host alias")
	service := fs.String("service", "", "application service name from the manifest")
	name := fs.String("name", "", "secret name declared by the service")
	version := fs.String("version", "", "secret version (bind defaults to v1, rotate increments vN)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *applicationID == "" || *environment == "" || *hostAlias == "" || *service == "" || *name == "" {
		return fmt.Errorf("secret %s requires -application -environment -host -service -name", operation)
	}
	host, err := validateSecretScope(ctx, store, *applicationID, *environment, *hostAlias, *service, *name)
	if err != nil {
		return err
	}
	current, currentErr := store.GetSecretBinding(ctx, *applicationID, *environment, *hostAlias, *service, *name)
	switch operation {
	case "bind":
		if currentErr == nil {
			return fmt.Errorf("secret %s is already provisioned as %s; use: vps-pilot secret rotate", *name, current.Version)
		}
		if *version == "" {
			*version = "v1"
		}
	case "rotate":
		if currentErr != nil {
			return fmt.Errorf("secret %s has no current version to rotate; use: vps-pilot secret bind", *name)
		}
		if *version == "" {
			next, err := nextVersion(current.Version)
			if err != nil {
				return err
			}
			*version = next
		}
		if *version == current.Version {
			return errors.New("rotation requires a new secret version")
		}
	}
	if err := requireTerminal(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Enter secret %s %s for %s/%s on %s (input is hidden): ", *name, *version, *service, *environment, *hostAlias)
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return fmt.Errorf("read secret value: %w", err)
	}
	if len(value) == 0 {
		clear(value)
		return errors.New("secret value is required")
	}
	manager := sshtransport.NewManager()
	defer manager.Close()
	receipt, err := secrets.NewSSHBroker(manager).Provision(ctx, host, secrets.ProvisionRequest{
		Project: *applicationID, Environment: *environment, Service: *service,
		Name: *name, Version: *version,
	}, value)
	if err != nil {
		return err
	}
	binding := state.SecretBinding{
		Application: *applicationID, Environment: *environment, Host: *hostAlias,
		Service: *service, Name: *name, Reference: receipt.Digest,
		Version: *version, Status: "present",
	}
	if err := store.UpsertSecretBinding(ctx, binding); err != nil {
		return err
	}
	fmt.Printf("secret binding recorded as metadata only: %s/%s %s/%s=%s\n",
		*applicationID, *environment, *service, *name, *version)
	fmt.Printf("reference it from the Compose file as a file secret:\n  secrets:\n    %s:\n      file: %s\n", *name, receipt.TargetPath)
	if operation == "rotate" {
		fmt.Printf("previous version %s stays on the host until: vps-pilot secret revoke %s %s %s %s %s %s\n",
			current.Version, *applicationID, *environment, *hostAlias, *service, *name, current.Version)
	}
	return nil
}

// validateSecretScope ties a provisioning request to the imported manifest so
// a secret can only be written for a declared service, secret and target.
func validateSecretScope(ctx context.Context, store *state.Store, applicationID, environment, hostAlias, service, name string) (state.Host, error) {
	stored, err := store.GetApplication(ctx, applicationID)
	if err != nil {
		return state.Host{}, fmt.Errorf("application %q is not imported", applicationID)
	}
	var manifest application.Manifest
	if err := json.Unmarshal([]byte(stored.Manifest), &manifest); err != nil {
		return state.Host{}, errors.New("stored application manifest is invalid")
	}
	env, ok := manifest.Environments[environment]
	if !ok {
		return state.Host{}, fmt.Errorf("environment %q is not defined by %s", environment, applicationID)
	}
	declared, ok := manifest.Services[service]
	if !ok {
		return state.Host{}, fmt.Errorf("service %q is not defined by %s", service, applicationID)
	}
	if _, ok := declared.Secrets[name]; !ok {
		return state.Host{}, fmt.Errorf("service %q does not declare secret %q", service, name)
	}
	targeted := false
	for _, hostName := range declared.Deploy.Hosts {
		if manifest.Hosts[hostName].SSHAlias != hostAlias {
			continue
		}
		for _, envHost := range env.Hosts {
			if envHost == hostName {
				targeted = true
			}
		}
	}
	if !targeted {
		return state.Host{}, fmt.Errorf("service %q is not deployed to %q in environment %q", service, hostAlias, environment)
	}
	host, err := store.GetHost(ctx, hostAlias)
	if err != nil {
		return state.Host{}, err
	}
	if host.Environment != environment {
		return state.Host{}, fmt.Errorf("host %q is configured for environment %q, not %q", hostAlias, host.Environment, environment)
	}
	return host, nil
}

func nextVersion(current string) (string, error) {
	if strings.HasPrefix(current, "v") {
		if number, err := strconv.Atoi(strings.TrimPrefix(current, "v")); err == nil && number >= 0 {
			return "v" + strconv.Itoa(number+1), nil
		}
	}
	return "", fmt.Errorf("cannot derive the next version after %q; pass -version", current)
}

func revokeSecret(ctx context.Context, store *state.Store, args []string) error {
	if len(args) != 5 && len(args) != 6 {
		return errors.New("usage: vps-pilot secret revoke <application> <environment> <host> <service> <name> [version]")
	}
	var binding state.SecretBinding
	var err error
	if len(args) == 6 {
		binding, err = store.GetSecretBindingVersion(ctx, args[0], args[1], args[2], args[3], args[4], args[5])
		if err == nil && binding.Status == "revoked" {
			err = errors.New("secret binding version is already revoked")
		}
	} else {
		binding, err = store.GetSecretBinding(ctx, args[0], args[1], args[2], args[3], args[4])
	}
	if err != nil {
		return err
	}
	if binding.Status == "present" {
		fmt.Fprintf(os.Stderr, "revoking the current version %s: plans that bind it will stop passing preflight\n", binding.Version)
	}
	host, err := store.GetHost(ctx, binding.Host)
	if err != nil {
		return err
	}
	targetPath, err := secrets.TargetPathFor(binding.Application, binding.Environment, binding.Service, binding.Name, binding.Version)
	if err != nil {
		return err
	}
	manager := sshtransport.NewManager()
	defer manager.Close()
	if err := secrets.NewSSHBroker(manager).Revoke(ctx, host, secrets.ProvisionReceipt{TargetPath: targetPath}); err != nil {
		return err
	}
	if err := store.RevokeSecretBindingVersion(ctx, binding.Application, binding.Environment, binding.Host, binding.Service, binding.Name, binding.Version); err != nil {
		return err
	}
	fmt.Printf("secret binding %s revoked\n", binding.Version)
	return nil
}

func requireTerminal() error {
	if !isInteractiveTerminal() {
		return errors.New("secret intake requires a trusted interactive terminal")
	}
	return nil
}

// isInteractiveTerminal reports whether stdin and stderr are both a real
// terminal. A character-device check alone also accepts /dev/null.
func isInteractiveTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
}
