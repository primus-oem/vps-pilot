# VPS Pilot

<p align="center">
  <img src="./extension/media/pilot-logo.png" alt="VPS Pilot logo" width="180">
</p>

VPS Pilot is a local Go MCP server and CLI, with a TypeScript extension for Visual Studio Code. The project is intended to help operators inspect and manage multi-service applications on VPS hosts through explicit, reviewable operations.

The product is being built for multiple hosts, environments, repositories, and services. The target workflow includes Docker Compose deployments, locally provisioned file-backed secrets, health checks, deployment history, and recovery plans. These capabilities are not all implemented yet.

## Current Status

The repository contains an early development implementation:

- The Go CLI provides `version` and starts an MCP stdio server with `mcp`.
- The MCP server exposes policy capabilities and a narrowly scoped, approval-gated Compose executor; arbitrary SSH/shell commands are not exposed.
- SQLite local state is initialized with a versioned schema and restricted file permissions.
- SQLite uses the pure-Go `modernc.org/sqlite` driver, so Core builds do not require a C compiler or CGO.
- A strict SSH/SFTP connection manager foundation supports private keys, `ssh-agent`, pinned `known_hosts`, deadlines and connection reuse.
- SSH hosts persist in SQLite and can be managed through `vps-pilot host list|add|test`.
- MCP exposes read-only `hosts_list` and `host_connection_test`; host configuration remains a local CLI operation.
- Read-only `get_host_health` runs fixed uname/disk/systemd/Docker/Compose operations with output limits and secret/control-character sanitization.
- Strict local YAML application manifests support cycle-safe dependency graphs and Compose mappings.
- CLI `app validate|import|list|graph|inventory|plan|show|preflight|approve|deploy|reconcile|status|releases` and MCP release tools support immutable plans, read-only remote preflight, and approved execution.
- Release plans bind immutable image digests, explicit targets and SSH identity, policy/risk findings, and a diff against the previous locally planned version. Preflight binds bounded Compose configuration and runtime digests; a missing baseline is reported explicitly.
- `app approve` records a five-minute, terminal-confirmed approval bound to the exact preflighted plan and target identity. Execution revalidates the target, policy, Compose configuration and health.
- Execution supports file-backed Compose secrets bound by the plan. Stateful/managed services, non-protected host bind mounts and published ports are allowed only through explicit plan-bound overrides; environment values, `build`, privileged mode, host namespaces, added capabilities, devices, relaxed security options and mounts of the Docker socket or protected host paths are always denied.
- Policy overrides (`--allow-stateful` with a mandatory `--backup-ref`, `--allow-bind-mounts`, `--allow-published-ports`) are part of the plan digest, raise the plan to `critical` risk, and require the longer `APPROVE HIGH-RISK <digest>` phrase. Preflight records a per-service impact report (volumes, ports, secrets and consequences) that is shown at approval.
- The VS Code extension registers the configured local executable as an MCP server.
- The VS Code Activity Bar has an **Infrastructure** view: hosts, applications, environments, services with secret status, and the release history of every environment, with inline actions (open host dashboard, test SSH, deploy, provision/rotate secret, open release) and manifest import.
- The **host dashboard** shows the read-only health report (system, uptime, disk usage, systemd state, Docker, Compose version and projects), the applications that target the host, and optional 60-second auto-refresh.
- Secret bindings and rotation metadata are stored in local SQLite; MCP output and CLI records do not contain secret values or raw references.
- The deployment panel (`VPS Pilot: Deploy…`) shows the steps Select → Plan → Preflight → Approve → Deploy, service cards and an interactive dependency graph, recent releases, and per-service deploy progress. It selects services and overrides, creates the plan, runs preflight, shows risk, diff, secrets and impact, opens the approval in an integrated terminal (the core still requires a real TTY and the typed phrase), deploys with journal-based progress and reconciles. Secrets are provisioned from the panel or `VPS Pilot: Provision or Rotate Secret` through a terminal with hidden input.
- `vps-pilot app status <digest>` and the read-only MCP tool `release_status` report the plan phase, approval state and journaled steps.
- `vps-pilot app releases <app> [-environment <env>]` lists the release history with phases, `app show <digest>` prints a stored plan after verifying its digest, and `host list -json` lists hosts without identity paths.
- The core exposes reconcile tooling and reports Compose/runtime divergence without mutating hosts.
- Secret provisioning (`vps-pilot secret bind|rotate|revoke|list`) reads the value with hidden terminal input, checks the scope against the imported manifest, and writes it over SFTP to `/srv/vps-pilot/secrets/<app>/<env>/<service>/<NAME>.<version>` (mode 0600, atomic rename, never overwritten). Planning binds the current version of every declared secret; preflight verifies that the Compose file mounts exactly those versions as `secrets: file:` and that each remote file is a private regular file; execution re-checks both. Rotation creates a new version, keeps the previous file until it is explicitly revoked, and invalidates plans that bound the old version.
- A local Docker Compose smoke test was executed successfully against PostgreSQL 17 on the Docker Desktop daemon.

The deployment executor, secret binding, overrides and MCP/CLI entry points have automated fake-remote coverage, but have not been validated against a disposable VPS. The editor UI is covered by parser unit tests and a DOM simulation of the webviews, but has not been exercised in an automated VS Code Extension Host. Compose file secrets are bind-mounted with the host file's owner and mode, so a container running as a non-root user may need a matching owner on the host. Database migrations, automated backups and recovery remain incomplete; a stateful override records the operator's backup reference but does not create or verify a backup. The journal and leases are local SQLite controls, not distributed coordination. Do not use this version to manage production infrastructure.

## Requirements

- Go 1.25 or newer
- Node.js 22 or newer and npm

## Build and Test

Run the Go checks from the repository root:

```sh
cd core
go test -p=1 ./...
go vet ./...
go build ./cmd/vps-pilot
```

Run the extension checks. Tests run on three levels:

```sh
cd extension
npm ci
npm audit --omit=dev
npm test                  # unit tests + webview tests (real media/ scripts in a DOM)
npm run test:integration  # real VS Code Extension Host with the bundled core
npm run compile
```

`npm run test:integration` builds the core for the current platform into `extension/bin/` (with `SHA256SUMS`), downloads VS Code stable into `extension/.vscode-test/`, and runs the suite in `tests/integration/`. The core runs with a private temporary state directory (`VPS_PILOT_STATE_DIR`), so your real state is never read or written. On headless Linux, wrap the command in `xvfb-run -a`.

## Install

Install **VPS Pilot** (`PetruReaboi.vps-pilot`) from the VS Code Marketplace. Each platform package (linux-x64, linux-arm64, darwin-x64, darwin-arm64, win32-x64) bundles the core, which the extension verifies against its SHA-256 checksum before starting it.

To try a local build instead:

```sh
cd extension
npm run bundle-core && npx vsce package --no-dependencies
code --install-extension vps-pilot-*.vsix
```

## Release

Releases are published by `.github/workflows/release.yml`:

1. Bump `version` in `extension/package.json` and add a `CHANGELOG.md` entry.
2. Push a tag `vX.Y.Z` that matches the version.
3. The workflow runs the full CI (Go race tests, Docker integration, unit, webview and VS Code integration tests on Linux and macOS), packages five platform VSIX files with the bundled core, and waits for approval in the `marketplace` environment.
4. Once approved, it publishes to the VS Code Marketplace through trusted publishing (GitHub OIDC, no stored token) and attaches the VSIX files and `SHA256SUMS` to a GitHub release.

Start the local MCP server from `core/`:

```sh
go run ./cmd/vps-pilot mcp
```

The server uses stdio for MCP. Its standard output is reserved for the protocol; diagnostics are written to standard error. The `mcp` command creates local state under the operating system's user configuration directory, or in `$VPS_PILOT_STATE_DIR` when that variable is set to an absolute path.

## Security Direction

The implementation is intended to keep credentials and secret values out of MCP arguments and responses. Planned operations will use verified SSH host keys, typed plans, local approval for production changes, and an auditable journal. These controls are not yet a complete deployment security boundary because deployment features are still under development.

Compose file-backed secrets are not encrypted at rest. Access to a rootful Docker socket or membership in the Docker group is generally equivalent to root access on the host. A deployment failure may leave partial changes, so recovery must be based on verified host state rather than an assumption of automatic rollback.

This project has not undergone an independent security audit and is not production-ready.
