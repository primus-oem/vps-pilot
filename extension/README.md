# VPS Pilot

Plan, approve and deploy Docker Compose services on your own Linux servers over SSH, from VS Code. Includes a local MCP server so AI agents can plan and inspect releases but never approve them.

> **Preview.** VPS Pilot is in early development. Do not use it to manage production infrastructure yet. See [Limitations](#limitations).

## What it does

- **Infrastructure view.** The Activity Bar shows your SSH hosts, applications, environments and services. It also shows the status of each secret and the release history of each environment. From any item you can open the host dashboard, test SSH, deploy, provision or rotate a secret, or open a release.
- **Deployment panel.** A step-by-step flow: **Select → Plan → Preflight → Approve → Deploy**. It includes:
  - service cards and an interactive dependency graph;
  - the risk level, findings and diff of the plan;
  - the per-service impact report;
  - live per-service progress from the operation journal.
- **Host dashboard.** Read-only health for each host: system, uptime, disk usage, systemd state, Docker, the Compose version and Compose projects. You can turn on automatic refresh.
- **Immutable, digest-bound plans.** A plan pins image digests, targets, SSH identity, secret versions and policy overrides. Any change produces a new plan.
- **Approval only in a trusted terminal.** To approve, you type a confirmation phrase in an integrated terminal. The approval is bound to one plan and one actor, expires after five minutes and can be used once. Neither the panel nor an AI agent can approve.
- **File-backed secrets.** You enter secret values with hidden input in a terminal. They are written over SFTP to a private file on the host and never pass through the editor, the MCP server or the journal.
- **Safe defaults.** By default, deployments may not use:
  - stateful services;
  - host bind mounts;
  - published ports.

  Each of these needs an explicit override, which raises the plan to critical risk and requires a longer approval phrase. A stateful override also requires a backup reference.

  The following are always denied, even with an override:
  - mounting the Docker socket or protected host paths;
  - privileged containers;
  - host namespaces;
  - added capabilities;
  - devices;
  - `build`.
- **MCP server for agents.** It offers typed tools only, with no arbitrary shell: hosts, health, plans, preflight, release status and execution of an already approved plan.

## Getting started

1. **Install the extension.** It bundles the VPS Pilot core for your platform and verifies the core against its SHA-256 checksum before starting it.
2. **Add an SSH host.** Choose **Add SSH Host…** in the VPS Pilot view. The host name, user and key are taken from `~/.ssh/config` when you leave them empty. The host key must already be in `~/.ssh/known_hosts`: VPS Pilot never accepts an unknown key. Then **Test SSH Connection**.
3. **Import an application manifest.** Use **Import Manifest…** in the VPS Pilot view title bar.
4. **Deploy.** Choose **Deploy…** on an environment. Select services, create a plan, run the read-only preflight, approve in the terminal, then deploy.

## Requirements

- Linux hosts reachable over SSH, with key or `ssh-agent` authentication and a pinned host key.
- Docker Engine with the Compose V2 plugin on each host.
- Images referenced by immutable digests (`registry/name@sha256:…`).

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `vpsPilot.binaryPath` | empty | Path to the core executable. When empty, the bundled, checksum-verified core is used, or `vps-pilot` from `PATH` if no core is bundled. You can set this only in user or machine settings: a workspace cannot override it. |

## Privacy and telemetry

VPS Pilot collects **no telemetry**. All state (hosts, manifests, plans, approvals, the journal and secret metadata) stays in a private SQLite database on your machine. The extension connects only to the SSH hosts you configure.

## Limitations

- **Not yet validated against real servers.** The executor, secret binding, overrides and the editor UI have automated tests, but have not been validated end to end against a disposable VPS.
- **Data is not rolled back.** Database migrations, automated backups and recovery are incomplete. Data and schema changes are not rolled back automatically. A stateful override records your backup reference but does not create or verify a backup.
- **Secret file ownership.** Compose file secrets are mounted with the owner and mode of the file on the host. A container that runs as a non-root user may need a matching owner on the host.
- **Local coordination only.** Locks and the journal live on your machine. They do not coordinate between several operators.

## Security

Report vulnerabilities privately as described in [SECURITY.md](https://github.com/primus-oem/vps-pilot/blob/main/SECURITY.md).

## License

Apache-2.0
