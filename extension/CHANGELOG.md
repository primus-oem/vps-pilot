# Changelog

## 0.1.0 — Preview

First preview release.

- **Infrastructure view:** hosts, applications, environments, services, secret status and release history, with actions on each item.
- **Deployment panel:** guided Select → Plan → Preflight → Approve → Deploy flow, dependency graph, plan risk and diff, per-service impact, and live progress.
- **Host dashboard:** read-only health of each SSH host.
- **Plans and approval:** immutable, digest-bound release plans and read-only remote preflight. Approval happens in a terminal, is single-use and expires after five minutes.
- **Secrets:** file-backed Compose secrets with versioned rotation, entered only in a terminal.
- **Policy overrides:** explicit overrides for stateful services, bind mounts and published ports. Each raises the plan to critical risk.
- **MCP server:** typed tools for planning, preflight, status and the execution of approved plans.
- **Bundled core:** a platform-specific core ships with the extension and is verified against its SHA-256 checksum before it starts.
