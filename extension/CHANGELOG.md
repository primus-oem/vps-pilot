# Changelog

## 0.1.1 — Preview

- Fixed: a write to the local state could fail with "database is locked" when the editor, the MCP server and the CLI used it at the same time. Writers now wait for the lock, and reads no longer block writes (SQLite WAL).
- New icons: a monochrome Activity Bar icon that follows the theme (it was shown as a grey square) and a transparent extension icon that no longer appears as a white tile on dark themes.
- Packages for every platform (Linux, macOS Intel and Apple Silicon, Windows) are published; 0.1.0 reached the Marketplace only for macOS Apple Silicon.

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
