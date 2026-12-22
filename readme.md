# PawOps

PawOps is a self-hosted operations MCP system written in Go. It consists of a single control-plane binary (`paw-cp`) and an outbound-only agent (`pawd`) installed on each managed Linux host. The control plane exposes an MCP server, a built-in web console, an agent task channel, and a client deployment package generator.

**Chinese documentation:** [readme_zh.md](readme_zh.md)

## Highlights

- **Outbound-only agents**: managed hosts never open inbound ports; `pawd` uses long polling and heartbeats to talk to `paw-cp`.
- **Modular MCP tools**: 11 independently registered modules with 42 tools; enable or disable each module through `features` on both CP and agent.
- **Manual approval gate**: destructive or state-changing MCP calls create approval requests in the CP state machine; a human approves in the console, then the caller explicitly executes with a one-time nonce.
- **Web console included**: embedded single-page console with no framework, CDN, or external fonts. It covers hosts, scripts, processes, upload/download, client deployment, frontend/backend release, databases, containers, approvals, events, accounts, roles, and tokens.
- **Defense in depth**: CP-side dispatch checks permissions, capabilities, whitelists, and approvals; agents re-validate against the pushed whitelist. Results are masked and audited, and truncation is always explicit.
- **Read-only database access**: MySQL, PostgreSQL, and Oracle queries go through SQL gates and read-only transactions; data-source credentials are encrypted at rest.
- **Release management**: frontend and backend directory/single-file releases with zip validation, daily backups, retention limits, latest-only rollback, release markers, and console-side batch uploads.
- **Process and container management**: console-managed process start/stop scripts and read-only Docker/Kubernetes queries.
- **Single-file deployment packages**: generate architecture-specific `pawd` packages with one-time enrollment credentials and optional systemd scripts.

## Architecture

```text
 MCP client ── Bearer token ──► /mcp      ┐
 Browser ───── session/Basic ─► /console  │
 Agent pawd ── outbound ──────► /v1/*     ├── paw-cp (Go, single binary)
 Admin API ─── Basic Auth ────► /admin/*  │      ├── SQLite (modernc.org/sqlite)
 nginx TLS ───────────────────► :8443     ┘      ├── embedded web assets
                                                  └── generated agent packages

 Managed Linux hosts: pawd (outbound only)
   ├── long-poll task fetch / result reporting / heartbeat
   ├── whitelist enforcement (paths, write roots, exec, deny, script dir)
   ├── cron/metrics/container tag collectors
   └── handlers: fs, file, exec, script, fe, be, container, process
```

### Repository layout

```text
cmd/paw-cp/             control plane entry point (init / serve / enroll)
cmd/pawd/               agent entry point
internal/module/        module contract, pure gate/whitelist logic, modtest helpers
internal/core/          shared infrastructure (store, auth, rbac, approval, dispatch, ...)
internal/agent/         agent poll loop, guard, and per-feature operations
internal/modules/       11 MCP modules, _template, all.go wiring
internal/web/           console APIs, sessions, release/process/db/container handlers, assets/
internal/proto/         CP <-> agent payload types
internal/cronparse/     crontab parser and script path/log/argument extraction
deploy/nginx-paw.conf   TLS reverse-proxy example
CONTRACT.md             module contract (v5)
FEATURES.md             English feature list and verification status
readme_zh.md            Chinese project documentation
AGENT.md                developer memory / working notes
```

## Requirements

- Go 1.26 or newer (`go.mod` declares `go 1.26.11`).
- Linux hosts for running `paw-cp` / `pawd`; the Makefile works under POSIX shell or Git Bash.
- Optional: nginx for TLS termination. No Node.js runtime, external database, or frontend build step is required.

## Quick Start

### 1. Build

```sh
make build          # builds bin/paw-cp and bin/pawd
make packages       # cross-compiles packages/pawd-linux-amd64 and pawd-linux-arm64
```

### 2. Initialize the control plane

```sh
./bin/paw-cp init -config ./paw-cp.json -db ./paw-cp.db -listen 127.0.0.1:18443
./bin/paw-cp serve -config ./paw-cp.json
```

`init` creates the SQLite database, runs migrations, writes `paw-cp.json` with mode `0600`, and prints the administrator username, administrator password, and a bootstrap token **once**. Save them immediately; they are not shown again. Do not commit `paw-cp.json`, `paw-cp.db*`, or generated credentials.

Open the console at `http://127.0.0.1:18443/console` (or through your TLS reverse proxy). The MCP endpoint is `/mcp` and requires a Bearer token created on the Tokens page.

### 3. Enroll a managed host

Use the console **Client Deployment** page (administrator-only) to generate a package, or issue a one-time enrollment credential from the CLI:

```sh
./bin/paw-cp enroll -config ./paw-cp.json -machine-id demo-host -ttl 30m
```

The generated tar.gz contains:

```text
pawd
start.sh
stop.sh
```

Extract it on the target host and run `./start.sh`. The script checks the architecture, writes `agent.json`, registers with the CP using the one-time credential, and erases that credential after registration. By default the process is managed with `nohup` and a PID file; an optional systemd checkbox on the deployment page generates systemd units instead. `PAW_DIR` is the directory containing the scripts.

## Configuration

### Control plane (`paw-cp.json`)

| Field | Description |
|---|---|
| `listen` | CP listen address. Without TLS, `serve` forces the address to `127.0.0.1` and expects a TLS reverse proxy for external access. |
| `tls.cert`, `tls.key` | Optional CP-terminated TLS certificate/key. |
| `db` | SQLite database path. |
| `admin.user`, `admin.password_sha256` | Legacy-compatible administrator credentials; the password hash is also stored in the CP database. |
| `public.url`, `public.cert` | External URL and certificate path used when generating agent deployment packages (e.g. `https://192.0.2.10:8443`). |
| `packages_dir` | Directory containing `pawd-linux-amd64` / `pawd-linux-arm64` packages (default `./packages`). |
| `db_key` | AES-256-GCM key for database data-source passwords. Can be replaced by the `PAW_CP_DB_KEY` environment variable. |
| `poll_wait` | Agent long-poll wait, default `25s`, maximum `25s`. |
| `heartbeat_interval` | Agent heartbeat interval, default `30s`. |
| `task_deadline` | Task deadline, default `10s`, maximum `30s`. |
| `features` | Per-module feature switches; omitted = enabled, explicit `false` = disabled. |

Additional CLI option:

```sh
./bin/paw-cp serve -config ./paw-cp.json -reset-admin-password-file ./new-password.txt
```

The password file should have restricted permissions. The new password must satisfy the password policy; the command updates both the CP database and the legacy configuration field without printing the password.

### Agent state (`agent.json`)

Generated and maintained on each managed host:

| Field | Description |
|---|---|
| `cp`, `caFingerprint` | Control-plane URL and CA certificate fingerprint. |
| `machineId`, `secret` | Host identity and long-lived registration secret. |
| `enrollToken` | One-time enrollment token; cleared after successful registration. |
| `features` | Agent-side per-module switches; omitted = enabled. |
| `fileBackupKeep` | Upload/download history retention count (1–50, default 5). |
| `feBackupKeep`, `feConfigs` | Frontend release retention and target configuration list. |
| `beDirBackupKeep`, `beDirConfigs` | Backend directory release retention and target configuration list. |
| `beFileBackupKeep`, `beFileConfigs` | Backend single-file release retention and target configuration list. |
| `processConfigs` | Process management configuration list. |

Host-specific configuration is authoritative on the host and is not copied into the CP database. CP-side exceptions are its own authentication/account/role/session/token data, database data sources, container tags, and audit/task/metrics/cron records.

## MCP Tools and Modules

All MCP tools use Bearer authentication. A token carries a subset of the account's menu permissions, and the effective MCP permission is the intersection of account permissions and token permissions. Read-only tools are marked `ReadOnly=true`; non-query tools change state and/or require manual approval.

| Module | Tools | Notes |
|---|---|---|
| `machine` | `machine.list`, `machine.describe`, `machine.disk`, `machine.fleet_summary`, `machine.query_perms.get`, `machine.query_perms.set` | Host/fleet/disk/permission management. `set` is non-query and always requires approval. |
| `fs` | `fs.stat`, `fs.list`, `fs.read`, `fs.range`, `fs.tail`, `fs.grep` | Read-only file access under `paths.read` and `denyPaths`. |
| `metrics` | `metrics.query`, `metrics.top` | Time-window metric queries and rankings. |
| `operation` | `operation.get`, `operation.list`, `operation.wait`, `operation.execute`, `operation.abandon` | Approval request lifecycle. `execute` and `abandon` are non-query; approval is completed before creation of the request. |
| `exec` | `exec.run` | Non-query, destructive; currently always requires manual approval. Accepts only a whitelisted executable and an `argv` array, never a command string. |
| `script` | `script.cron.list`, `script.cron.set_meta`, `script.cron.run` | Crontab-derived script list, description editing, and rerun. The two write tools always require approval. |
| `file` | `file.settings.get`, `file.backups`, `file.download`, `file.upload`, `file.restore` | Upload/download operations with idempotency, daily backups, and retention. Upload/restore always require approval. |
| `fe` | `fe.config.list`, `fe.upload`, `fe.rollback` | Frontend package release. Upload/rollback always require approval and targets must exist in the host config list. |
| `be` | `be.file.config.list`, `be.dir.config.list`, `be.file.upload`, `be.file.rollback`, `be.dir.upload`, `be.dir.rollback` | Backend directory/single-file release. All four write tools always require approval. |
| `container` | `container.docker.query`, `container.k8s.query` | Read-only Docker/Kubernetes queries with fixed command whitelists, host tags, and `container` capability. |
| `db` | `db.source.list`, `db.query`, `db.explain` | Read-only database queries through SQL gates and read-only transactions. Data-source CRUD is console-only. |

### Approval workflow

1. Call a tool that requires approval; the CP creates a pending approval request and rejects the call with its approval ID.
2. A human approves or rejects the request in the console **Approvals** page.
3. Call `operation.execute` with the approved request ID. Execution uses the arguments frozen in the request and a one-time nonce.
4. Expired requests (30-minute TTL) are moved to `expired` by a background janitor and before list queries.

Approval decisions are never exposed as MCP tools, so a model cannot approve its own request.

## Web Console

The embedded console has six navigation groups and 14 views plus a profile view:

- **Assets**: Hosts, Scripts, Processes, Upload/Download
- **Deployment**: Client Deployment (administrator only)
- **Release**: Frontend Release, Backend Release
- **Data & Containers**: Database Management, Container Management
- **Audit & Approval**: Approvals, Events
- **Accounts & Tokens**: Accounts (administrator only), Roles (administrator only), Tokens
- **Profile**: opened from the top-right Settings menu (Profile, Logout)

Key UI behaviors:

- Host detail shows system information, resource curves (default 7 days), live `df` disk output, whitelist editors, and query-command permissions.
- Frontend Release, Backend Release, Database, Accounts, and Roles use button-triggered modal forms.
- Release pages and Upload/Download use searchable host combo boxes and server-side fuzzy filtering.
- Frontend/Backend Release and Process Management have “Single host / Batch” tabs.
- Password fields include visibility toggle buttons; token permissions are edited in a collapsible multi-column matrix.
- The console is styled as a light, cool-toned operations workbench with no external assets.

## Security Model

- **Dispatch gate**: tool resolution → token scope → account ceiling → node capability → whitelist precheck → approval → execution → masking → audit.
- **Fail-closed**: audit write failure aborts the call; missing dependencies fail startup; missing approval implementation rejects; feature-disabled modules reject.
- **Whitelists**: `paths.read`, `writeRoots`, `execDirs`, `denyPaths`, and `managedScriptDir`; the root directory and standard system directories are rejected as whitelist roots; `denyPaths` takes priority; versioned optimistic updates require node acknowledgement.
- **Agent-side enforcement**: every task is re-validated on the node with the current whitelist; path checks resolve symlinks and prevent escapes.
- **No shell strings for exec**: `exec.run` takes an executable entry and argument array; the query-command channel additionally requires the host’s selected query commands.
- **Approval state machine**: pending/approved/rejected/expired states, frozen arguments, one-time execution nonce, 30-minute TTL.
- **Masking and audit**: dispatch masks sensitive fields and writes an append-only audit record; console write operations write a `started` record before execution and a final result afterward.
- **Web security**: HttpOnly session cookies, CSRF checks that reject cross-site writes and non-JSON/octet-stream content types, PBKDF2-HMAC-SHA256 password hashing, and optional Basic Auth compatibility for administrators.
- **Transport security**: CP forces loopback when TLS is disabled; use nginx TLS termination (`deploy/nginx-paw.conf`) for external access. Agent traffic is outbound only.
- **Database security**: read-only DQL only, SQL AST/lexical gates, read-only transactions, query row/byte/time limits, encrypted data-source passwords with AES-256-GCM, and no password echo in APIs.
- **Release security**: zip path validation, size/entry limits, tar.gz backup verification, latest-only rollback, release markers unique per host, and no trust in frontend-supplied paths/scripts/marks during batch operations.
- **Explicit truncation**: every limited result sets `Truncated=true`; no silent truncation.

## Data and Backups

- CP SQLite migrations: `core_001` through `core_016` (hosts, enrollment tokens, MCP tokens, tasks, audit, cron entries, metrics, users, approvals, transfers, host IP, query permissions, cron args, script metadata, file uploads, machine tags, data sources, RBAC, multi-role).
- Module migrations are loaded from each module with `module.LoadMigrations`; migrations run in module-name/sequence order.
- Upload/download backups are named `bak_<filename>_<yyyymmdd>`, created at most once per day; retention comes from `agent.json` `fileBackupKeep`.
- Frontend/backend directory releases use `.paw-fe/backups/` (shared engine for backend directories) with `bak_<dirname>_<yyyymmdd>.tar.gz`, `_bak`, and `_rbak` copies; release records live under `.paw-fe/records/`.
- Backend single-file releases use `<filename>_<yyyymmdd>` backups and records under `.paw-be/records/`.

## Development and Testing

```sh
go build ./...
go vet ./...
go test ./...
gofmt -l cmd internal
```

Current test suite: **573 passing tests**.

Useful Make targets:

```sh
make build       # local paw-cp and pawd binaries in bin/
make packages    # linux/amd64 and linux/arm64 pawd packages
make test        # go test ./...
make vet         # go vet ./...
make fmt         # gofmt -l -w cmd internal
```

Frontend syntax check (optional):

```sh
node -e "new Function(require('fs').readFileSync('internal/web/assets/console.js','utf8')); console.log('JS OK')"
```

Module authors must read [CONTRACT.md](CONTRACT.md) before adding or changing a module. Modules must not import other modules; permission checks, masking, and audit belong in dispatch; every module test must call `modtest.RunContract`.

## Deployment with nginx

See [deploy/nginx-paw.conf](deploy/nginx-paw.conf). It terminates TLS on port 8443 and proxies `/console`, `/mcp`, `/admin`, and `/v1` to the loopback CP listener. Configure `public.url` and `public.cert` in `paw-cp.json` so generated agent packages contain the correct external URL and certificate fingerprint. Long-poll wait is 25 seconds and task deadline is 10 seconds; the example proxy timeouts are 300 seconds.

## Status and Known Limitations

- PostgreSQL and Oracle paths are covered by unit tests (driver compilation, DSN, SQL gates, error paths); only MySQL has live-host verification.
- Database writes (INSERT/UPDATE/DELETE/DDL) are intentionally not supported; only read-only DQL is available.
- `exec.log.*` node-side log persistence and paginated reading are not implemented.
- Per-token/per-machine concurrency and QPS throttling are not implemented.
- Process management, batch release uploads, client deployment, account/role management, and data-source CRUD are console-only and not exposed via MCP.
- Batch release uploads support batch upload/release only; batch rollback is not supported.
- Remaining UI work includes one-at-a-time approval view with TTL countdown, host-grouped scripts with a cron registration entry, a token issuance form/reachability matrix, and dark mode.

## Documentation

- [FEATURES.md](FEATURES.md) — complete English feature list and verification results
- [readme_zh.md](readme_zh.md) — Chinese project documentation
- [CONTRACT.md](CONTRACT.md) — module contract and frozen interfaces (v5)
- [AGENT.md](AGENT.md) — developer memory and implementation notes
- [deploy/nginx-paw.conf](deploy/nginx-paw.conf) — TLS reverse-proxy example
