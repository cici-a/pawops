# PawOps — Feature List

- **Verification environment:** Linux x86_64, Go 1.27.4 (documentation address `192.0.2.10`), 2026-12-18
- **Verification method:** local and live-host `go build` / `go vet` / `go test` (637 tests), end-to-end MCP tests (42 tools / 11 modules), nginx reverse proxy, and a real browser
- **Notes:**
  - “Passed” means the feature was exercised on a live host through MCP or the console, not inferred from unit tests alone.
  - Tools marked **(non-query)** have `ReadOnly=false`; they change state and/or require manual approval.
  - Tools marked **[MCP-exposed by explicit request]** are non-default management operations explicitly exposed as MCP tools.

## 1. Host Management and Fleet

| Feature | Description | Verification |
|---|---|---|
| `machine.list` | List managed hosts: platform, agent version, capabilities, whitelist version, last heartbeat (read-only, no approval) | Passed [MCP-exposed by explicit request] |
| `machine.describe` | Single-host details: machine ID (communication IP), capability list, full whitelist, tags, authorization scope | Passed [MCP-exposed by explicit request] (host detail system information) |
| `machine.disk` | Host detail disk section: live `df` from the node (filesystem/type/size/used/available/use%/mount point) | Passed (4 rows on live host) [MCP-exposed by explicit request] |
| `machine.query_perms.get` | Host detail default-permissions row: show selected state of 43 query commands | Passed (43/43) [MCP-exposed by explicit request] |
| `machine.query_perms.set` **(non-query)** | Host detail “Edit” default permissions: replace the selected query commands as a whole; **requires manual approval** | Passed (approval executed, 2/43 selected; restored to 43/43 via console) [MCP-exposed by explicit request] |
| One-time enrollment credential | `paw-cp enroll` issues a credential bound to a `machineId`; invalid after use | Passed |
| Agent registration | `pawd` calls outbound `POST /v1/enroll` to obtain a long-lived secret; plaintext is never stored in the database | Passed |
| Heartbeat | Reports every 30s and returns whitelist version; version changes are pushed immediately | Passed (whitelist v1 applied) |
| Long-poll task fetch | Nodes only make outbound connections and open no inbound ports; tasks are fetched by long polling | Passed |
| Capability reporting | Agent reports executable task categories `[be container diskusage exec fe file fs process procscan script]` | Passed |

## 2. File Management (Read-only Operations)

| Feature | Description | Verification |
|---|---|---|
| `fs.list` | List directory entries (name, type, size, permissions, mtime) (read-only, no approval) | Passed [MCP-exposed by explicit request] |
| `fs.read` | Read file content, up to 64 KiB per call; over-limit results set `truncated` (read-only, no approval) | Passed [MCP-exposed by explicit request] |
| `fs.stat` | File metadata: size, permissions, mtime, line count (read-only, no approval) | Passed [MCP-exposed by explicit request] |
| `fs.tail` | Read the last N lines of a file backwards, never returning half a line (read-only, no approval) | Passed [MCP-exposed by explicit request] |
| `fs.grep` | Regex-filter file content, returning only matches and line numbers; supports `offsetBytes` continuation (read-only, no approval) | Passed [MCP-exposed by explicit request] |
| `fs.range` | Read a byte range of a file (`offset` + `length`) (read-only, no approval) | Passed [MCP-exposed by explicit request] |
| Path whitelist | `paths.read` whitelist plus hard `denyPaths` rejection (`*.pem` takes priority over the whitelist) | Passed |
| Explicit truncation | Over-limit results always set `Truncated=true`; never silently truncated | Passed |

## 3. File Transfer

| Feature | Description | Verification |
|---|---|---|
| `file.settings.get` | Upload/download page “retention count”: read `fileBackupKeep` from host `agent.json` (default 5) | Passed (live host keep=5) [MCP-exposed by explicit request] |
| `file.backups` | Upload/download page “history copies”: list `bak_*` copies for a target file under `writeRoots` | Passed (live host listed `bak_app.conf_20261216`) [MCP-exposed by explicit request] |
| `file.download` | Upload/download page “download”: inline base64 content (limit 32 KiB; larger files use the console Upload/Download page; aligned with MCP 64 KiB text limit) | Passed (14-byte `data/a.txt` SHA matched; >32 KiB rejected with console-page guidance) [MCP-exposed by explicit request] |
| `file.upload` **(non-query)** | Upload/download page “upload”: inline base64 upload (≤32 KiB), idempotent skip, one backup per day, retention trimming; **requires manual approval** | Passed (approval wrote `mcp-v1`; identical content returned `skipped`) [MCP-exposed by explicit request] |
| `file.restore` **(non-query)** | Upload/download page “rollback”: overwrite the target with a selected history copy; **requires manual approval** | Passed (approval restored `version-1`) [MCP-exposed by explicit request] |

## 4. Controlled Execution

| Feature | Description | Verification |
|---|---|---|
| `exec.run` **(non-query)** | Execute a whitelisted executable with an `argv` array; never accepts a command string | Passed (`/bin/echo`, `/usr/bin/id`) |
| Exec approval | Destructive and always requires manual approval | Passed (approval → approve → execute → succeeded) |
| Process-group timeout | `Setpgid` plus killing the entire process group | Not verified (no timeout case constructed) |
| Output truncation | 64 KiB limit; over-limit results set `truncated` | Not verified (no oversized exec output case constructed) |
| Exit-code semantics | Non-zero exit code is not an execution error; only startup failure is an error | Passed (`/bin/echo`, `/usr/bin/id` returned exit codes) |
| Out-of-whitelist rejection | Reject when `execEntry` is not in `execDirs` | Passed (`/bin/sh` rejected) |

## 5. Script Management

| Feature | Description | Verification |
|---|---|---|
| `script.cron.list` | Script page list: sourced from crontab parsing, aggregated by `(machine, script path)`; fuzzy combined query by name and host | Passed (2 scripts on live host) [MCP-exposed by explicit request] |
| `script.cron.set_meta` **(non-query)** | Script page “Edit”: update human-readable description (`script_meta`); **requires manual approval** | Passed (approval updated list description) [MCP-exposed by explicit request] |
| `script.cron.run` **(non-query)** | Script page “Run”: rerun a script from crontab with arguments; **requires manual approval** | Passed (approval; log written to `./log/a.sh_20261215.log`) [MCP-exposed by explicit request] |

## 6. Approval

| Feature | Description | Verification |
|---|---|---|
| `operation.list` | List approval requests (state, arguments, `argsHash`, decision maker) | Passed |
| `operation.get` | Get one approval request | Passed |
| `operation.wait` | Block until result (≤10s; returns `pending` on timeout) | Not verified |
| `operation.execute` **(non-query)** | Execute an approved request (one-time nonce; invalid after use) | Passed (second execution rejected) |
| `operation.abandon` **(non-query)** | Abandon an approved but unexecuted request | Not verified |
| `/console/api/approvals/{id}/approve` | Console approval (session cookie login; Basic Auth no longer accepted on console) | Passed (200) |
| `/console/api/approvals/{id}/reject` | Console rejection (session cookie login; Basic Auth no longer accepted on console) | Not verified |
| Frozen approval arguments | Execution uses arguments frozen in the approval request, not current caller input | Passed (audit args match approval) |
| Rejection includes approval ID | MCP rejection contains the `apr_` ID so the model can call `operation.get/execute` | Passed |
| Approval expiration | TTL 30 minutes; expired requests become `expired` in place | Not verified (no expiration case constructed) |
| No MCP approve tool | Approval is done only in the console; the model cannot approve its own requests | Passed (no approve tool in the tool list) |

## 7. Scheduled Tasks (Cron)

| Feature | Description | Verification |
|---|---|---|
| Script-path extraction | Statically extract script path from command lines; mark `unknown` when extraction fails | Passed |
| Scheduled reporting | Collect immediately after registration, then every 6 hours | Passed |
| Full replacement | Each report fully replaces that machine’s `cron_entries` | Passed (unit test) |

## 8. Monitoring

| Feature | Description | Verification |
|---|---|---|
| `metrics.query` | Query metrics in a time window (1-minute / 5-minute buckets), returning min/max/avg/samples | Passed [MCP-exposed by explicit request] (host detail resource curves) |
| `metrics.top` | Return machines with the highest/lowest current value for a metric | Not verified (only missing-argument validation tested) |
| Node collection | Every 30s: `/proc/stat`, loadavg, meminfo, disk usage | Passed |
| Per-minute aggregation | Min/max take extremes within a bucket; avg is weighted by sample count | Passed |
| Rollup and retention | After 7 days roll 1-minute buckets into 5-minute buckets; delete after 90 days | Passed (unit test) |
| First sample has no `cpu.usage` | First collection has no delta; missing value is not filled with 0 | Passed (unit test) |
| Fleet summary monitoring | Fleet page ranks hosts by CPU / memory / disk: host IP and usage, descending by default and switchable to ascending; disk uses the highest-utilization mount as whole-host usage; disk card adds a manual “排除系统目录” toggle (`aria-pressed`) that refetches with `diskExcludeSystem=1` and ranks only non-system mounts (complementary to the default all-mounts view); clicking host IP opens host detail | Passed (three cards rendered; default disk 70.0% on `/boot`; toggle active shows data mount `/data`; title updates and ascending/descending still works; unit tests cover system mount filtering, no-data hosts, raw df cache reuse) |
| `machine.fleet_summary` | Fleet summary: return rankings for all hosts by CPU / memory / disk (descending by default; each row has rank, host IP, usage; disk uses the highest live `df` mount); read-only, no approval | Passed (three rankings returned; disk 70% `/boot` matches console; `readOnlyHint=true`; token without scope rejected) [MCP-exposed by explicit request] |

## 9. Users and Tokens (Authentication)

| Feature | Description | Verification |
|---|---|---|
| No token-validation cache | Query the database on every request; revocation takes effect immediately | Passed |
| Disabled-user enforcement | If a user is missing or disabled, all of that user’s tokens are invalid | Passed (unit test) |

## 10. Management Console

| Feature | Description | Verification |
|---|---|---|
| Basic Auth | Administrator password uses PBKDF2-HMAC-SHA256 (compatible with legacy SHA-256 and auto-upgraded); Basic Auth retained only for legacy `/admin` endpoints and is separate from user tokens; console page/API accepts session cookie only | Passed (unauthenticated 401; token as password 401; Basic Auth on console API 401 and `/console` falls back to login page; `/admin` unchanged) |
| `/console` | Single-page console (no framework, no CDN, embedded assets) | Passed (401/200; page content not verified item by item) |
| `/console/api/events` | Unified audit stream (including denials and failures) | Passed |
| `/console/api/approvals` | Approval list | Passed |
| `/console/api/machines` | Fleet list | Passed |
| `/console/api/fleet/summary` | Fleet summary ranking: three dimensions, each returning rank/host IP/usage; disk uses highest live `df` mount (same as detail); optional `?diskExcludeSystem=1` or `true` excludes `/`, `/boot`, `/dev`, `/proc`, `/sys`, `/run`, `/tmp`, `/var`, `/usr`, `/opt`, `/home` (including sub-mounts) and pseudo/tmpfs filesystems; hosts without samples sort last; concurrency limit 16, offline hosts skipped, 10s cache stores raw df rows so toggling reuses cached rows; default/MCP behavior unchanged | Passed (three rankings; disk 70% `/boot` matches detail; unit tests cover default vs exclude, `/data` kept, no-data host, cache reuse across modes, query values 1/true/0) |
| `/console/api/machines/{id}` | Host detail: system information + full whitelist + resource curves + disk `df` + query-command permissions | Passed (real browser opened `demo-host`) |
| Host detail page | Click a host name from the fleet to open detail: system information + resource curves (default 7 days) + disk `df`; back button says “Back to list” | Passed (7 days / 24 hours / 1 hour switchable) |
| Machine ID displays communication IP | Console machine name/detail “Machine ID” shows node-reported communication IP (multi-NIC: route egress, excluding VIP) | Passed (`demo-host` → `192.0.2.10`) |
| Script page (crontab) | Script list from crontab parsing: name/host(IP)/description(editable)/script path/log path/schedule/default arguments/actions; empty values show “None”; fuzzy combined query by name and host(IP); rerun validates `run_as`, arguments split with shell rules | Passed (2 scripts on live host; query/edit description/rerun log written) |
| Default permissions (query commands) | Host detail system-information table adds an “Actions” column and a “Default permissions (query commands)” row; edit can check 43 read-only query commands (all checked by default); MCP query commands come only from this selection | Passed (unchecking `df` made `exec.run` rejected; rechecking moved it to approval) |
| Disk section (`df`) | Detail page displays live node `df` directly (filesystem/type/size/used/available/use%/mount point) instead of historical curves | Passed (4 rows on live host; same source as `machine.disk`) |
| `/console/api/scripts` | Script list | Passed |
| `/console/api/tokens` | Token list | Passed |
| `/console/api/approvals/{id}/approve` | Page button approves; state immediately becomes `approved` | Passed (real browser click) |
| Console page rendering | 14 menu views (Hosts / Scripts / Processes / Upload-Download / Client Deployment / Frontend Release / Backend Release / Database / Containers / Approvals / Events / Accounts / Roles / Tokens) plus Profile render in browser | Passed (real browser verified views, modals, and forms) |
| Upload/download page | Console “Upload/Download” menu: upload/download host files by full path and file name; same functionality exposed as `file.*` MCP tools (see File Transfer) | Passed (live host uploaded `app.conf`, downloaded `data/a.txt`) |
| Upload idempotency | If the target host already has identical content (same SHA-256), return immediately without transferring chunks | Passed (repeat upload of v1 returned `skipped`) |
| Overwrite backup | Before overwrite, keep one copy per day named `bak_<filename>_<yyyymmdd>`; later uploads on the same day overwrite directly | Passed (v2 created `bak_app.conf_20261216`; v3 did not create another) |
| History copies and rollback | Copy list reads `bak_*` files directly from the host (no database); rollback to a selected version; rollback also creates a same-day copy before overwriting | Passed (after rollback `app.conf=version-1`) |
| Retention count | `keep` stored in host `agent.json` as `fileBackupKeep` (default 5, range 1–50); CP reads and applies it through node tools without storing it | Passed (changing `agent.json` to 2 took effect without restart; rollback trimmed to 2) |
| Retention count modification | Console read-only (`pawd` has no write-back channel for the config file); `PUT` returns 405 | Passed (`PUT` 405) |
| File whitelist | Upload/download/rollback all pass secondary node `guard` read/write whitelist validation | Passed (write to `/etc` rejected; read of `up` directory rejected) |
| Whitelist edit (`paths.read`/`writeRoots`) | Host detail adds “Edit” buttons to these two rows; one directory per line, whole-table replacement (exec/deny/scriptDir unchanged); `whitelist_version+1`; optimistic-lock conflict 409; heartbeat delivery; `appliedVersion` catches up after node ack; console audit written | Passed (real browser saved v3→v4, then restored v5/5; unit tests cover 409 and audit) |
| Whitelist validation | Reject root `/` and standard system directories (`/bin`, `/sbin`, `/usr`, `/etc`, `/root`, `/var`, `/tmp`, `/home`, etc.); reject relative paths, `..`, empty string; business subdirectories under system directories allowed; `execDirs` allows system binaries; `denyPaths` allows wildcards/plain file names; `managedScriptDir` also rejects `/` and system directories | Passed (`/`, `/bin`, `/root`, `/etc` all 400; `/opt/paw-demo/up` allowed and upload succeeded) |
| Whitelist edit (`execDirs`) | Host detail adds “Edit” button to `execDirs`: one executable file or directory per line; absolute path, no `..`, no `/`; system binaries allowed (`/bin/echo`, `/usr/bin/id`); whole-table replacement; omitted fields unchanged; version lock, heartbeat delivery, console audit same as above | Passed (real browser saved `/bin/echo`, `/usr/bin/id`; whitelist version 5→8; unit tests cover invalid 400, old values unchanged, 409, audit) |
| Whitelist edit (`denyPaths`) | Host detail adds “Edit” button to `denyPaths`: one rule per line; supports absolute paths, wildcards (e.g. `*.pem`), and plain file names; reject empty string and `..`; whole-table replacement; omitted fields unchanged; version lock, heartbeat delivery, console audit same as above | Passed (real browser saved `*.pem`; unit tests cover invalid 400, deduplication, old values unchanged, 409, audit) |
| Whitelist edit (`managedScriptDir`) | Host detail adds “Edit” button to `managedScriptDir`: one absolute path; no `..`, no `/`, no standard system/sensitive directories; empty means unset; version lock, heartbeat delivery, console audit same as above | Passed (real browser saved `/opt/paw-demo/scripts`; unit tests cover invalid 400, clearing, old values unchanged, 409, audit) |
| nginx reverse proxy | nginx terminates TLS on 8443 and proxies web and MCP on the same port | Passed (`deploy/nginx-paw.conf`) |
| Audit persistence | Every call records actor, token, machine, tool, `paramsSummary`, `approvalId`, `denyLayer`, result code | Passed (visible in events) |

## 11. Security and Core Mechanisms

| Feature | Description | Verification |
|---|---|---|
| dispatch seven-step gate | Tool resolution → scope → user ceiling → capability → whitelist → approval → execution → masking → audit | Passed |
| Audit write failure aborts call | If audit cannot be written, the call is aborted and no result is returned | Passed (unit test) |
| Dependency-missing fail-closed | `New` returns error on missing dependency; missing approval implementation rejects | Passed (unit test) |
| Masking | Arguments and results are masked according to rules before returning | Passed (unit test) |
| Feature switches | Separate sets on CP and agent; not listed = enabled, explicit `false` disables | Not verified (no live switch-off case constructed) |
| Independent module registration | Add/remove a module by changing only `internal/modules/all` | Passed (11 modules, 42 tools) |
| Migrations | Core migrations run first, then module migrations in lexical order; each in its own transaction | Passed |

## 12. Client Deployment (Administrator)

| Feature | Description | Verification |
|---|---|---|
| Client Deployment menu | Independent “Deployment” group in the console (after “Assets”); visible/usable only by built-in administrator; hidden for normal accounts and API returns 403; not assignable as a role permission and not exposed via MCP | Passed (administrator sees menu and page; temporary normal account gets 403 for meta/package) |
| Legacy `/deploy` entry | Standalone deployment page merged into the console; `/deploy` 302 to `/console#deploy`; old Basic Auth download entry removed | Passed (live host `/deploy` 302; through nginx 302 to `/console#deploy`) |
| Deployment package generation | `POST /console/api/deploy/package` builds a tar.gz on demand: `pawd` + `start.sh` + `stop.sh` (embedded CP URL, certificate fingerprint, one-time credential); writes `deploy.package` audit | Passed (14.2 MB package content correct on live host; audit `started`/`ok`; summary includes startup mode) |
| Cross-compiled packages | `make packages` produces `pawd-linux-amd64` / `pawd-linux-arm64`; page shows availability per architecture | Passed (amd64 x86-64 42 MB / arm64 AArch64 40 MB; meta both available) |
| Multi-NIC IP selection | Without `public.url`, use selected NIC IP + port; with `public.url`, `public.url` wins and NIC IP is display-only | Passed (live host returned `eth0`/`eth1`; with `public.url`, effective URL fixed to `https://192.0.2.10:8443`, radio disabled) |
| `start.sh` / `stop.sh` | Architecture check, write `agent.json` (with `enrollToken`), self-register, erase credential after registration; `PAW_DIR` is the package directory; default nohup + pidfile, no systemd | Passed (real `start.sh` self-registered `deploy-demo-test` in a temp directory; secret written; `PAW_ENROLL` line erased; `PAW_DIR` is package dir; bin/etc/log/pid all inside package; default script mode starts/stops pid; `sh -n` syntax passes) |
| systemd option | Deployment page adds “Use systemd to manage process” checkbox, unchecked by default; systemd service script generated only when checked | Passed (default package `PAW_USE_SYSTEMD='0'`; when checked, both scripts use `'1'`; default does not call `systemctl`) |

## 13. Frontend Release

| Feature | Description | Verification |
|---|---|---|
| Frontend Release page | Console “Frontend Release” menu: select host, parent directory, frontend package directory name, upload and release zip; show current state/history copies/release records/config list | Passed (real browser rendered `#fe`: 1 config, current v4.zip, 1 history copy, 6 release records) |
| Zip format compatibility | Go `archive/zip`, supporting Store/Deflate/Zip64, Windows backslash paths, GBK/GB18030 file names | Passed (unit test: GBK file name extracted as UTF-8; live-host zip upload passed) |
| Zip structure validation | Must contain the frontend package directory; loose files at zip root rejected; rename extracted directory when its name differs from the target directory name | Passed (live host root-level `index.html` returned 400; `build`→`dist` rename succeeded) |
| Extra directory cleanup | Non-frontend top-level directories and junk entries (`__MACOSX`, `.DS_Store`, etc.) are not extracted and are reported | Passed (live-host v3.zip returned `removed=["__MACOSX","extra",".DS_Store"]`; target only `index.html`) |
| Zip idempotency | If current release zip SHA-256 equals uploaded zip, skip upload and switch | Passed (repeat v3.zip returned `skipped=true`, record count unchanged) |
| Overwrite upload needs no backup | Zip upload writes only to a temporary directory and does not create `bak_` copies | Passed (no zip copies under `.paw-fe/backups`) |
| History copy backup | Before overwrite, tar.gz the current directory to `.paw-fe/backups/bak_<dirname>_<yyyymmdd>.tar.gz`; verify readable and entry count matches; only first release of the day creates backup | Passed (live-host v2 created `bak_dist_20261216.tar.gz`; v3/v4 did not create another that day) |
| Dual protection | `_bak`/`_rbak` directories also live under `.paw-fe/backups/`, retained alongside tar.gz copies | Passed (live-host `dist_bak` kept old version; `dist_rbak` kept pre-rollback version) |
| Release flow | a) upload zip → b) tar.gz backup and verify → c) `mv` current directory to `_bak` → d) extract and rename/switch; any failure restores original directory | Passed (live-host v1/v2/v3/v4 full flow; unit tests cover invalid zip and corrupted backup without damaging target) |
| Rollback flow | Only rollback to the newest history copy: `mv` current directory to `_rbak` → extract history copy to target directory; failure restores | Passed (live-host rolled back to v1; `_rbak` kept v3; non-newest copy rejected) |
| History retention count | Host `agent.json` `feBackupKeep` (default 5, range 1–50), editable in console; trim old tar.gz copies after release | Passed (live-host `PUT keep=2` then upload v4 kept only newest 2 copies; restored to 5) |
| Target config list | Per-host `path+dir` configs stored in host `agent.json` `feConfigs`; supports add/delete/update/list; new required `mark` (1–64 chars, case-insensitive unique per host; legacy config without mark shows `—`, readable and single-host releasable but not batch-selectable, edit requires mark); successful upload auto-upserts without overwriting existing mark | Passed (live-host CRUD; mark uniqueness/required validation; legacy compatibility; auto-upsert preserved mark) |
| Release records | Upload/rollback records written to host `.paw-fe/records/<dirname>.json` (time, action, actor, zip, SHA-256, backup, result); CP does not store them | Passed (live-host state returned 6 records; `agent.json` retained secret) |
| Whitelist validation | Target parent directory must be inside host `writeRoots`; out-of-bounds rejected | Passed (live-host `/opt/paw-demo/data` returned 502 whitelist rejection) |
| `/console/api/fe/*` | `state`/`config`/`settings`/`upload`/`rollback` and `batch/configs`, `batch/upload` endpoints, session cookie; config-list query, upgrade, rollback exposed as `fe.config.list` / `fe.upload` / `fe.rollback`; config CRUD, state query, and batch upload remain console-only | Passed (live-host curl + browser; 401 unit test; single-host upload/rollback audited) |
| Batch operations (console) | Frontend Release adds “Single host / Batch” tabs; batch summary pulls configs from online hosts with `fe` capability (concurrency 8, per-host 10s timeout, offline/failure in `errors`, combined fuzzy query `ip`/`path`/`mark`); selected items must all have marks and identical marks, otherwise frontend warns/disables and backend rejects; batch upload streams to temp file, max 20 items per request, frontend 5-item chunks, CP concurrency 4, resolves configs by `(machineId,id)` and uploads concurrently; partial failures return 200 with per-item results; idempotent skip preserves original note; writes `fe.batch.upload` audit `started` and `ok/partial/error`; not exposed via MCP | Passed (live host: single-mark batch succeeded, mixed/no-mark 400, legacy rejected, audit ok/error; ego-browser z14: combined `ip`+mark fuzzy query, tab switch, mixed-mark warning and disabled button, single-mark re-enable, first batch upload, overwrite backup, identical-content skip preserving note, invalid zip per-item failure) |
| `fe.config.list` | Frontend Release “target config list” query: list a host’s `agent.json` `feConfigs` (config ID, target parent directory, frontend package directory name, note, update time); read-only, no approval | Passed (live host returned `/opt/paw-demo/up` + `dist`; token without scope rejected) [MCP-exposed by explicit request] |
| `fe.upload` **(non-query)** | Frontend Release “upload and release” (upgrade): target parent directory + package directory name must already be in host `feConfigs`; zip base64 inline (limit 1 MiB; larger packages use console page); same zip structure validation/idempotent skip/daily backup/keep trimming; **requires manual approval** | Passed (unlisted dir rejected before approval; approval released v6, `_bak` kept v4) [MCP-exposed by explicit request] |
| `fe.rollback` **(non-query)** | Frontend Release “rollback to this version”: target must already be in config list; `backup` optional (defaults to newest history copy); only newest allowed; current directory moved to `.paw-fe/backups/<dirname>_rbak` before rollback; **requires manual approval** | Passed (approval rolled back to v1 without backup; `_rbak` kept v6) [MCP-exposed by explicit request] |

## 14. Known Gaps

Not covered by the “Verification” column above:

- `exec.log.*`: persist logs on the node and read them with pagination.
- Concurrency throttling: per-token and per-machine concurrency and QPS limits.
- Remaining P9 interactions: one-at-a-time approval UI with TTL countdown, script grouping by host and cron registration entry, token-issuance form and reachability matrix, dark mode.

## 15. Backend Release

| Feature | Description | Verification |
|---|---|---|
| Backend Release menu | Console “Backend Release”, distinguishing directory release and single-file release; page has “Single host / Batch” tabs; config lists and retention counts stored in host `agent.json` (`beDirConfigs`/`beDirBackupKeep`, `beFileConfigs`/`beFileBackupKeep`); CP does not store them | Passed (live-host page render, tabs and mode switch; `beDir` and `fe` config lists isolated) |
| Backend Release batch operations | Backend Release adds “Single host / Batch” tabs (separate batch for directory and single-file modes); all three config types add required `mark` (1–64 chars, case-insensitive unique per host; legacy configs compatible); batch summary supports combined fuzzy query `ip`/`path`/`mark`; selected items must all have marks and identical marks, otherwise frontend warns/disables and backend rejects; directory/single-file batch uploads stream to temp files, max 20 per request, frontend 5-item chunks, CP concurrency 4, partial failures return 200 with per-item results; idempotent skip preserves original note; writes `be.dir.batch.upload` / `be.file.batch.upload` audit; not exposed via MCP | Passed (live host: directory/single-file batch summary, mixed/no-mark 400, single-item batch success, script execution and file written, audit ok/error; ego-browser z14: tabs, mark column, directory/single-file batch switch, `ip`+mark combined query, mixed-mark warning and disabled button, directory batch upload, identical-content skip preserving note, single-file batch upload with stop/start scripts) |
| Directory release | Reuses frontend release engine: zip validation, one backup per day as tar.gz, `_bak`/`_rbak`, keep 5, rollback only newest copy; upload entry ensures backup exists and is valid; deploy/failure/cancel clean up upload staging session | Passed (live-host `/opt/paw-demo/up/dist` released v6.zip; `backupCreated=true`; no `.paw-fe/staging` residue) |
| Directory rollback | Identical to frontend release; only rollback to newest history copy | Passed (live-host directory mode reuses engine; unit tests cover) |
| Single-file config list | Host/path/file name/stop-process script/start-process script/note/mark (required, case-insensitive unique per host; legacy configs compatible); supports CRUD; successful release auto-upserts and preserves/writes mark | Passed (live-host added config `bcfg_demo`, update time refreshed after release; mark validation and legacy compatibility passed) |
| Single-file release | Flow: stop-process script → create history backup (`<filename>_<yyyymmdd>`, once per day, keep 5) → strong pre-upload backup check + size-change ≤30% → replace target → start-process script; any failure restores old file and starts old process; second start failure returns important warning | Passed (live-host released v2, backup `app.bin_20261217`, target permission kept 644; start-failure case returned important warning and restored v1) |
| Single-file size check | When target exists, require `abs(new-old)/old <= 30%`; skip when no old file on first release | Passed (unit test: 10→15 bytes rejected without running stop script) |
| Single-file rollback | Only newest backup can be rolled back, but all backups are listed; missing backup warns and aborts; stop process → `mv filename filename_bak` → `mv backup filename` → start process; failure rolls back to pre-rollback version | Passed (live-host rolled back to v1, `_bak=v2`, backup consumed; second rollback warned and aborted) |
| Single-file backup rules | If a same-day backup exists and was not generated by this feature, reject release; existing `<filename>_bak` is overwritten; only backups in the generated list are retained | Passed (unit test covers rejection of non-feature backup) |
| Backend release audit and warning | Config/settings/release/rollback write console audit; second start failure records `resultCode=important`, shown as “Important” in Events | Passed (live-host events returned `be.file.upload` with `resultCode=important`; visible after page refresh) |
| Pre-upload strong backup check | Frontend release and backend directory release share `feop.UploadOpen` strong check: if target exists, today’s backup must exist and be verifiable, otherwise reject upload | Passed (unit tests: corrupted/non-MCP backup rejected in `UploadOpen`, target unchanged; live-host directory release passed) |
| `be.file.config.list` | Single-file config list query: list host `agent.json` `beFileConfigs` (config ID, target path, file name, stop script, start script, note, update time); read-only, no approval | Passed (live-host MCP `tools/call` returned `bcfg_demo` `/opt/paw-demo/up/befile` `app.bin`) [MCP-exposed by explicit request] |
| `be.dir.config.list` | Directory config list query: list host `agent.json` `beDirConfigs` (config ID, target parent directory, directory name, note, update time); read-only, no approval | Passed (live-host MCP `tools/call` returned `cfg_demo` `/opt/paw-demo/up` `dist`) [MCP-exposed by explicit request] |
| `be.file.upload` **(non-query)** | Single-file release: target path + file name must already be in host `beFileConfigs`; stop/start scripts come from config list; file base64 inline (limit 1 MiB); stop process → backup/size check/strong backup check → replace → start, failure rolls back; **requires manual approval** | Passed (unlisted `nope.bin` rejected in precheck; approval released v3, target became v3) [MCP-exposed by explicit request] |
| `be.file.rollback` **(non-query)** | Single-file rollback: target path + file name must be in host `beFileConfigs`; `backup` optional (defaults to newest), only newest allowed; missing backup warns and aborts; stop/start scripts come from config list; **requires manual approval** | Passed (unit tests cover config-list scripts, newest-backup auto-selection, unconfigured rejection) [MCP-exposed by explicit request] |
| `be.dir.upload` **(non-query)** | Directory release: target parent directory + directory name must be in host `beDirConfigs`; zip base64 inline (limit 1 MiB); reuses frontend release zip validation/backup/switch/staging cleanup; strong backup check before upload; **requires manual approval** | Passed (unlisted `dir=nope` rejected in precheck; directory release passed on live host) [MCP-exposed by explicit request] |
| `be.dir.rollback` **(non-query)** | Directory rollback: target parent directory + directory name must be in host `beDirConfigs`; `backup` optional (defaults to newest), only newest allowed; **requires manual approval** | Passed (approval rolled back `dist` to v4) [MCP-exposed by explicit request] |

## 16. Event and Approval Parameter Summary Improvements

| Feature | Description | Verification |
|---|---|---|
| Semantic parameter summary | Event/approval APIs add `action`, `target`, `summaryText`, `copyText`; map tools to Chinese action labels and extract target path; summary no longer shows raw JSON | Passed (live-host API returned semantic fields such as single-file release `/path/app.bin`; unit tests cover `be.file`/`be.dir`/`script`/`operation`) |
| Approval argument masking | Approval list `args` and `copyText` omit base64 for `content`/`zipContent`/`data`/`body`/`payload` and show approximate byte size; mask `password`/`passwd`/`token`/`secret` and similar fields | Passed (unit test confirms approval response contains no base64 content; live-host `fe.upload`/`be.file.upload` approval records masked) |
| Click to copy | Approval/event summary cell copies `copyText` on click (valid JSON: UTC and local time, actor, action, tool, machine, target, parameters, result, approval ID, duration); hover hint and “Copied” feedback; HTTP pages fall back to `execCommand` | Passed (live-host page click and clipboard content verified) |
| Link execution event to approval | `operation.execute` event links to original approval via `approvalId`, showing actual executed tool/action/target and `relatedTool` | Passed (unit test covers linking `operation.execute` to `be.file.upload`; live-host event fields correct) |
| Events show results only | Events page adds “Results only” toggle (enabled by default, hiding `resultCode=started` start records) while retaining full audit data | Passed (live-host events page shows final results by default; unchecking reveals `started`) |

## 17. Container Management

| Feature | Description | Verification |
|---|---|---|
| Container Management menu | Console “Container Management” with separate Docker and Kubernetes tabs; shows only hosts with the corresponding server-side tag | Passed (live-host page shows Docker tab and `demo-host`; Kubernetes tab empty when no tag) |
| Container tag storage | Server-side `machine_tags` table (`core_013` migration); tags reported by heartbeat; only `container.docker` / `container.k8s` allowed; old agents that do not report tags do not clear existing tags; explicit empty tags clear | Passed (live-host heartbeat wrote `container.docker`; removing fake `kubectl` auto-cleared `container.k8s`) |
| Automatic tag probing | `pawd` probes immediately at startup, then every 5 minutes; Docker runs `docker info`; Kubernetes runs `kubectl version --client` and requires reachable `kubectl cluster-info`; no tag when permission denied/command fails/cluster unreachable | Passed (live-host Docker 26.1.3 tagged; fake `kubectl` cluster unreachable did not tag, tagged when reachable, cleared when removed) |
| Tags hidden by default | Tags are not shown in fleet/host list; used only for host filtering on Container Management | Passed (fleet API/page did not add tag fields) |
| Docker read-only query | Whitelist: `version`/`info`/`ps -a --no-trunc`/`images`/`logs --tail 200`/`stats --no-stream`/`network ls`/`volume ls`/`system df`; reject writes such as `exec`/`run`/`rm` and invalid container names | Passed (live-host `docker ps/version/info` returned; `rm` returned 400; queries audited) |
| Kubernetes read-only query | Whitelist: `version --client`/`cluster-info`/`get`/`describe`/`logs --tail=200`/`top pods`/`top nodes`/`api-resources`/`config current-context`; resource whitelist excludes secrets/configmaps and similar; all commands include `--request-timeout=5s`; reject writes and dangerous arguments | Passed (fake `kubectl` on live host returned `get pods`/`logs`; `get secrets` returned 400) |
| Logs default to last 200 lines | Docker fixed `logs --tail 200`; Kubernetes fixed `logs --tail=200`; `-f`/`--follow`/`--watch` prohibited | Passed (unit tests and live-host command-argument validation) |
| Container query limits | Before querying, verify host has the corresponding tag and reports `container` capability; read-only query needs no approval; output limit 64 KiB with explicit `Truncated`; 15s timeout; when container feature is off, clear stale server tags | Passed (no tag 403, no capability 400, non-whitelist 400 in unit tests; live-host no k8s tag 403) |
| `container.docker.query` | Docker read-only MCP tool: target host must have `container.docker` tag and report `container` capability; `op` only `version/info/ps/images/logs/stats/network_ls/volume_ls/system_df`; `logs` fixed to last 200 lines; no command strings or write operations. Read-only, no approval | Passed (live-host MCP `op=ps` returned `docker ps` output; `op=rm` rejected in precheck; missing scope rejected) [MCP-exposed by explicit request] |
| `container.k8s.query` | Kubernetes read-only MCP tool: target host must have `container.k8s` tag (`kubectl` available and cluster reachable) and report `container` capability; `op` only `version/cluster_info/get/describe/logs/top_pods/top_nodes/api_resources/current_context`; resource whitelist excludes secrets/configmaps; `logs` fixed `--tail=200`. Read-only, no approval | Passed (unit tests cover cluster tag, resource whitelist, secrets rejection; live-host no k8s tag rejected in precheck; missing scope rejected) [MCP-exposed by explicit request] |

## 18. Database Management

| Feature | Description | Verification |
|---|---|---|
| Database Management menu | Console “Database Management” with “Data Sources” and “SQL Query” tabs; data-source CRUD and test connection are console-only, not exposed via MCP | Passed (live-host browser rendered page, tab switching, edit prefill) |
| Data source configuration | CP SQLite adds `datasources` table (`core_014` migration); fields: name/type/host/port/database or Oracle service name/username/encrypted password/TLS/enabled; password encrypted with AES-256-GCM using `db_key` in `paw-cp.json` or `PAW_CP_DB_KEY`; saving rejected when key missing; API never returns password or ciphertext | Passed (live-host added MySQL data source and test connection succeeded; unit tests cover encryption/decryption, missing-key rejection, list omits password, blank edit preserves old password) |
| Test data-source connection | `POST /console/api/db/sources/{id}/test` connects from CP directly (not through agent) and pings; failure errors are masked and contain no password | Passed (live-host MySQL test `ok=true`; unreachable port returned DB-layer error without password) |
| MySQL read-only query | `SELECT`/`WITH`/`EXPLAIN`/`SHOW`/`DESC`; vitess AST validation + lexical checks + read-only transaction; reject multi-statements, DML/DDL, `INTO OUTFILE`, `FOR UPDATE`, dangerous functions; read-only account is the final line of defense | Passed (live-host MySQL 5.7.36 read-only account queried `orders` returning 3 rows; `EXPLAIN` returned plan; `DELETE` rejected at SQL layer; read-only account has only SELECT) |
| PostgreSQL read-only query | `pgx/v5` driver + postgresql-parser AST + lexical checks + read-only transaction; reject `COPY`, `FOR UPDATE`, `pg_sleep`, writes inside CTEs, `SELECT INTO`; DSN supports TLS modes | Passed (unit tests cover SELECT/WITH/SHOW allow, writes/COPY/pg_sleep/CTE-write rejection, DSN construction; no PostgreSQL service on live host, so no live connection) |
| Oracle read-only query | `go-ora/v2` pure-Go thin driver, no Instant Client/cgo; lexical gate + `SET TRANSACTION READ ONLY`; reject `DBMS_`/`UTL_` packages, PL/SQL, `FOR UPDATE`, `INTO`; Oracle does not support read-only `EXPLAIN` (`EXPLAIN PLAN` writes a table) | Passed (unit tests cover SELECT/WITH allow, writes/DBMS_/UTL_/FOR UPDATE/PL/SQL/EXPLAIN rejection, DSN/SID construction; no Oracle service on live host, so no live connection) |
| Query limits and truncation | Per-query timeout 30s, concurrency 4, max 5000 rows, result 4 MiB, 256 columns, SQL 64 KiB; over-limit sets `truncated=true`; errors layered as `sql`/`config`/`db` | Passed (live-host MySQL 10,000-row table returned `rowCount=5000`, `truncated=true`; unreachable port returned DB-layer error; missing key returned config layer) |
| SQL Query page | Select data source, enter SQL, execute query/EXPLAIN; result table shows columns/rows/elapsed/truncation; rejected queries show `[layer]` error | Passed (live-host browser executed SELECT showing 3 rows; DELETE showed `[sql]` rejection; data-source edit prefill correct) |
| Database audit | Console data-source create/update/delete/test/query/EXPLAIN write console audit; summaries omit password; MCP queries go through dispatch audit | Passed (unit tests assert `db.source.create/update/test`, `db.query` audit exists without password; live-host query succeeded) |
| `db.source.list` | List configured data sources on CP (name/type/host/port/database or service name/username/TLS/enabled); never returns password. Read-only, no approval | Passed (live-host MCP returned live MySQL test data source without password field; missing scope rejected) [MCP-exposed by explicit request] |
| `db.query` | Execute read-only DQL against configured data source; passes `sqlgate` then read-only transaction; max 5000 rows/4 MiB/30s with explicit truncation; rejects writes, multi-statements, dangerous functions, database packages. Read-only, no approval | Passed (live-host MCP queried `orders` returning 3 rows; DELETE rejected in precheck; missing scope rejected) [MCP-exposed by explicit request] |
| `db.explain` | Execute read-only `EXPLAIN` against configured data source (MySQL/PostgreSQL; Oracle rejected); SQL must be read-only SELECT/WITH (also accepts explicit `EXPLAIN`); limits same as `db.query`. Read-only, no approval | Passed (live-host MCP `EXPLAIN` on MySQL returned plan; Oracle `EXPLAIN` rejected in unit tests) [MCP-exposed by explicit request] |
| Not implemented: database writes | Only read-only DQL is open; INSERT/UPDATE/DELETE/DDL and write-approval model are not designed | Not available |
| Not implemented: PostgreSQL/Oracle live host | Live host verified MySQL only; PostgreSQL and Oracle are covered by unit tests for driver compilation, DSN, SQL gate, and error paths | Not done on live host |

## 19. Account and Role Management

| Feature | Description | Verification |
|---|---|---|
| Account Management menu | Console “Account Management”, visible only to built-in administrator; list shows account, name, roles (multiple), effective permissions, status; supports add/edit/delete/disable/enable; roles are bound via “Select Roles” modal with multi-select and selected roles shown in form | Passed (live-host browser created account with two roles; list showed both roles; API verified multi-role CRUD and session invalidation after disable) |
| Initial account password | Administrator can generate a random temporary password or specify one; temporary password shown once; forced change on first login; old sessions and tokens revoked | Passed (live-host normal account forced to change password on first login; old session invalidated after change; password policy enforced) |
| Role Management menu | Console “Role Management”, visible only to built-in administrator; supports add/edit/delete/disable/enable; permission matrix uses “menu × query/edit”; roles referenced by accounts cannot be deleted | Passed (live-host browser created role, saved permissions, disabling role rejected login for associated account; deleting referenced role returned error) |
| Multi-role union | Account can bind multiple roles; effective permissions = union of all enabled roles; disabled roles contribute nothing; login still works if an enabled role remains; login 403 and old sessions invalidated immediately when all roles disabled; referenced roles cannot be deleted | Passed (unit tests and live-host API: two roles grant fleet-query and database-query simultaneously; disabling one retains the other; disabling all gives login 403 and old session 401; deleting referenced role rejected) |
| Query command permissions | Host detail “Query command permissions” is the only switch for read-only query commands: unchecking a command makes MCP query execution rejected for all accounts and tokens (including administrator) on that host; no per-account query-command reduction | Passed (unit test covers exec precheck rejecting unchecked command by host `QueryPerms`; live-host verified multi-role union and disabling) |
| Login and sessions | Login page, login/logout/current-account/change-own-password APIs; server-side sessions table + HttpOnly cookie; 24h absolute expiry and 4h idle timeout (only page access or requests with `X-Paw-Activity: 1` refresh `last_seen_at`; background polls send `0`); frontend tracks user activity and auto-logouts after 4h idle, redirecting 401 to login; normal accounts forced to change password on first login; disabled account/role immediately invalidates session and access; console page/API rejects Basic Auth (legacy `/admin` keeps Basic Auth) | Passed (unit tests cover idle 4h rejection/revocation, touch true/false, 24h expiry, Basic Auth rejection; live host: backdated `last_seen_at` caused 401 and `/console` returned login page; Basic Auth API 401; session idle seconds 14400; browser process panel and login page verified) |
| Settings menu | Top-right “Logout” changed to “Settings” button with “Profile” and “Logout” items; clicking outside closes | Passed (live-host browser opened Settings, clicked Profile, clicked Logout back to login page) |
| Profile | Profile shows current account: account ID, name, roles, permissions (menu × query/edit), status, created time, last login, forced-password-change flag; change-password form moved from Tokens to Profile with “Generate random” 16-character strong password; forced first-login change enters Profile automatically | Passed (real browser administrator profile complete; random generation filled password and displayed; live-host API normal account returned name, role `cs`, created time, last login; Tokens page no longer has change-password form) |
| Password security | Normal-account passwords stored with salted PBKDF2-HMAC-SHA256; at least 12 characters, at least three character classes, cannot contain username or common weak passwords; legacy administrator SHA-256 still verifiable and auto-upgraded; startup flag resets administrator password | Passed (unit tests cover policy and hash; live-host `-reset-admin-password-file` reset succeeded and old password returned 401; non-compliant password rejected) |
| Token page redesign | Token page lists tokens (owner, name, prefix, created/expires, status, permissions, edit); normal accounts see only own tokens, administrator sees all accounts’ tokens (including owner name/ID); create/regenerate on page; edit column shows “Edit permissions”/“Revoke” only for own active token; permission matrix modal defaults to collapsed multi-column grid with selected count; plaintext shown once, only hash stored | Passed (live-host browser showed current account token and 22-item menu permission matrix; edit modal save and revoke worked; administrator sees other accounts’ tokens with edit column `—`) |
| Token rules | One active token per account; creating a new one revokes old token in same transaction; fixed one-year validity; permissions use “menu × query/edit”, must be subset of account maximum and can be further reduced; token only for MCP authentication | Passed (live-host new token created and old token MCP call 401; over-permission `fe.edit` returned 403; new token called `machine.list`/`db.query` successfully) |
| MCP menu permission mapping | Unified `rbac` catalog: every MCP tool has a fixed menu; action derived from read-only/non-read-only; dispatch effective permissions = account maximum expanded ∩ token permissions expanded; unmapped tool fails startup/tests; non-query tools still require manual approval | Passed (unit test traverses all 42 tools for mapping; live-host ops account token called `machine.list` successfully and `db.query` entered whitelist check; old token 401) |
| Legacy token compatibility | Old module-subpermission tokens marked `legacy`, mapped to menu permissions and kept usable, effective permissions bounded by new account ceiling; creating a new token revokes all old tokens for that account; old fields dual-written for old-binary rollback readability | Passed (unit test covers legacy `TokenByHash` and ceiling; live-host historical token appears on Token page marked legacy) |
| Migrations and rollback | Adds `core_015_rbac` and `core_016_multi_role`: `core_015` only adds tables/columns; `core_016` adds `user_roles` and backfills old `users.role_id` as a single role while clearing old reduction tables; old columns/fields retained and dual-written for old-binary rollback readability; new administrator password hash stored in CP database, legacy `password_sha256` config field retained for compatibility; startup flag updates both database and legacy config field | Passed (live-host upgraded old DB starts with 42 tools/11 modules; administrator login works; multi-role union and role disabling verified; startup reset verified old/new password behavior) |

## 20. Console Interaction and Query Improvements

| Feature | Description | Verification |
|---|---|---|
| Modal forms | Frontend Release, Backend Release (directory + single-file), Database, Accounts, Roles add/edit changed to buttons + modals; Cancel, ×, backdrop click close; errors shown in modal; success closes modal and shows result on page | Passed (real browser verified all modals) |
| Fuzzy target-host selection | Frontend Release, Backend Release, Upload/Download target host uses combo (type to filter or select from dropdown); backend still submits `machineId` | Passed (real browser and API verification) |
| List queries | Approvals, fleet, events, Container Management “hosts matching tag”, Database data-source list add query bars; server-side filtering, case-insensitive; dates sent as ISO | Passed (live-host browser and API verification) |
| Fleet filter scope | Fleet query affects only host list, not summary monitoring above | Passed (real browser verification) |
| Database type filter | Database data-source list “Type” supports fuzzy input and `mysql`/`postgres`/`oracle` dropdown | Passed (real browser verification) |
| Menu order and names | Left menu fixed order (6 groups): Assets (Hosts / Scripts / Processes / Upload-Download), Deployment (Client Deployment), Release (Frontend Release / Backend Release), Data & Containers (Database / Containers), Audit & Approval (Approvals / Events), Accounts & Tokens (Accounts / Roles / Tokens) | Passed (real browser verified 6 groups, 14 items, order and titles) |
| Brand and login page | Brand unified as PawOps; console title “PawOps Console”, login page “PawOps Console Login” | Passed (real browser and unit tests) |
| Password visibility toggle | Five console password fields and login password field add eye button; toggles plaintext/masked and updates `aria-label`/`aria-pressed` | Passed (real browser verification) |
| Token list edit column | Token list adds “Edit” column; only own active token shows “Edit permissions”/“Revoke”; clicking “Edit permissions” opens permission-matrix modal; others show `—` | Passed (real browser verification) |
| Host detail back button | Host detail back button text changed to “Back to list” | Passed (real browser verification) |

## 21. Process Management

| Feature | Description | Verification |
|---|---|---|
| Process Management menu | Left “Assets” group “Process Management” (after Script Management); page has “Single host / Batch” tabs (same switch style as Container Management Docker/K8s); Single host tab has target-host combo, direct-execution area (mark/directory/start script/stop script/note + start/stop buttons), config table (mark/directory/start script/stop script/note/update time/actions), add/edit modal, delete confirmation; not exposed via MCP | Passed (real browser: 14 menu views, sidebar/h1/topbar show “Process Management”, `demo-host` auto-selected, config table and modal work) |
| Config list | Per-host `agent.json` `processConfigs` stores process configs (id/mark/directory/start script/stop script/note/created/updated); CP does not store them; mark required (1–64 chars, case-insensitive unique per host); legacy config without mark shows `—` and remains readable/startable/stoppable, edit requires mark, never auto-generated; supports add/edit/delete; configs with same directory and scripts deduplicate; deleting config does not stop process | Passed (live host: legacy config showed no mark; edit added `proc-test`; added `ui-second`; duplicate mark `UI-SECOND` rejected HTTP 502 “mark already exists”; browser mark column and modal work) |
| Auto-add to config list | Console direct start/stop upserts into config list by (directory + start script + stop script) after script success; empty note/mark does not overwrite existing values; non-empty mark updates; mark conflict rejected before running scripts; failure does not write config | Passed (live host: first start auto-added; second start did not duplicate and kept note/mark; successful stop updated `updatedAt`; failure and conflict covered by unit tests) |
| Start/stop script safety | Directory must be inside `writeRoots`; scripts must be relative regular files under the directory; absolute paths, `..`, symlinks, and real-path escapes prohibited; bash runs in target directory, 60s timeout, 64 KiB output limit with explicit `truncated`; stop-script “process not found” treated as success | Passed (live-host started/stopped a `sleep` process; `/tmp` outside whitelist rejected HTTP 502; unit tests cover invalid/missing scripts, truncation flag, stop tolerance) |
| Audit and permissions | Console writes (`process.config.put/delete`, `process.start/stop`, `process.batch.start/stop`) write `started` audit before execution and `ok/error/partial` result; RBAC menu `processes` (query/edit): GET config and batch summary need `processes.query`; others need `processes.edit` | Passed (live-host events showed `process.batch.start/stop` `started` and `ok/partial` audit; administrator `/auth/me` includes `processes.query` and `processes.edit`; temporary read-only account got 200 for summary and 403 for batch/direct execution, then cleaned up) |
| Capability and feature switch | `pawd` registers `process.*` handlers and automatically reports `process` capability; when `features.process` is off, handlers and capability disappear | Passed (live-host `pawd` restarted and capabilities include `process`; unit test covers feature off) |
| Batch summary | `GET /console/api/process/batch/configs`: CP concurrently fetches configs from online hosts with `process` capability (concurrency 8, per-host 10s timeout, offline/failure in `errors` without blocking other hosts); returns IP, machine ID, mark, directory, start/stop scripts, note, update time; not stored in CP | Passed (live-host returned two configs for `demo-host` with `hostIp`; stopping `pawd` temporarily returned “node did not respond within timeout (possibly offline)”; multi-host concurrency covered by unit tests) |
| Combined batch query | Batch summary supports combined fuzzy query `ip`, `path`, `mark` (AND, case-insensitive), server-side filtering; `ip` matches `hostIp` and also `machineId` | Passed (live host `ip`+`path`+`mark` matched `proc-test`; mark case-insensitive and fuzzy matched; reset restored two configs; browser query/reset worked) |
| Batch start/stop | `POST /console/api/process/batch/start|stop`: resolves latest host config by selected `(machineId,id)` before execution, does not trust frontend path/script; global concurrency 8, max 20 per request, frontend chunks 10; per-item success/failure, output, truncation flag; partial failure returns HTTP 200 | Passed (live-host two configs batch started 2/2 and stopped 2/2; mixed missing returned 1 success/1 failure with `partial` audit; browser select-all 2 items batch start/stop and result display worked) |
| Batch UI | Process Management page “Batch” tab (`#process-tabs` switches `#process-main` / `#process-batch`, no new menu/RBAC menu): IP/directory/mark query bar, summary table, select/select-all/clear selection, batch start/stop buttons, confirmation prompt, per-item results and host error display | Passed (real browser z13: Single host/Batch tab switch, topbar stays “Process Management”, combined query, reset, select-all, batch start/stop, switching back to Single host refreshes config table) |

## 22. Disk Usage Analysis (Manual)

| Feature | Description | Verification |
|---|---|---|
| Host detail capacity analysis | Host detail “Disk usage (df)” section adds a mount-point select (`选择挂载点`, no auto-selection) and a “Capacity analysis” button; the button stays disabled until a mount point is selected; analysis is triggered only by clicking (never on page load/refresh/timer/heartbeat); results stay in page memory and are not stored in CP database; not exposed via MCP | Passed (real browser: options `/`, `/boot`, `/data` and tmpfs `/dev/shm` excluded; button disabled with “请先选择挂载点” before selection; panel hidden before click; selecting `/data` then clicking analyzed only `/data`; selecting `/` cleared the panel and analyzed only `/`) |
| Directory TOP10 | Recursively sums actual file blocks per directory within the selected mount point; drills into a child when it accounts for ≥90% of the parent; hides pure aggregate parents and parents whose direct files are <10%; allows multiple large child directories under the same parent; sorted by size descending, top 10, each row shows rank/path/size/usage %/mount point | Passed (live host `/data` returned 10 directories all under `/data`; `/` returned 10 deep directories all under `/`; unit tests cover ≥90% drill-down, same-parent children, hardlinks, symlinks, truncation, mount-point selection) |
| File TOP10 | Scans regular files within the selected mount point, deduplicates hardlinks by `(dev, ino)`, does not follow symlinks, ranks by actual allocated blocks descending, top 10 with rank/path/size/usage %/mount point | Passed (live host returned 10 files sorted descending for the selected mount point; browser “File TOP10” tab shows file path header and 10 rows) |
| Scan scope and usage rate | User must select one local mount point; scans only that filesystem (`/`, `/boot`, `/data`, etc.); excludes tmpfs, pseudo filesystems and network filesystems; does not cross nested mount points; `usagePct = item size / selected filesystem total size × 100%` (rounded to 2 decimals) | Passed (live host: `/data` returned 15,286 entries / 1 filesystem `/data`; `/boot` returned 299 entries / 1 filesystem `/boot`; `/` returned 205,570 entries / 1 filesystem `/` with no `/boot` or `/data` rows; `/dev/shm` rejected as non-local; unit tests cover mount filtering/selection/dedup and usage calculation) |
| Async scan and limits | Node starts scan asynchronously with `{"mountPoint":"/..."}` and returns `jobId`; `GET` polls status/result; missing/relative/`..` mount point rejected by CP with 400; single job per host (duplicate start returns 409); 90s timeout, 1,000,000 entries / 200,000 directories limits; truncated result keeps partial data with explicit `truncated=true` and reason; result retained in agent memory for 5 minutes | Passed (live host completed `/data` in 578ms, `/boot` in 31ms, `/` in 4769ms; missing mount point 400, bad JSON 400, relative/`..` 400; duplicate start returned 409; unit tests cover timeout/limit/truncation/TTL/busy/unknown) |
| Permissions, audit and switch | Console only; `POST /console/api/machines/{id}/disk/usage` requires `machines.edit`, `GET` requires `machines.query`; write audit `disk.usage.scan` with `started`/`ok`/`error` including `mountPoint=...`; independent switch `features.diskusage` (CP + agent, default on; off hides UI controls and rejects API; agent off drops handler/capability) | Passed (live-host events show `disk.usage.scan` started/ok/error with mount point; browser select/button visible and gated; unit tests cover auth/403/409/503/504/502/400, audit, feature off, read-only role GET 200/POST 403, mount-point validation) |

## 23. Process Analysis (Manual)

| Feature | Description | Verification |
|---|---|---|
| Host detail process analysis | Host detail adds a “Process analysis” section with a manual “Analyze processes” button; never auto-triggered on page load/refresh/timer; results stay in page memory, not stored in CP, not exposed via MCP; switching hosts/leaving resets panel | Passed (real browser z17: button hidden before detail load, enabled with `procscan` capability, click shows status line, two TOP10 tables and detail cards, leaving page resets; no auto request) |
| TOP CPU / TOP memory | 1-second `/proc` sampling: CPU% = process delta / total CPU delta × 100 (0–100 host share), memory% = RSS / MemTotal × 100; TOP10 CPU sorted by CPU% then RSS then PID, TOP10 memory sorted by RSS then CPU% then PID; details for #1 CPU and #1 memory (merged when same PID) | Passed (live host: 150 processes in 1065 ms; CPU top `pawd` 1.47%, memory top `mysqld` 9.36%; browser CPU/memory tables each 10 rows and both detail cards) |
| Detailed process info | Details include PID/PPID, name, user, state, cmdline, exe, cwd, threads, nice/priority, start time, run time, CPU time, CPU%, memory%, RSS/VMS/Swap, fd count, voluntary/nonvoluntary context switches; no `/proc/<pid>/environ`; cmdline NUL→space, 4KB UTF-8-safe truncation, sensitive password/token/secret/api-key values masked | Passed (live host detail for `pawd` and `mysqld` returned all fields; unit tests cover cmdline masking/truncation and detail fields) |
| Permission-insufficient prompt | When reading another user’s process fields fails with permission error, scan does not fail: fields are left empty, `unavailable` lists field names, and `warnings` contains messages such as `无权限读取 PID 1234 的可执行文件（当前节点进程权限不足）`; frontend shows warning block and `无权限读取` for those fields; unreadable stat PIDs counted in `skipped` | Passed (unit test injects permission errors for status/cmdline/exe/cwd/fd and asserts all warnings/unavailable; browser with mocked snapshot renders 5 warning lines, 5 fields as `无权限读取`, table cmdline `无权限读取`, merged card) |
| API, permission and switch | `GET /console/api/machines/{id}/processes` requires `machines.query`; node `procscan.snapshot` timeout 5s; pending 504, node error/decode error 502; independent switch `features.procscan` (CP + agent, default on; off returns 403/hides UI; agent off drops handler/capability `procscan`); read-only, no audit, no MCP tool (42 tools unchanged) | Passed (live host capabilities include `procscan`; API 200 with snapshot; Basic Auth API 401; unit tests cover 401/403/404/503/504/502/200, feature off, read-only role, capability and `handleMe` fields) |
