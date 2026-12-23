# mcpcli

A native CLI for MCP tools, MCP Resources, MCP Events, MCP Tasks, OAuth 2.1 HTTP servers, a global
`AGENTS.md` file, and local or remote [Agent Skills](https://agentskills.io). A local daemon keeps
stdio and Streamable HTTP connections alive across commands.

## Install

Download an archive and `SHA256SUMS` from [releases](https://github.com/ImoutoHeaven/mcpcli/releases),
verify the checksum, and put `mcpcli` or `mcpcli.exe` on `PATH`.

| System | Architecture | Archive suffix |
| --- | --- | --- |
| Alpine / Debian Linux | x86-64 | `linux-amd64.tar.gz` |
| Alpine / Debian Linux | ARM64 | `linux-arm64.tar.gz` |
| FreeBSD | x86-64 | `freebsd-amd64.tar.gz` |
| macOS | Intel / Apple silicon | `macos-amd64.tar.gz` / `macos-arm64.tar.gz` |
| Windows | x86-64 / ARM64 | `windows-amd64.zip` / `windows-arm64.zip` |

Linux archives use static musl. Python or Node is needed only when a configured MCP server uses it.

## Configure

Create `mcpcli.json`, or select another file with `-c PATH`, `--config PATH`, or `MCPCLI_CONFIG`:

~~~json
{
  "version": 1,
  "agents": "./AGENTS.md",
  "servers": {
    "filesystem": {
      "transport": "stdio",
      "command": "npx",
      "args": ["--yes", "@modelcontextprotocol/server-filesystem", "."],
      "timeout": 120,
      "description": "Local workspace file operations"
    },
    "remote": {
      "transport": "http",
      "url": "https://example.com/mcp",
      "headers": { "Authorization": "Bearer ${MCP_TOKEN}" },
      "enabled": true,
      "description": "Remote Streamable HTTP MCP service"
    }
  },
  "skills": []
}
~~~

Paths resolve from the configuration directory; `"~"` and leading `"~/"` (plus `"~\\"` on Windows)
expand from `HOME` or `USERPROFILE` in `agents`, `skills[]`, `stdio.command`, and `stdio.cwd`.
`env` expands whole-value references such as `"${VAR}"`. HTTP `headers` and `oauth` (`client_id`,
`client_secret`) also expand inline templates such as `"Bearer ${MCP_TOKEN}"`.
Both use the launch environment; `args` pass directly to the OS process API without interpolation.
On Windows, use `npx.cmd` for npm launchers. Optional per-server `enabled: false` disables a server
without requiring its local `cwd`, `HOME`, or `${VAR}` secrets on the current host, and optional
`timeout` (`1` to `3600` seconds) sets that server's default `--timeout`. HTTP servers also accept
an optional `oauth` object (`grant_type`, `client_id`, `client_secret`, `client_name`,
`client_metadata_url`, `token_endpoint`, `callback_port`, `callback_path`, `scopes`,
`auth_server_metadata_url`, `account`). Optional `agents` points to one
global `AGENTS.md` file, and each `skills` entry mounts a skill directory or a parent directory of
skills.

## Authenticate

For OAuth 2.1 Streamable HTTP servers without a static `Authorization` header, sign in with
Authorization Code + PKCE (`S256`), CIMD, or headless M2M `client_credentials`:

~~~sh
mcpcli auth login remote
mcpcli auth login remote --callback-port 8765 --callback-path /callback --client-name my-cli
mcpcli auth login remote --scope mcp:tools --scope mcp:events --client-id my-cli --no-browser
mcpcli auth login remote --client-metadata-url https://app.example/oauth/client.json
printf '%s\n' "$MCP_CLIENT_SECRET" | mcpcli auth login remote --grant client-credentials --client-id my-bot --client-secret-stdin
mcpcli auth login remote --grant client-credentials --token-endpoint https://auth.example/oauth/token
mcpcli auth status
mcpcli auth status remote
mcpcli auth logout remote
~~~

In authorization-code mode (default), `auth login` discovers Protected Resource Metadata and
Authorization Server Metadata (or fetches `oauth.auth_server_metadata_url` directly when
configured), binds `127.0.0.1:<port><path>` (ephemeral port `0` and `/callback` by default), and
completes PKCE (`S256`) over the loopback callback (or reads a pasted redirect URL or authorization
code on `stdin` with `--no-browser`). Client identity comes from `--client-id` / `oauth.client_id`,
a Client ID Metadata Document via `--client-metadata-url` / `oauth.client_metadata_url` (when the
authorization server advertises CIMD support), or Dynamic Client Registration when neither is set.

For headless M2M workflows, set `oauth.grant_type: "client_credentials"` or pass
`--grant client-credentials` with `--client-id` (or `oauth.client_id`) and an optional direct
`--token-endpoint` (or `oauth.token_endpoint`). Client secrets come only from `oauth.client_secret`
(supporting `${VAR}`) or `--client-secret-stdin` (there is no plaintext `--client-secret` argv
flag), and `client_secret` is never written to `credentials.json`. Set `oauth.account` to isolate
credentials for multiple accounts against the same server URL.

Credentials live in a private file (`0600` on Unix, owner-only DACL on Windows) resolved in order:
`MCPCLI_CREDENTIALS`, `<MCPCLI_RUNTIME_DIR>/credentials.json`, `$XDG_STATE_HOME/mcpcli/credentials.json`
or `$HOME/.local/state/mcpcli/credentials.json` or `<runtime>/credentials.json` on Unix, and
`%LOCALAPPDATA%\mcpcli\state\credentials.json` on Windows. Stored tokens stay outside `mcpcli.json`
and renew under a per-resource file lock shared by daemon and oneshot processes near expiry or upon
any `401` response without restarting the daemon, using either a stored `refresh_token` or a
matching `client_credentials` grant when `oauth.client_secret` is configured.

## Use

~~~sh
mcpcli config validate
mcpcli catalog
mcpcli agents
mcpcli search file
mcpcli grep read --limit 20
mcpcli grep read --server filesystem --connected-only
mcpcli server filesystem
mcpcli tools filesystem
mcpcli tools filesystem --filter read --summary --refresh
mcpcli inspect filesystem read_file
mcpcli inspect filesystem read_file --schema read_file.schema.json --schema-mode compatible
mcpcli call filesystem read_file --args '{"path":"Cargo.toml"}'
mcpcli call filesystem read_file path=Cargo.toml
mcpcli call filesystem write_file path=notes.txt content@=- < notes.txt
mcpcli call filesystem write_file path=notes.txt content@=./notes.txt
mcpcli call filesystem read_file -- -flag:=1
mcpcli call filesystem read_file --schema read_file.schema.json path=Cargo.toml
mcpcli call filesystem long_task --max-timeout 600 --args '{}'
mcpcli call filesystem long_task --detach --args '{}'
mcpcli tasks get filesystem task_123 --wait --max-timeout 600
mcpcli tasks update filesystem task_123 --args '{"confirm":true}'
mcpcli tasks cancel filesystem task_123
mcpcli call --inline-media filesystem read_file --args '{"path":"logo.png"}'
mcpcli resources list filesystem
mcpcli resources templates filesystem
mcpcli resources read filesystem file:///README.md
mcpcli resources read --inline-media filesystem file:///logo.png
mcpcli skills builtin
mcpcli skills list
mcpcli skill show example-skill
mcpcli skills files example-skill
mcpcli skills read example-skill references/guide.md
mcpcli skills list --server remote
mcpcli skills show --server remote example-skill
mcpcli skills files --server remote --dir references example-skill
mcpcli skills read --server remote --inline-media example-skill references/guide.md
mcpcli events list remote
mcpcli events poll remote github.pr
mcpcli events stream remote github.pr --mode auto --cursor-file ./github.cursor
mcpcli events stream remote github.pr --cursor-file ./github.cursor --exec-mode stream -- my-handler
mcpcli daemon status
mcpcli --json daemon status
mcpcli reset filesystem
mcpcli daemon reload
mcpcli daemon restart
mcpcli daemon stop
~~~

`call` and `events poll` / `events stream` accept `--args JSON`, `--args-file PATH`, or
`--stdin` (`call` defaults to `{}`). `call` also accepts trailing positional arguments (mutually
exclusive with `--args`, `--args-file`, and `--stdin`), parsed by scanning for the first `=`:

- `KEY=VALUE` stores `VALUE` verbatim as a JSON string (no coercion of numbers, booleans, or `@`).
- `KEY:=VALUE` parses `VALUE` as strict lossless JSON (empty or invalid JSON exits `2`).
- `KEY@=-` reads raw UTF-8 text from `stdin` (at most one per `call`; empty `stdin` becomes `""`).
- `KEY@=PATH` reads raw UTF-8 text from a regular file at `PATH`.

Positional arguments share the 1 MiB cumulative argument limit. Pass `--` before keys that start
with `-` (for example, `-- -flag:=1`).

`inspect` and `call` accept `--schema <FILE>` and `--schema-mode exact|compatible` (default
`compatible`). The snapshot file can be a full tool object containing `inputSchema` (and optional
`outputSchema`) or a raw input schema object. `compatible` checks backward-compatible subschema
evolution (such as widening `integer` to `number`) and requires other non-core constraints to match.
The allowance for new optional input parameters requires omitted `additionalProperties`.
Combination, conditional, dependency, `propertyNames`, `contains`, `const`, or `enum` constraints on
an object or its ancestors disable that allowance; ordinary subschema checks still apply.
Schemas with `$ref`, `$dynamicRef`, or `$recursiveRef` require normalized equality of the whole schema, including
annotations. Schemas with `patternProperties`, `unevaluatedProperties`, or `unevaluatedItems` and no
references require equality of the whole schema except for schema annotations. `exact` always
requires normalized deep equality. A mismatch exits with code `2` (`kind: "schema_mismatch"`)
before sending `tools/call`.

Default `stdout` is terminal-safe text for all commands except `events stream`, which always emits
unmodified SEP-3415 `EventOccurrence` NDJSON. Output format never switches on `isatty`. Pass
`--json` for strict machine JSON on `stdout` and `{"error": ...}` diagnostics on `stderr`. In
default text mode, `stderr` prints `error[<kind>]: <message>` along with any `stderr_tail`,
`input_requests`, and targeted recovery hints.

By default, `call` decodes binary `image`, `audio`, and blob `resource` blocks into a private local
cache (printing `Saved <kind> [<mime>] (<bytes> B): <path>` in text mode, or `{result, savedMedia}`
under `--json`). Pass `--inline-media` to keep Base64 payloads inline; default text emits
`[inline <type> <mime> (<N> base64 chars); pass --json for raw payload]` instead of raw Base64.

### Offline discovery, tool search, and catalog cache

`mcpcli --help` prints CLI usage without reading configuration or `AGENTS.md`. `mcpcli catalog`
runs offline to list configured server descriptions, local skill metadata, and, when `agents` is
configured, a single-line `AGENTS.md` preview with text guidance to run `mcpcli agents` (under
`--json`, `agents` is `{path, preview, truncated}` with a raw UTF-8 `preview`, or `null`).
`mcpcli agents` prints the full configured `AGENTS.md` document offline.
`mcpcli search <QUERY>` matches the names and descriptions of configured servers and local skills
offline, ignoring case. To search live tool names and descriptions across enabled servers, use
`mcpcli grep <PATTERN> [--server <SERVER>]... [--connected-only] [--case-sensitive] [--limit <N>] [--refresh]`.
`grep` supports `--oneshot` (mutually exclusive with `--connected-only`) and returns exit codes by
priority: `2` for invalid arguments or unknown/disabled servers, `0` when at least one server
completes (or all targets are skipped under `--connected-only` with no errors), `5` when zero
servers succeed and every failure is a timeout, and `4` when zero servers succeed with any
non-timeout failure.

Each daemon connection caches its tool catalog in memory for 60 seconds and clears the entry on
`notifications/tools/list_changed`. Before dispatching `tools/call`, a cache hit that misses the
target tool name or fails `--schema` validation triggers one automatic catalog refresh. Pass
`--refresh` on `tools`, `inspect`, `call`, or `grep` to bypass the cache explicitly.

### Resources

`resources` (alias `resource`) exposes generic MCP resource discovery and reads in both daemon and
`--oneshot` modes:

- `resources list <SERVER>` lists paginated server resources (default text prints `<uri>\t<name> [mimeType]`).
- `resources templates <SERVER>` lists paginated URI templates (default text prints `<uriTemplate>\t<name> [mimeType]`).
- `resources read <SERVER> <URI> [--inline-media]` reads one resource. Binary `blob` entries save
  atomically to the local media cache by default (wrapped as `{result, savedMedia}` under `--json`);
  pass `--inline-media` (with `--json` for raw Base64 payloads) to keep blobs inline.

### Skills

`skill` is an alias for `skills`. `mcpcli skills builtin` runs offline without `mcpcli.json` and
prints the embedded `SKILL.md` agent guide (pass `--json` for `{name, version, content}`).

Without `--server`, `skills list|show|files|read` reads local directories from `mcpcli.json`.
With `--server <SERVER>`, `skills` queries remote Skills over MCP (`SEP-2640`) while keeping
remote skills isolated from local skill roots. `skills files --server <SERVER>` accepts
`--dir <REL_DIR>` for directory reads, and `skills read --server <SERVER>` accepts
`--inline-media`. Static remote manifests are verified for clean relative paths under the skill
root, exact byte length, `sha256:` digests, and YAML frontmatter equality against the manifest
before any content is written to disk or stdout. Binary remote resources save through `MediaStore`
by default.

### MCP Tasks

For servers advertising `io.modelcontextprotocol/tasks` (`SEP-2663`), `mcpcli call` polls
`resultType: "task"` responses until completion by default. Pass `--detach` to return the initial
`CreateTaskResult` handle immediately without polling.

`tasks` (alias `task`) manages existing tasks:

- `tasks get <SERVER> <TASK_ID> [--wait] [--inline-media] [--max-timeout <SECS>]` fetches a task
  snapshot or waits for a terminal state, extracting completed binary media into `savedMedia`
  unless `--inline-media` is set.
- `tasks update <SERVER> <TASK_ID> (--args <JSON> | --args-file <PATH> | --stdin)` submits
  `inputResponses` for an `input_required` task.
- `tasks cancel <SERVER> <TASK_ID>` requests task cancellation.

Once `call` receives a `CreateTaskResult`, any non-`completed` failure (including `failed`,
`cancelled`, `input_required`, timeout, `SIGINT`/`SIGTERM`, or `session_lost`) sets
`outcome_unknown: true` and attaches `data.taskId` so callers do not blindly replay side effects.
Read-only `tasks get` keeps `outcome_unknown: false` on all failure exits.

### Events and daemon

`events stream <SERVER> <EVENT> [--mode auto|push|poll] [--cursor-file <PATH>] [--exec-mode oneshot|stream] [-- <CMD>...]`
writes unmodified SEP-3415 `EventOccurrence` objects as NDJSON on `stdout`, or delivers each
event over `stdin` to `<CMD>...` before advancing `--cursor-file`. Batch or stream truncation
diagnostics go to `stderr`. `--timeout` sets the request deadline in seconds (`1` to `3600`,
defaulting to the server's `timeout` or `60`) for regular commands, acts as the progress-resettable
inactivity timeout for `call` (with optional `--max-timeout` in `1` to `86400` seconds; unbounded
when omitted), and sets the run deadline budget in milliseconds for `events stream`.

The daemon starts on demand. `--session NAME` or `MCPCLI_SESSION` isolates client sessions,
`--oneshot` opens a single-command connection, and `daemon run` runs in the foreground. Use
`daemon reload [--force]` to reload `mcpcli.json` without disconnecting unchanged servers
(`--force` cancels active calls on modified or removed servers and ignores unconfirmed remote HTTP
cleanup). Use `daemon restart` after binary updates or process environment changes that keep the
same IPC version.

For systemd services, wire `systemctl reload` to `daemon reload` in `[Service]`:

~~~ini
ExecStart=/usr/local/lib/mcpcli/mcpcli --config /etc/mcpcli/mcpcli.json daemon run
ExecReload=/usr/local/lib/mcpcli/mcpcli --config /etc/mcpcli/mcpcli.json --timeout 25 daemon reload
~~~

When upgrading from a previous IPC protocol version (for example, IPC 6 in v0.8 to IPC 7), run
`mcpcli daemon stop` with the older binary before replacing it, selecting each active
configuration and session. After installing the new binary, `daemon start` or the next command
starts a new daemon using IPC version 7. If the binary was already replaced, use a retained or
re-downloaded copy of the previous binary to stop the old daemon.

See [docs/mcpcli-design.md](docs/mcpcli-design.md) for protocol behavior, security boundaries,
limits, and exit codes.

## Build and test

Building requires Rust 1.92+ and a C toolchain:

~~~sh
cargo build --release --locked
cargo install --path . --locked
~~~

Tests also require Python 3.11+ (`python` on Windows):

~~~sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
python3 scripts/ci/run-tests.py
~~~

### Legacy platforms (Tier 3)

Static Linux `x86_64-unknown-linux-musl` builds run on Linux 3.10+ / glibc 2.17 (tested on CentOS
7.9 KVM with SELinux Enforcing and under `scripts/ci/seccomp-linux-3.10.json`). On Linux, `reqwest`
and `rustls` use the system CA bundle (such as `/etc/pki/tls/certs/ca-bundle.crt` on CentOS 7) and
honor `SSL_CERT_FILE`.

For Windows 7 SP1 / 8 / 8.1 x64, build from source with the opt-in `legacy-windows` feature and
[YY-Thunks](https://github.com/Chuyu-Team/YY-Thunks) `v1.2.3`:

~~~powershell
$env:MCPCLI_YY_THUNKS_OBJ = "C:\path\to\objs\x64\YY_Thunks_for_Win7.obj"
cargo build --release --locked --features legacy-windows
python scripts/ci/check-win7-imports.py target/release/mcpcli.exe "C:\path\to\Config\x64\6.1.7600.txt"
~~~

`legacy-windows` keeps release archives unchanged and adds fallbacks for missing Windows 7 kernel
features: `open_relative` retries without `OBJ_DONT_REPARSE` on `STATUS_INVALID_PARAMETER` while
keeping `FILE_OPEN_REPARSE_POINT` and post-open attribute checks; `windows_job::spawn_in_job` falls
back to `ToolHelpFallback` with `windows_ancestry::verified` when nested Jobs are forbidden; and
`spawn_daemon` retries without `CREATE_BREAKAWAY_FROM_JOB` on `ERROR_ACCESS_DENIED`, printing a
stderr warning when `IsProcessInJob` confirms the child stayed in the parent Job.

On Windows, TLS uses the OS root store via `rustls-platform-verifier` / CryptoAPI, so keep Windows
Root CA certificates up to date; Windows CryptoAPI does not honor `SSL_CERT_FILE`.

### Unprivileged contract

Linux, FreeBSD, macOS and Windows CI jobs run `tests/unprivileged.rs` with a temporary standard
account. `scripts/ci/run-unix-unprivileged.sh` uses a nonzero UID. On Windows,
`scripts/ci/run-windows-unprivileged.ps1` uses a non-elevated account outside `Administrators`. The default
`run-tests.py` sweep excludes `unprivileged` so it only runs inside the isolated launcher.
The Android emulator runs a separate runtime suite without creating a second user.

[CI runs](https://github.com/ImoutoHeaven/mcpcli/actions/workflows/ci.yml) ·
[Release runs](https://github.com/ImoutoHeaven/mcpcli/actions/workflows/release.yml) ·
[Release guide](RELEASING.md)

## License

[Apache License, Version 2.0](LICENSE) and [third-party notices](NOTICE).
