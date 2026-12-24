# mcpcli design

## 1. Product contract

`mcpcli` is a native command-line client for configured MCP tools, generic MCP
Resources (`resources/*`), MCP `2026-07-28` Events (`io.modelcontextprotocol/events`,
[SEP-3415](https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx)),
Skills over MCP (`io.modelcontextprotocol/skills`, SEP-2640), MCP Tasks
(`io.modelcontextprotocol/tasks`, SEP-2663), OAuth 2.1 HTTP server
authentication (PKCE, CIMD, and M2M `client_credentials`), a global `AGENTS.md`
file, and local Agent Skills. Each invocation reads global instructions,
manages OAuth credentials, lists, searches, or inspects tools, calls a tool,
lists or reads resources, manages tasks, lists, polls, or streams events, or
reads local or remote skill resources, while a local daemon keeps connections
and server state alive across commands.

The client speaks `stdio` and single-endpoint Streamable HTTP through
`rmcp 3.9.0`. It prefers protocol version `2026-07-28`, falls back to
`2025-11-25` lifecycle negotiation, and accepts older Streamable HTTP revisions
(`2025-06-18` and `2025-03-26`) negotiated by the SDK. Over HTTP, `mcpcli`
supports single-endpoint Streamable HTTP only and does not implement the
deprecated `2024-11-05` two-endpoint HTTP+SSE (`/sse`) transport. Client
capabilities advertise `io.modelcontextprotocol/events`,
`io.modelcontextprotocol/tasks`, and
`io.modelcontextprotocol/oauth-client-credentials` on `2026-07-28` connections
and strip all three extensions on `<= 2025-11-25` `initialize` requests
(`strip_modern_extensions_for_legacy_initialize`) so legacy servers see the
same handshake bytes. Remote skills use `skills/*` and `resources/read` /
`resources/directory/read` when the server advertises
`io.modelcontextprotocol/skills` and `resources`. General prompts
(`prompts/*`), sampling, roots, interactive elicitation (MRTR), file uploads,
deprecated `2024-11-05` two-endpoint `/sse`, and outbound MCP server hosting
are out of scope.

The dependency is the unmodified crates.io `rmcp =3.9.0` package, pinned by
`Cargo.lock`. The repository has no `rmcp` vendor copy or Cargo patch. Local
byte owners cover objects held by this application and release them at the
handoff to the SDK. Guarantees that require changes to SDK model fields, queues,
or caches are outside this implementation (see WONT FIX below).

Supported targets are Alpine and Debian Linux (x86-64 and ARM64, static musl),
FreeBSD (x86-64), macOS (Intel and Apple silicon), and Windows (x86-64 and
ARM64). Local IPC uses Unix domain sockets or Windows named pipes. `mcpcli`
requires no external language runtime, though a configured MCP server may
require Python, Node, or another interpreter. Configured stdio commands and
event callback commands run with the current user's permissions.

Configured MCP servers in `mcpcli.json` are chosen explicitly by the user and
treated as trusted peers for transport setup, while remote skill manifests,
Markdown bodies, binary resources, and task payloads are treated as untrusted
data. Local OS isolation (socket and pipe peer checks, directory ACLs, and
symlink or reparse defenses), secret redaction in error diagnostics, OAuth SSRF
checks on remote endpoints, manifest digest and frontmatter verification, and
`ByteBudget` OOM protection against oversized payloads remain in force.

### Module layering and static DAG gate

Production source files follow an 18-module strict lower-triangular DAG across
layers `L0` to `L8` (`layer(src) > layer(dst)`), enforced by `tests/dag_gate.rs`:

| Layer | Modules | Constraints |
| --- | --- | --- |
| `L0` | `budget`, `discovery`, `platform` (`src/platform/mod.rs` + `local.rs`, `unix.rs`, `unix/freebsd_acl.rs`, `unix/macos_acl.rs`, `windows.rs`, `windows_ancestry.rs`, `windows_job.rs`, `win7_ole32_thunk.rs` in legacy library tests), `oauth_url` | Zero internal `crate::` dependencies. `unix.rs` and `windows.rs` use the leaf module `src/platform/local.rs`. |
| `L1` | `schema`, `json`, `agents`, `skills` | `schema` has zero internal `crate::` dependencies (`L1 schema -> ∅`); `skills` depends only on `platform` |
| `L2` | `config`, `ipc`, `events_exec` | `ipc` depends on `budget`, `json`, `schema` |
| `L3` | `runtime` | Local IPC client exchange and dual-clock cancellation |
| `L4` | `media`, `auth` (`src/auth.rs` + `src/auth/{challenge,store,discovery,callback,manager}.rs`) | Private media cache and OAuth 2.1 client |
| `L5` | `mcp` (`src/mcp.rs` + 12 submodules under `src/mcp/`) | Sole module allowed to reference `rmcp` |
| `L6` | `daemon` (`src/daemon.rs` + `src/daemon/{error,state,task_wait,dispatch,grep,transport}.rs`) | Long-lived connection host, cross-server grep orchestrator, and IPC server |
| `L7` | `events_stream` | Source selection and batching, ordered delivery and cursor checkpoints |
| `L8` | `main` (`src/main.rs`, `src/cli.rs`, `src/cli/{args,output,input,offline,remote,resources,events,finish}.rs`) | Binary-local CLI parsing, input budgeting, and output rendering (`resources.rs` and `remote.rs` have zero mutual imports; not exported in `src/lib.rs`) |

At L2, `events_exec` separates cursor storage and child supervision from
oneshot and stream acknowledgment. At L7, `events_stream` passes ordered
source payloads to delivery. Only `checkpoint` updates the running cursor.
At L6, dispatch classifies task ownership once. The transport settles the
socket race and maps its outcome to a reply. `task_wait` owns waiter
admission and passes poll and teardown callbacks to the MCP task poller.
At L8, `cli` arbitrates signals. `finish` closes the returned connection
and finalizes output and media without reissuing a command.

`tests/dag_gate.rs` enforces six static gates over non-`#[cfg(test)]` tokens
(skipping `*/tests.rs` and `tests/`):

- All 18 modules (17 library modules plus `main`, including binary-local
  `src/cli.rs` and `src/cli/*.rs`) are registered in `MODULE_LAYERS`, satisfy
  `layer(src) > layer(dst)`, and keep `L0` plus `L1 schema` free of internal
  `crate::` edges.
- `RMCP_ALLOWED = &["mcp"]` blocks `rmcp` from leaking into `schema`, `skills`,
  `ipc`, `daemon`, or `main`.
- `SERDE_SAPHYR_ALLOWED = &["skills"]` restricts `serde_saphyr` to
  `L1 src/skills.rs`.
- `MCP_SUBMODULE_DAG` checks lateral edges across all 12 `src/mcp/*.rs`
  submodules (`types -> ∅`, `catalog -> ∅`, `ingress -> {types}`,
  `sse -> {types, ingress}`, `events -> {types, ingress, sse}`,
  `stdio -> {types, ingress}`, `http -> {types, ingress, sse, events}`,
  `events_client -> {types, ingress, events, stdio}`,
  `connection -> {types, catalog, ingress, sse, events, stdio, http, events_client}`,
  `resources -> {types, ingress, connection}`,
  `skills -> {types, ingress, connection, resources}`,
  `tasks -> {types, ingress, connection}`).
- Root-inclusive (`include_root = true`) Tarjan SCC checks cover every
  multi-file module tree under `src/` (`platform`, `auth`, `mcp`, `daemon`,
  `events_exec`, `events_stream`, and binary-local `cli`). Each root sits above its
  children, with no dependency cycles.
- `MAX_PROD_LINES = 1500` bounds non-test production lines per file across all
  non-test `.rs` files under `src/`, computed by subtracting `#[cfg(test)]`
  item line spans from total file lines.

## 2. Connection ownership

The daemon owns stdio children, HTTP streams, protocol negotiation,
notifications, and request routing. A stdio server retains its child processes
and in-memory state for the lifetime of that connection. Session-based servers
use an initialized session (`initialize`), while `2026-07-28` servers can answer
`server/discover` without connection-scoped initialization. Remote HTTP
services can also hold application state outside MCP session IDs, and an HTTP
session ID by itself cannot preserve a live client worker across processes.

Connections open lazily on the first `server`, `tools`, `inspect`, `call`,
`grep` (without `--connected-only`), `resources`, or `events` command for that
server and stay open until `reset`, `daemon reload` (when the server is
removed, disabled, or has connection fields changed), `daemon stop`, a
termination signal, or transport failure. `--oneshot` opens a private
connection for one command and closes it before exit.

Session identity combines the canonical configuration path with `--session NAME`
or `MCPCLI_SESSION` (default `default`). Distinct session names run separate
daemons and stdio processes. Client sessions isolate local connections; two
servers pointed at the same remote service or shared browser profile still share
that upstream state.

## 3. Command and disclosure model

| Command | Work performed | Opens MCP connection |
| --- | --- | --- |
| `catalog` | Bounded single-line `AGENTS.md` preview (with stateless text guidance to run `mcpcli agents`, if configured), server descriptions, and skill metadata | No |
| `agents` | Full configured global `AGENTS.md` file | No |
| `search QUERY` | Offline case-insensitive substring match across configured servers and local skills | No |
| `config validate` | Offline validation of `mcpcli.json`, `AGENTS.md`, and configured skill roots | No |
| `auth login [--grant authorization-code\|client-credentials] [--client-id ID] [--client-secret-stdin] [--client-metadata-url URL] [--token-endpoint URL] [--callback-port PORT] [--callback-path PATH] [--client-name NAME] SERVER` | OAuth 2.1 PKCE (`S256`), CIMD, or M2M `client_credentials` login and token storage for an HTTP server | No |
| `auth status [SERVER]` | Stored OAuth credential state, `grantType`, scopes, and expiry without exposing raw tokens | No |
| `auth logout SERVER` | Remove stored OAuth credentials for an HTTP server | No |
| `grep PATTERN [--server SERVER]... [--connected-only] [--case-sensitive] [--limit N] [--refresh]` | Cross-server live tool name and description search across enabled servers | Unless `--connected-only` |
| `server SERVER` | Lifecycle metadata, negotiated version, capabilities, and upstream instructions | If needed |
| `tools [--filter SUBSTR] [--summary] [--refresh] SERVER` | Paginated tool definitions (cached 60s unless `--refresh`), with optional client-side filtering and summary projection | If needed |
| `inspect [--schema FILE] [--schema-mode exact\|compatible] [--refresh] SERVER TOOL` | Complete definition and schemas for one tool, with optional contract check | If needed |
| `call [--detach] [--schema FILE] [--schema-mode exact\|compatible] [--inline-media] [--refresh] [--max-timeout SECS] SERVER TOOL [KEY=VALUE \| KEY:=VALUE \| KEY@=- \| KEY@=PATH]...` | One tool call (default polls `resultType: "task"` to completion; `--detach` returns the task handle) | If needed |
| `resources` (`resource`) `list SERVER` | Paginated resource listing from `resources/list` | If needed |
| `resources` (`resource`) `templates SERVER` | Paginated resource URI template listing from `resources/templates/list` | If needed |
| `resources` (`resource`) `read [--inline-media] SERVER URI` | Lossless `resources/read` with atomic multi-blob media caching by default | If needed |
| `tasks` (`task`) `get [--wait] [--inline-media] [--max-timeout SECS] SERVER TASK_ID` | Fetch a task snapshot or wait for terminal state, saving completed binary media by default | If needed |
| `tasks` (`task`) `update SERVER TASK_ID (--args \| --args-file \| --stdin)` | Send `inputResponses` to an `input_required` task | If needed |
| `tasks` (`task`) `cancel SERVER TASK_ID` | Request cancellation of an MCP task | If needed |
| `events list SERVER` | Fresh paginated event definitions from `events/list` | If needed |
| `events poll SERVER EVENT` | Single `events/poll` batch fetch with optional cursor and filter arguments | If needed |
| `events stream SERVER EVENT` | Foreground push or poll stream emitting SEP-3415 NDJSON or invoking a callback | If needed |
| `skills` (`skill`) `builtin` | Embedded `mcpcli` agent skill guide (works without `mcpcli.json`) | No |
| `skills` (`skill`) `list [--server SERVER]` | Local mounted skill metadata or remote `skills/list` | Only with `--server` |
| `skills` (`skill`) `show [--server SERVER] NAME_OR_URI` | Local `SKILL.md` or verified remote `SKILL.md` | Only with `--server` |
| `skills` (`skill`) `files [--server SERVER] [--dir REL_DIR] NAME_OR_URI` | Local relative file paths, remote manifest files, or remote directory listing | Only with `--server` |
| `skills` (`skill`) `read [--server SERVER] [--inline-media] NAME_OR_URI PATH` | Local UTF-8 resource or verified remote text/binary skill resource | Only with `--server` |
| `reset [--force] SERVER` | Close one server connection and clear its local slot | No |
| `daemon start|status|reload [--force]|stop|restart|run` | Manage the daemon for the selected session | No |

### Tool catalog cache

`mcpcli` stores no persistent disk cache and keeps `rmcp`'s built-in response
cache disabled (`ClientCacheConfig::disabled()`). Instead, each live
`McpConnection` shares an in-memory `Arc<ToolCatalogCache>` (`src/mcp/catalog.rs`)
with its `Handler`, guarded by a short synchronous `std::sync::Mutex<CacheState>`
that is never held across `.await`. The state holds an optional catalog snapshot
and an `invalidated` flag. Each `CachedToolCatalog` holds `pages: Leased<Vec<Value>>`,
`names: Leased<HashSet<String>>`, and a monotonic `fetched_at: Instant` with a
fixed `DEFAULT_TOOL_CACHE_TTL` of 60 seconds.

- `call_inner` and `ToolsGrep` borrow `&CachedToolCatalog` via `Arc::clone` for
  existence checks, `--schema` validation, `x-mcp-header` routing bounds, and
  substring matching without deep copies or extra `ByteLease` reservations.
  Callers that need owned pages (`list_tool_pages` and `list_tools`) reserve a
  fresh `ByteLease` for the clone from `ByteBudget` and fail with
  `memory_limit_exceeded` if the budget is exhausted.
- On a cache miss or when `--refresh` is passed (`tools`, `inspect`, `call`, or
  `grep`), the connection first acquires the exclusive `Ingress` capture.
  `begin_refresh` clears the snapshot and resets `invalidated` under the cache
  mutex. The connection resets the public `tools_changed` flag and awaits
  `walk_tools` (which also refreshes `2026-07-28` HTTP `x-mcp-header` routing
  metadata in `rmcp`). The capture remains held through cache publication, so a
  concurrent discovery cannot reset another walk's invalidation state. A failed
  refresh leaves no stale snapshot. When `budget.used() <= budget.limit() / 2`,
  publication checks `invalidated` and stores the snapshot under one cache lock.
  That dynamic 50% guardrail keeps headroom available for large `tools/call`
  ingress parsing.
- Receiving `ServerNotification::ToolListChangedNotification` sets
  `tools_changed` and calls `tool_cache.clear()`, which clears the snapshot and
  sets `invalidated` under the cache mutex. Consuming the public notification
  flag does not reset this internal invalidation state.
  `ServerState::mark_lost()`, `McpConnection::close()`, and `reset` also call
  `clear_tool_cache()`, and `Status`, `ToolsGrep`, and `ServerState` access
  evict expired entries opportunistically so idle connections do not pin up to
  16 MiB of `ByteLease`.
- Inside `call_inner`'s `pre_dispatch_deadline`, a cache hit that misses the
  requested tool name or fails `--schema` validation triggers at most one
  forced `walk_tools` refresh before returning an error (`outcome_unknown: false`).
  Dispatched `tools/call` requests are never retried; if a dispatched call fails
  with `-32020` (`HEADER_MISMATCH`), `-32601` (`METHOD_NOT_FOUND`), or
  `-32602` (`INVALID_PARAMS`), the connection clears `tool_cache` before
  returning with `outcome_unknown: true` so the next call refreshes. Because
  `mcpcli` does not open a background `subscriptions/listen` stream for tool
  catalogs, stateless `2026-07-28` HTTP servers do not push
  `ToolListChangedNotification`; freshness relies on the 60s TTL, pre-dispatch
  single self-healing refresh, post-dispatch `-32020/-32601/-32602` cache
  clearing, and explicit `--refresh`.

### Cross-server tool grep

`mcpcli grep <PATTERN> [--server <SERVER>]... [--connected-only] [--case-sensitive] [--limit <N>] [--refresh]`
searches live tool names and descriptions across enabled servers (`src/daemon/grep.rs`
and `src/cli/resources.rs`), keeping `mcpcli search` strictly offline. When
offline `search` finds zero matches, `stdout` remains empty with exit code `0`,
and default text mode writes a terminal-safe, shell-copy-pasteable
`hint: no offline catalog matches; to search live tools run: mcpcli grep <arg>`
to `stderr` (the hint is suppressed under `--json`).
`<PATTERN>` must be 1 to 4,096 UTF-8 bytes without NUL, at most 64 `--server`
values are accepted, `--limit` ranges from `1` to `1000` (default `50`),
unknown or disabled `--server` targets fail locally with exit `2`, and
`--connected-only` is mutually exclusive with `--oneshot` (exit `2`). When
`--timeout` is omitted, `grep` uses a 60-second total budget independent of
individual server `timeout` settings.

In the daemon, `Operation::ToolsGrep` dispatches in `App::execute()` before the
single-server lock block using structured concurrency
(`futures_util::stream::buffer_unordered(MAX_GREP_CONCURRENCY)` with
`MAX_GREP_CONCURRENCY = 4`, no detached `tokio::spawn`) so client disconnects
or daemon shutdown cancel in-flight subtasks immediately. The parent
orchestrator never holds an `app.work` permit: cache hits borrow
`Arc<CachedToolCatalog>` under the per-server mutex without acquiring
`app.work`, while cold connects or cache refreshes acquire `app.work` only for
the network step. Each subtask deadline reserves a 250 ms margin ahead of
`deadlines.pre_dispatch` (or half the remaining budget when `<= 500 ms`) so
partial `matches` and timed-out `errors[]` aggregate deterministically before
the outer transport timeout fires.

With `--connected-only`, each target server uses `server_state.try_lock()`:
busy, unconnected, or lost servers go to `skippedServers` without blocking or
cold-starting; if `conn.is_closed()` is true, `state.mark_lost()` clears its
cache and records the server as skipped. In `--oneshot` mode, `src/cli/resources.rs`
runs `buffer_unordered(4)` directly over target servers (connect,
`cached_tool_catalog`, close) under the same deadline and `ByteBudget`. Matches are
sorted deterministically by `(server, name_matched desc, name)`, truncated to
`--limit` with descriptions normalized via `safe_text` to 256 Unicode scalar
values (omitting `inputSchema`), and exit codes follow strict precedence:
`2` (invalid arguments or unknown/disabled server) > `0` (at least one server
succeeded, or all targets skipped under `--connected-only` with empty `errors`)
> `5` (zero succeeded and every error has `code == 5`) > `4` (zero succeeded
with at least one non-timeout error).

### Generic MCP Resources

`mcpcli resources` (alias `resource`) exposes `resources list <SERVER>`,
`resources templates <SERVER>`, and `resources read <SERVER> <URI> [--inline-media]`
in both daemon and `--oneshot` modes (`src/mcp/resources.rs` and
`src/cli/resources.rs`):

- `McpConnection::check_resources_support()` verifies
  `capabilities.resources.is_some()` locally and returns exit `4`
  (`kind: "mcp_protocol"`) without sending a request when unsupported.
- Both CLI and daemon validate `<URI>` as non-empty, `<= 8 KiB` UTF-8, and free
  of control characters or NUL. Remote URIs pass through as untrusted data and
  never construct local paths.
- `Ingress::track` and `Ingress::observe_owned` track `resources/list` and
  `resources/templates/list` (clearing SDK copies of `resources`,
  `resource_templates`, and `meta` while retaining `next_cursor`).
  `RESOURCE_READ_MAX_FRAME_BYTES` (32 MiB) caps each response frame for
  `resources/read`, `resources/list`, `resources/templates/list`,
  `resources/directory/read`, `skills/list`, and `tools/list`.
  Catalog byte totals and pagination limits apply separately.
- `src/mcp/resources.rs` implements paginated `list_resources` and
  `list_resource_templates` (up to 256 pages, 10,000 items, and 16 MiB) and
  lossless `read_resource_raw` supporting `0..N` `contents[]` items.
  `src/mcp/skills.rs` wraps `read_resource_raw` thinly while retaining
  skill-specific single-entry, exact-URI, and manifest integrity checks.
- Unless `--inline-media` is set, `MediaStore::extract_resource_contents`
  (`src/media.rs`) decodes every string `"blob"` entry across `contents[]`
  under one `prepare_cache_locked`, one `InflightBatch`, and one `save_index`
  (atomically rolling back all temporary files on any decode or capacity
  failure) and wraps the response as `{"result": ..., "savedMedia": [...]}`.

Default text `tools <server>` lists each tool's name and full description
(omitting JSON schemas). `tools` accepts optional client-side filters applied
to the tool pages: `--filter SUBSTR` performs a non-empty case-insensitive
substring match on tool `name` or `description` (an empty string fails with
exit `2`) and preserves full descriptions in text mode unless `--summary` is
also passed; `--summary` projects each matched tool to `name`, optional
single-line `description` (first non-empty line normalized with `safe_text` and
truncated to 256 Unicode scalar values with `…`), and optional `annotations`,
truncating descriptions to the first non-empty line (256-char cap) in text mode
and omitting `inputSchema`/`outputSchema` under `--json`. Under `--json`,
output stays `{"pages":[...]}` with raw pagination cursors and tool objects
when neither flag is passed, and flattens to `{"tools":[...]}` without stale
cursors when either flag is passed.

`config validate` runs offline without starting the daemon or opening MCP
connections. It loads and validates `mcpcli.json`, reads `AGENTS.md` when
configured, and discovers configured `skills`, printing readable lines by
default (or
`{"valid":true,"servers":N,"enabledServers":E,"skills":M,"warnings":[...]}`
under `--json`) and exiting `0`, or exiting `2` on validation errors.

Tool and event filter arguments are passed as one JSON object through
`--args JSON`, `--args-file PATH`, or `--stdin` (`call` defaults to `{}`).
`call` also accepts trailing positional arguments (mutually exclusive with
`--args`, `--args-file`, and `--stdin`). `L1 json` parses each item without
allocating or performing I/O via `parse_kv_spec<'a>(item: &'a str)` by scanning
for the first `=`, returning `KvSpec::String(&'a str)` (`KEY=VALUE`, always a
literal string), `KvSpec::Json(&'a str)` (`KEY:=VALUE`, strict lossless JSON
with empty or invalid JSON exiting `2`), `KvSpec::Stdin` (`KEY@=-`, raw UTF-8
stdin), or `KvSpec::File(&'a Path)` (`KEY@=PATH`, raw UTF-8 regular file).
`L8 cli/input` resolves those specs asynchronously in `parse_kv_cli_arguments`
with `timeout` and `CancellationToken`, enforcing at most one `@=-` per `call`,
`metadata()?.is_file()` via `platform::open_input` for `@=PATH`, duplicate-key
rejection, a shared 1 MiB cumulative cap (`read_argument_bytes_capped`), and
`ByteBudget` lease transfers. Keys starting with `-` pass after `--`. Property
names, including distinct spellings such as `fooBar` and `foo_bar`, nested
objects, arrays, and union shapes pass straight through in JSON.

`inspect` and `call` accept `--schema FILE` (up to 1 MiB, max depth 64) and
`--schema-mode exact|compatible` (default `compatible`). Snapshots containing
`inputSchema` (object or boolean) extract both `inputSchema` and optional
`outputSchema`; other top-level objects are treated as raw `inputSchema`.
The compact JSON encoding of the parsed schema payload must also fit within
1 MiB in both daemon and `--oneshot` modes. This payload is the raw input
schema or an object containing `inputSchema` and optional `outputSchema`;
internal IPC fields such as `mode` and `has_tool_envelope` do not count.
`compatible` runs the directional recursive `is_subschema(sub, sup, is_input)`
check across the 7 core structural keywords (`type`, `const`, `enum`,
`required`, `properties`, `additionalProperties`, `items`, including
`"integer" <: "number"` and optional input parameter additions on schemas that
omit `additionalProperties`) while requiring other non-annotation constraints
to match. The optional-input allowance is disabled when the current schema or
an ancestor contains `const`, `enum`, `allOf`, `anyOf`, `oneOf`, `not`, `if`,
`then`, `else`, `dependentSchemas`, `dependencies`, `dependentRequired`,
`propertyNames`, or `contains`. That restriction follows recursive comparisons through
`properties`, `additionalProperties`, and `items`; it does not affect unrelated
siblings or ordinary subschema checks, such as widening an existing integer
field to a number while keeping its minimum.

Schemas containing `$ref`, `$dynamicRef`, or `$recursiveRef` in standard schema
positions require normalized equality of the whole schema, including
annotations: a reference can use an annotation or data value as its target.
Schemas containing `patternProperties`, `unevaluatedProperties`, or
`unevaluatedItems` without references also require equality of the whole schema,
but ignore annotations on schema objects. Property names and literal
`const`/`enum` data remain significant.
These checks borrow the schema values without resolving references; input and
output contracts use the same rules in their respective comparison directions.
`exact` keeps normalized deep equality across all fields. `call` verifies the
schema against the fresh `walk_tools` entry before sending `tools/call` and exits `2`
(`kind: "schema_mismatch"`, `outcome_unknown: false`) on mismatch.

## 4. Configuration and environment

Configuration defaults to `./mcpcli.json` and can be overridden with `-c PATH`,
`--config PATH`, or `MCPCLI_CONFIG`. `mcpcli` reads only the selected file and
never searches parent directories or imports settings from other tools.

`version` defaults to `1`. Optional `agents` names one global `AGENTS.md` file
(or `null`). `servers` maps aliases to transport definitions, and `skills`
lists local skill directories (`mcpServers` and `skillDirs` are accepted field
aliases; unknown fields fail validation).

| Transport | Fields |
| --- | --- |
| `stdio` | `transport: "stdio"`, `command`, optional `args`, `env`, `cwd`, `description`, `enabled`, `timeout` |
| `http` | `transport: "http"`, `url`, optional `headers`, `oauth`, `description`, `enabled`, `timeout` |

Both transports accept optional `enabled` (boolean, default `true`) and
`timeout` (integer seconds, `1..=3600`, default unset -> `60`). When `enabled`
is `false`, configuration loading still checks JSON shape and field types so
typos fail early, while skipping `~/` expansion, `cwd` canonicalization, and
`${VAR}` expansion so a host missing that directory, `HOME`, or secret can keep
the server disabled. Disabled servers appear in `catalog` and `search` with
`"enabled": false` and in `daemon status` with `"state": "disabled"`.
`config validate` validates their schema without running env, `~/`, or `cwd`
checks. `server`, `tools`, `inspect`, `call`, `grep --server`, `resources *`,
`events *`, `auth login`, and `reset` reject disabled servers locally (and
defensively in the daemon) with exit `2` (`kind: "server_disabled"`) without
opening a connection. `auth status` and `auth logout` stay available for
disabled HTTP servers so stored credentials can still be inspected or deleted,
with `auth logout` skipping confidential-client remote revocation so unexpanded
`${VAR}` literals are never transmitted.

Per-server `timeout` sets the default `--timeout` for commands targeting that
server when `--timeout` is omitted (`server`, `tools`, `inspect`, `call`
including `--stdin` argument reads, `resources *`, `events list`, `events poll`,
`reset`, `auth login`, and `auth logout`). It does not override `grep` (which
defaults to a 60-second total budget) or `events stream`, whose `--timeout` is
an optional millisecond run budget.

HTTP servers accept an optional `oauth` object (rejected on `stdio` servers)
with optional `grant_type` (`"authorization_code"`, default, or
`"client_credentials"`), `client_id`, `client_secret`, `client_name`,
`client_metadata_url`, `token_endpoint`, `callback_port` (`1..=65535`),
`callback_path` (starts with `/`, printable ASCII without `?`, `#`, whitespace,
or control characters, up to 256 bytes, default `"/callback"`), `scopes`
(non-empty whitespace-free strings), `auth_server_metadata_url`, and `account`
(1 to 64 ASCII alphanumerics, `_`, or `-`). `client_id` and `client_secret`
expand `${VAR}` whole-value and inline templates like `headers`; `client_secret`
requires a non-empty `client_id`. `client_metadata_url` applies to
`authorization_code` only and is mutually exclusive with `client_id` and
`client_name`. `client_name` (non-empty, up to 128 printable ASCII characters)
applies to Dynamic Client Registration only and is rejected when `client_id` or
`client_metadata_url` is set. `token_endpoint` is allowed only when
`grant_type` is `"client_credentials"` and is mutually exclusive with
`auth_server_metadata_url`; `grant_type: "client_credentials"` also forbids
`callback_port`, `callback_path`, `client_name`, and `client_metadata_url`.
Both `client_metadata_url` and `token_endpoint` pass `oauth_url` validation,
and `validate_client_metadata_url` rejects leading/trailing whitespace, control
characters, `\`, root-only paths, and `.` or `..` path segments (including
percent-encoded variants) before URL normalization. `OAuthConfig` implements
`Debug` manually to redact `client_secret` as `"[REDACTED]"`.

`"~"` and leading `"~/"` (plus `"~\\"` on Windows) expand in `agents`,
`skills[]`, `stdio.command`, and `stdio.cwd` before path validation and
resolution relative to the configuration file's directory. Home resolves from
`HOME` on Unix or `USERPROFILE` on Windows; config loading fails with exit `2`
if expansion is requested when that variable is unset, empty, non-UTF-8,
contains NUL, or is not an absolute path. `~user/` syntax and `stdio.args` are
never expanded.

Relative paths resolve from the configuration file's directory, which is also
the default `cwd` for stdio servers. Plain command names resolve via the
daemon's `PATH`. Explicit executable paths on Windows accept `/` or `\`, while
drive-relative paths such as `C:server.exe` are rejected and `env` overrides
cannot contain keys that collide case-insensitively on Windows. Arguments go
directly to the OS process API; npm wrappers on Windows require `.cmd` (such as
`npx.cmd`).

`env` expands whole-value references such as `"${NAME}"`. HTTP `headers` also
expand inline templates such as `"Bearer ${MCP_TOKEN}"`.
Missing or non-UTF-8 referenced variables fail configuration loading, and
`args` values are never interpolated. HTTP URLs cannot include credentials or
fragments. Protocol-owned headers (`Host`, `Content-Length`, `Content-Type`,
`Accept`, `Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Trailer`,
`Last-Event-Id`, `Mcp-*`, and `Mcp_*`) are blocked case-insensitively at load
time and request build time. Validation errors report field paths and JSON
types while omitting secret values.

The daemon snapshots its launch environment on startup and computes a SHA-256
digest over the resolved configuration and expanded values, including expanded
`oauth` values (`client_secret` included) and raw disabled-server fields.
Changing static `mcpcli.json` OAuth settings or toggling `enabled` therefore
triggers a config mismatch until `daemon reload` or `daemon restart`. Dynamic
OAuth 2.1 tokens managed by `mcpcli auth` live in a separate private
`credentials.json` file outside that digest so token acquisition, rotation, and
logout never invalidate a running daemon. Callers whose configuration digest
differs are rejected with exit `6` until `daemon reload` or `daemon restart`.
Server and session names allow 1 to 64 ASCII alphanumerics, `_`, or `-`.
Configuration files are capped at 1 MiB, 64 servers, and 64 skill roots.

### Configuration hot reload

`mcpcli daemon reload [--force]` reloads `mcpcli.json` in the daemon's own
launch environment without restarting the process or disconnecting unchanged
servers. Connection equivalence (`ServerConfig::connection_eq`) compares only
transport fields (`command`, `args`, `env`, `cwd` for `stdio`; `url`,
`headers`, `oauth` for `http`), so metadata-only edits to `description`,
`timeout`, `agents`, or `skills` update the active configuration and digest
while keeping existing MCP connections open.

Reload fails closed and runs in two phases under an exclusive `reload_lock` (a
concurrent reload fails immediately with exit `4`, `reload_in_progress`):

1. In Phase 1 (cancellable), the daemon loads and validates `mcpcli.json`,
   computes the server diff (`unchanged`, `added`, `removed`, `disabled`,
   `modified`), and acquires the `ServerState` locks for displaced servers
   (`removed`, `disabled`, `modified`) in sorted name order. Without `--force`,
   it waits for active calls on those servers until the Phase 1 deadline. On
   timeout, the CLI exits `5` and the daemon keeps the previous `Registry`
   active. With `--force`, it cancels active calls on displaced
   servers before locking. Any validation, timeout, shutdown, or
   client-disconnect error in Phase 1 leaves the previous `Registry` untouched.
2. In Phase 2 (non-cancellable), once all displaced locks are held, teardown
   runs in a shielded task so client disconnect cannot interrupt it. Displaced
   connections are marked lost and closed concurrently before the new
   `Registry` is published. If any cleanup fails or times out (without
   `--force`, or with `--force` when the local worker has not exited), the
   CLI exits `1` (`cleanup`) and the daemon keeps the previous `Registry`
   active. With `--force`, unconfirmed remote HTTP `DELETE` errors on locally closed
   connections are reported in `cleanup_warnings` on stderr. When cleanup
   succeeds, the daemon atomically swaps in the new `Registry`.

`Operation::Reload` routes over `control_socket` with `requires_matching_build`
enforced and `requires_matching_digest` bypassed. Binary upgrades (`build`
mismatch) fail with exit `6` (`daemon_mismatch`) and still require
`daemon restart` or `systemctl restart`. Because reload cannot change a running
process's environment, edits to systemd `Environment=` or `EnvironmentFile=`
still require `systemctl daemon-reload && systemctl restart`.

Under systemd, wire `systemctl reload` via `ExecReload=` in `[Service]` so
reloads run synchronously and report validation or cleanup errors to journald:

~~~ini
ExecStart=/usr/local/lib/mcpcli/mcpcli --config /etc/mcpcli/mcpcli.json daemon run
ExecReload=/usr/local/lib/mcpcli/mcpcli --config /etc/mcpcli/mcpcli.json --timeout 25 daemon reload
~~~

## 5. Runtime identity and local IPC

`MCPCLI_RUNTIME_DIR` overrides the runtime root on all platforms. By default,
Unix uses `$XDG_RUNTIME_DIR/mcpcli-<uid>` or `/tmp/mcpcli-<uid>`, and Windows
uses `%LOCALAPPDATA%\mcpcli`. Existing parent directory aliases are
canonicalized before creating namespace subdirectories.

Unix runtime and namespace directories must be real directories owned by the
effective UID with mode `0700` and no permissive POSIX or NFSv4 ACL entries on
macOS and FreeBSD. Unsafe directories are rejected in place without `chmod`.
Lock files are user-owned, single-link regular files (`0600`) opened with
`O_NOFOLLOW`, `O_CLOEXEC`, and `O_NONBLOCK`.

Windows creates directories and files with owner-only DACLs, while trusting
`SYSTEM`, `Administrators`, and `TrustedInstaller` on existing ancestors.
Validation rejects unexpected owners, permissive ACEs, reparse points,
alternate data streams, hard-linked private files, and ancestor permissions
that allow directory replacement or junction grafting. Pinned directory handles
keep verified paths stable during file operations.

Each namespace hashes the canonical configuration path and session name. Every
IPC request carries protocol version `7` (`ipc::PROTOCOL = 7`), namespace,
executable SHA-256 (`/proc/self/exe` on Linux, native executable path
elsewhere), configuration digest, timeout budget (`timeout_ms`), optional
`max_timeout_ms` (valid only for `uses_dual_clock()` operations: `Call` without
`detach` and `TasksGet` with `wait: true`, `timeout_ms..=86_400_000`),
monotonic deadline, and optional explicit deadline. Version, binary, or
configuration mismatches fail with exit status `6`. Within the same IPC
version, `daemon reload` clears configuration mismatches, while binary updates
(`build` mismatch) still require `daemon restart`.

Before upgrading from an earlier IPC protocol version (such as IPC 6 in v0.8)
to IPC 7, use the older binary to run `daemon stop` for each active
configuration and session. Then install the new binary and run `daemon start`,
or let the next command start the daemon. If the new binary is already
installed while an older daemon is running, use a retained or re-downloaded
older binary to stop it first.

For calls, `timeout_ms` and `max_timeout_ms` retain the original idle and hard
budgets. The absolute deadline includes time already spent starting the daemon.
With a hard cap, the admission deadline is
`deadline_ms - (max_timeout_ms - timeout_ms)`; without one, it is `deadline_ms`.
Both IPC admission and daemon queueing use that shared deadline. Startup and
queueing consume the pre-dispatch budget without shortening later progress gaps.

`startup.lock` serializes concurrent starters and `daemon.lock` stays locked
for the daemon's lifetime. A daemon retries lifetime-lock contention for up to
the existing 10-second startup budget, including brief locks held by
running-status checks. A duplicate foreground `daemon run` also waits for
the lock and fails if it stays occupied for the full budget. Lock files are
never unlinked, and stale Unix sockets are unlinked only while holding
`daemon.lock` after verifying socket ownership. Unix peers are checked
against the effective UID; Windows named
pipes block remote clients and check the peer token SID.

JSON IPC frames use a 4-byte little-endian byte length followed by nonempty
UTF-8 JSON. Outbound frames serialize in a single bounded pass backed by leases
from the 1 GiB process active byte budget, and receivers reject empty, truncated,
or over-limit lengths before allocating body buffers. A bounded
`uses_dual_clock()` response stream also permits one standalone `[0u8; 4]`
header after the daemon enters task polling. This control marker has no JSON
body and grants the cleanup grace described below; other zero-length headers
are rejected. Standard operations (`status`, `stop`, `reload`, `server`, `tools` with optional
`refresh`, `call` with optional `detach`, `expected_schema`, and `refresh`,
`tools_grep`, `resources_list`, `resources_templates`, `resources_read`,
`reset`, `events_list`, `events_poll`, `skills_list`, `skills_get`,
`skills_files`, `skills_read`, `tasks_get`, `tasks_update`, and `tasks_cancel`)
exchange one `Request` and one `Response`. Request decoding rejects duplicate
JSON keys and numeric precision loss. Arguments, task input responses, and each
expected input/output schema retain their 64-container nesting limit; the fixed
`Request`, `Operation`, and `ExpectedSchema` envelopes have a separate allowance.

Streaming operations (`events_stream`) read one `Request` on the data endpoint,
acquire one of `MAX_EVENT_STREAMS = 32` concurrent stream permits, release the
short-lived accept connection permit so active event streams cannot starve
regular RPC traffic, and write a sequence of length-prefixed `StreamFrame`
records (`protocol: 7`, `namespace`, `build`, `epoch`, `kind`). Each `kind`
carries `frame: "notification"` (`method` and optional `params`),
`frame: "error"` (`error: Failure`), or `frame: "end"`. Streaming IPC frames
omit the 1-hour total request cap and apply the 60-second per-frame idle
writeback clock (`TRANSFER_IDLE_TIMEOUT`), canceling the upstream subscription
as soon as the CLI closes the socket, the server enters `session_lost`, `reset`
runs, or the daemon stops.

Separate listeners prevent data traffic from starving management commands:

- Data endpoint accepts up to 32 concurrent setup/RPC connections, 8 active
  request/response server operations, 24 concurrent task waiters
  (`MAX_TASK_WAITERS = 24`), and 32 concurrent `events_stream` subscriptions.
- Control endpoint accepts up to 8 concurrent connections and rejects any
  operation other than `status`, `stop`, and `reload` with `control_only`.

When a `uses_dual_clock()` operation (`call` without `--detach`, or
`tasks get --wait`) enters task polling, the daemon acquires one `task_waiters`
permit and drops its `MAX_CONNECTIONS` permit immediately. Between `tasks/get`
polls, the daemon sleeps without holding `Mutex<ServerState>` or `app.work`,
so other commands on the same server continue unblocked. Each `McpConnection`
gets a monotonic `conn_id` on `ServerState`; if `conn_id` changes during a poll
sleep (for example, after `reset` and reconnect), the stale poller exits with
`session_lost` without calling `mark_lost()` on the new healthy connection.

Connection permits are acquired before `accept` so excess callers wait in the
OS listen queue under their original monotonic deadline. Per-server mutexes
are acquired before the 8-slot global operation semaphore so queued calls to
one slow server leave other servers free to run. Request reads have a 5-second
framing timeout.

On the CLI side, request/response IPC exchange splits into Stage 1a, Stage 1b,
and Stage 2:

- Stage 1a (`connect` and `write_raw_idle`) is always bounded by
  the shared `admission_deadline` described above, so a
  stalled socket connect or request write fails with exit `5` instead of
  hanging.
- Stage 1b (`read_frame_header`) waits for the validated 4-byte response
  header. Bounded requests retain their original deadlines before task polling
  begins, including during admission and tool discovery. When a
  `uses_dual_clock()` request carrying `max_timeout_ms: Some` enters task
  polling, the daemon grants a `+3s` outer timeout grace and sends `[0u8; 4]`.
  The CLI accepts this marker once and adds `+5s` to its response-header
  deadline and any explicit response-body deadline. This leaves time for
  best-effort `tasks/cancel` and timeout diagnostics carrying `data.taskId`.
  For unbounded `uses_dual_clock()` requests (`max_timeout_ms: None`), Stage 1b
  applies no wall-clock cutoff and wakes on a response header, daemon socket
  EOF or crash, `SIGINT`/`SIGTERM`, or a daemon-returned timeout or cancellation
  error.
- Stage 2 reads the response body under a 60-second idle progress clock
  (`TRANSFER_IDLE_TIMEOUT`, capped by any remaining explicit deadline), aligned
  with the daemon's 60-second idle writeback clock. The explicit deadline gains
  `+5s` only when Stage 1b received the task-polling marker; requests that never
  entered task polling retain the original deadline.

Both direct and daemon clients check the task ID in each `tasks/get` response
before using its status or publishing its result. A mismatch fails with
`mcp_protocol` (4) and preserves the requested ID for recovery.

For `uses_dual_clock()` requests, the daemon splits the IPC stream into
`(reader, writer)` before execution so it can distinguish a 1-byte cooperative
cancellation sentinel (`&[0u8]`, `Ok(1)`) from an actual client disconnect
(`Ok(0) | Err(_)`). On `SIGINT` (`130`) or `SIGTERM` (`143`), the CLI writes
`&[0u8]` and waits up to 2.5 seconds for the daemon's final response frame:
a natural `completed` result preserves exit `0`/`3`, a `"cancelled"` failure
maps to `130`/`143` (carrying `data.taskId` when a task handle was received),
and EOF or timeout falls back locally to `130`/`143`. Non-dual-clock commands
(other than `events stream`) cancel immediately on `SIGINT`/`SIGTERM`.

If all 32 `MAX_CONNECTIONS` daemon connection slots are simultaneously occupied
by unbounded `Call` requests, a 33rd unbounded `Call` whose small request frame
fits into the kernel socket buffer during Stage 1a waits in the OS listen queue
with no client-side wall-clock cutoff during Stage 1b; callers can pass
`--max-timeout` or send `SIGINT` to bound or cancel it.

## 6. Transports, failure handling, and shutdown

`--timeout` has three command-specific contracts:

- Regular request/response commands (`server`, `tools`, `inspect`, `resources *`,
  `events list`, `events poll`, `reset`, `auth login`, `auth logout`) interpret
  `--timeout` in seconds (`1` to `3600`, defaulting to the server's configured
  `timeout` or `60`) covering slot queueing, connection setup (capped at `30`
  seconds), discovery or listing, and request execution. `grep` defaults to `60`
  seconds total when `--timeout` is omitted rather than reading a single
  server's `timeout`.
- `call` uses a dual-clock progress timeout. `--timeout` (`1` to `3600` seconds,
  defaulting to the server's configured `timeout` or `60`) bounds queueing
  (`ServerState` mutex and 8-slot `work` semaphore), connection setup (capped at
  `30` seconds), and fresh tool discovery (`walk_tools`) under one shared
  `pre_dispatch_deadline`. Once `tools/call` is dispatched through `rmcp`'s
  native `PeerRequestOptions` (`reset_timeout_on_progress`), `--timeout` acts as
  the maximum silent gap between matching `notifications/progress` messages.
  Optional `--max-timeout` (`1` to `86400` seconds, default `None`) sets a hard
  wall-clock cap across queueing, discovery, and execution when supplied (and
  requires `max_timeout >= timeout`, else exit `2` with `kind: "invalid_timeout"`).
  When `--max-timeout` is omitted, a `tools/call` that keeps emitting matching
  `notifications/progress` within `--timeout` runs without a total wall-clock
  cutoff in both daemon and `--oneshot` modes.
- `events stream` interprets `--timeout` in milliseconds as the total
  foreground run budget (unbounded when omitted, while connection and
  subscription handshakes remain capped at `30` seconds).

Local IPC body transfer uses its 60-second idle progress clock once a valid
frame header arrives, and connection teardown has a separate bounded grace
window.

In `--oneshot` mode, the first `SIGINT` or `SIGTERM` during `call` without
`--detach` or `tasks get --wait` allows 11 seconds for cancellation and connection
teardown: 2 seconds for cancellation, 8 seconds for teardown, and 1 second of margin.
The outer hard-timeout wrapper allows the same extra 11 seconds for cleanup.
Daemon dual-clock requests retain their 3-second first-signal fallback. A second
signal exits immediately.

`tools/call` is never retried. `reqwest` retries, HTTP redirects, and automatic
HTTP session reinitialization are disabled so a POST cannot be replayed after
partial execution. If discovery fails or the tool is absent, the error reports
`outcome_unknown: false`. Once dispatch crosses into the SDK, a dispatch flag
is set and subsequent transport or timeout failures report
`outcome_unknown: true`. Cancellation asks the server to stop work; side
effects that already ran remain in effect.

The application's stdio and HTTP adapters enforce a 512 MiB message or event
limit. `Ingress::active_response_limit` tightens it to
`RESOURCE_READ_MAX_FRAME_BYTES = 32 MiB` while awaiting `resources/read`,
`resources/list`, `resources/templates/list`, `resources/directory/read`,
`skills/list`, or `tools/list`. Streaming readers `ChildTransport`,
`BoundedHttp`, and `BoundedSseStream` apply this frame limit, as does
`Ingress::observe_owned` before budget allocation. An oversized frame fails
with exit `4`. Buffers and decoded values share a 1 GiB non-blocking byte budget.
Separately, `list_tool_pages`, `list_resources`, `list_resource_templates`,
`walk_skills`, and `walk_directory` enforce a 16 MiB aggregate catalog limit.
SDK-owned allocations after handoff have the limits described under WONT FIX:

- `ChildTransport` reads stdio lines directly via `BufReader::fill_buf` and
  `consume`, releases the completed line buffer, and refuses writes once
  terminated.
- `BoundedHttp` enforces 512 MiB on `application/json` bodies, and custom
  `BoundedSseStream` parses POST SSE and background GET SSE events up to
  512 MiB per event (handling split UTF-8 BOMs, comments, `\r`/`\n`/`\r\n`, and
  ignored NUL `id` fields). Per [WHATWG event stream interpretation](https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation),
  fields without a colon have empty values, repeated `event`/`id`/valid `retry`
  fields overwrite earlier values, unknown fields are ignored, and invalid or
  overflowing `retry` values are ignored. Completed line buffers are released
  or moved into their event; their capacity remains charged while retained.
- SSE `id` values have a separate 8 KiB UTF-8 byte limit before SDK handoff.
  An oversized ID terminates the connection and pending call immediately;
  GET streams do not reconnect and POST calls are not replayed. Event/data
  limits remain 512 MiB. The SDK keeps its own reconnect-ID strings as bounded
  metadata outside application leases.
- Invalid UTF-8 detected by the local SSE parser is a terminal parse error.
  Its cause reaches the waiting operation even after a prior event ID;
  ordinary network errors and EOF keep the SDK's existing reconnect policy.
- `Ingress` owns each raw buffer and reserves the lossless `Value` plus JSON
  scratch before parsing. Scratch is one reusable `Vec` whose allowance is
  twice the longest escaped string or numeric token whose mantissa exceeds
  `u64` (at least 8 bytes), retained until the JSON deserializer finishes.
  Numeric losslessness checks compare borrowed canonical decimal views without
  digit copies. Raw bytes are released before conversion from a borrowed
  `&Value` into the official SDK model. That synchronous conversion reserves
  one payload-sized final model and two payload-sized temporary copies for
  upstream string-ID and subscription-metadata conversions. Temporary credit
  is returned after conversion; the local model remains in `Leased` until
  the transport returns it to the SDK. Its later SDK lifetime is not covered.
- Matched tool calls, task results, skill responses, and RPC errors give the
  SDK small stubs while the lossless result or error keeps its own lease.
  `skills/list` and `skills/get` validate via `rmcp` before clearing SDK
  copies; `CreateTaskResult`, `GetTaskResult`, and `TaskStatusNotification`
  clear `status_message` and large task payloads on the SDK copy; and
  `tasks/update` / `tasks/cancel` normalize valid `CustomResult`
  acknowledgments into `task_ack`. SSE uses the official raw `Sse` API:
  the local parser queues owned events, encodes validated stubs before handoff,
  and keeps each event charged while it remains in that queue. The SDK parses
  the returned event again. Lossless initialize/discover output, tool pages,
  names, and locally retained pagination cursors have application owners;
  these owners make no promise about SDK peer-info or schema-cache copies.
- Application-created call parameters reserve their construction and local
  wait, ending when the application's future ends. MCP stdio and HTTP bodies
  use the bounded capacity-counting JSON writer. Stdio keeps the body until
  writing finishes; HTTP uses `Bytes::from_owner`, so request-body clones
  retained by the transport keep that encoded buffer charged. CLI arguments
  use leased readers before parsing, reserve the decoded value and scratch,
  and move their owned object into the operation. The source owner follows
  CLI/daemon IPC writeback and oneshot dispatch without another argument-map
  clone. The original `--args` `String` separately reserves its actual capacity
  at CLI entry and retains that charge through output.
- The application's client service keeps the official SDK dispatch,
  cancellation, and progress behavior. Its noninteractive defaults drop each
  request or notification before its context. Unsupported server methods
  receive a fixed local error without echoing arbitrary method strings.
- Buffer leases count allocated capacity. Growth reserves the replacement
  before copying and returns the old charge after freeing its allocation.
  IPC decoding holds separate leases for the frame and decoded value; the
  value lease follows the result through CLI output. RPC errors share their
  exact `error` value and lease across diagnostic conversions and clones.
  The SDK receives a small error stub (long diagnostics use a 1 KiB UTF-8
  prefix and an ellipsis); `rpc_error` preserves the original fields and full
  message. Task diagnostics preview up to 1 KiB of each identifier or message
  at a UTF-8 boundary. Structured recovery fields keep the full task ID, error
  and input requests. Event stream warnings, termination messages and lists
  of unsupported delivery modes use the same preview limit for remote details.
  Event payloads and cursors remain unchanged.
  Text and diagnostic output write borrowed spans and stream JSON,
  avoiding full-size rendering copies. Server, tool-list, and inspect text
  also stream borrowed fields; inspect moves its selected raw tool from the
  owned pages, normalizing and truncating its short display name without
  copying the full name. Tool filtering and summary move selected payloads from
  the owned pages; lowercasing scratch space and new summary descriptions retain
  their own byte-budget leases. Events routing headers reserve their lease before
  construction and retain it through OAuth token preparation and any 401 refresh
  retry until the final HTTP send completes.
- Oversize frames and byte-budget exhaustion store a connection-scoped
  termination error, suppress HTTP SSE GET reconnects, and wake pending
  operations immediately.

### WONT FIX: SDK-owned allocation lifetimes

Exact accounting after an object crosses the official `rmcp` API would require
upstream ownership hooks. This includes SSE reparsing and queued messages,
unpolled handler tasks, request IDs retained for cancellation and response
sending, peer-info metadata, tool schemas and cache keys, pagination copies,
and call-parameter clones retained after cancellation. The SDK's subscription-ID
getter and disabled-resource-cache URI preparation also keep upstream behavior.
Application guards do not imply coverage of those allocations, and a green
application test does not establish that coverage. These items are WONT FIX in
this repository under the unmodified-upstream requirement; they require an
upstream SDK change before an exact ownership guarantee can be made.

Disconnecting a CLI client cancels its in-flight operation while keeping a
healthy server connection open for future commands. Each `ServerEntry.cancel`
stores a per-server `CallCancelSlot` with a mutex-protected map of active call
tokens (`HashMap<u64, CancellationToken>`). For `Call` and waiting `TasksGet`
operations, tokens are registered upon acquiring `ServerState` (covering connection
setup, `walk_tools`, post-dispatch response wait, and concurrent task polling).
`reset --force SERVER` cancels every active token in that slot before awaiting
`ServerState`. Its cancellation remains active while the reset waits for and
holds `ServerState`, so calls already queued ahead of the reset are cancelled
before dispatch and cannot block it again. Concurrent force resets retain independent
cancellation guards. Cancellation before dispatch returns `code: 4`,
`kind: "cancelled"`, `outcome_unknown: false`; cancellation after dispatch
sends a best-effort `notifications/cancelled` (2-second timeout) and returns
`code: 4`, `kind: "cancelled"`, `outcome_unknown: true`, after which
`reset --force` closes the connection.

When a server connection dies, including when an upstream session-bearing
Streamable HTTP server returns HTTP `404 Not Found` for an expired or evicted
`Mcp-Session-Id`, `BoundedHttp` records connection termination via
`termination.terminate`, marks the connection closed, cancels active event
streams through `mark_lost()` (`streams_cancel.cancel()`), and transitions the
server slot into `session_lost` (exit status `6`). Subsequent commands for that
server report `session_lost` until `reset SERVER` clears the slot. `reset`
marks the slot unavailable before awaiting cleanup and keeps the slot blocked
if cleanup is interrupted or fails. If the local client worker has already
exited and only the remote HTTP `DELETE` failed or timed out (2-second
deadline; `2xx`, `404`, and `405` count as clean), `reset --force SERVER`
clears that slot with a stderr warning while leaving other servers untouched.

Daemon shutdown closes listeners, cancels active calls and event streams, joins
handlers, closes every server connection (up to 8 seconds per close future,
retained across retries if interrupted), and atomically writes `state.json` via
`state.json.tmp` with `clean_stop: true` only when all local and required
remote cleanups succeed. `daemon restart` waits for the old daemon to exit
before starting a new one. After an unexpected daemon exit, commands report
lost state and require an explicit `start` or `restart`.

On Unix, each stdio child runs in its own process group. Teardown closes
`stdin`, waits briefly, sends `SIGTERM` and `SIGKILL` to the group while
keeping the leader unreaped (`WNOWAIT`) until signaling finishes so the numeric
PGID cannot be recycled, and then reaps the child. Linux and FreeBSD also arm a
parent-death signal on direct children. Process-group cleanup terminates normal
child trees; descendants that detach into a new session outlive it.

On Windows, startup clears handle inheritance on standard streams so detached
daemons never hold a caller's pipes open. Stdio children spawn suspended, join
a kill-on-close Job object after thread ownership checks, and then resume.
Daemon backgrounding detaches from any parent Job; supervisors that forbid Job
breakaway should run `daemon run` directly.

Stdio child `stderr` is piped into a bounded 16 KiB ring buffer
(`stderr_tail_bytes`, with its full capacity and fixed `ByteLease` reserved
before spawning; falls back to null if allocation or the lease is unavailable)
and drained continuously by a background task so noisy
children do not block on a full OS pipe. Only on spawn, handshake, or transport
failure (never on success), `mcpcli` waits up to 100 ms for `stderr` EOF, takes
up to the last 4 KiB on a valid UTF-8 boundary, escapes control characters with
`safe_text`, and attaches it as `Failure.data["stderr_tail"]`. `stderr_tail` is
unredacted diagnostic output returned only in failure diagnostics and is never
written to daemon log files. Closing or dropping the connection, or failing a
handshake after snapshotting `stderr_tail`, aborts the drain task so detached
grandchildren inheriting `stderr` cannot leak the task or its `ByteLease`.

## 7. MCP Events

`mcpcli events` implements client operations for the MCP `2026-07-28` Events
extension (`capabilities.extensions["io.modelcontextprotocol/events"]`,
[SEP-3415](https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx)).
Servers that do not advertise `io.modelcontextprotocol/events` fail capability
checks locally before dispatching `events/*` requests.

- `events list SERVER` paginates `events/list` up to `MAX_EVENT_PAGES = 100`
  within the active byte budget and returns `{"events":[...]}`.
- `events poll SERVER EVENT` sends one `events/poll` request with optional
  filter `arguments`, `--cursor`, `--max-age-ms`, and `--max-events`, returning
  the lossless upstream result object.
- `events stream SERVER EVENT` runs in the foreground under `--mode auto`
  (tries `events/stream` push first, falling back to `events/poll` when push is
  unsupported), `--mode push`, or `--mode poll`, with optional `--cursor` or
  `--cursor-file PATH`, `--max-age-ms`, `--heartbeat-ms` (default `30000`),
  `--once`, and `--timeout` (millisecond run budget).

On Streamable HTTP, `events/poll` and `events/stream` attach `Mcp-Name` for the
target event and map scalar filter `arguments` (`string`, `integer`, or
`boolean`) along `inputSchema` `properties` paths that declare a valid
`"x-mcp-header": "<Suffix>"` onto `Mcp-Param-<Suffix>`. Both `Mcp-Name` and
`Mcp-Param-*` pass values through verbatim when every character is printable
ASCII (`0x20..=0x7E`), neither the first nor last byte is `' '` or `'\t'`, and
the value does not begin with `=?base64?`; all other values encode as
`=?base64?<standard-base64>?=` using standard `=`-padded Base64. During HTTP
`events/list`, event definitions with invalid `x-mcp-header` schemas are
omitted with a `stderr` warning. If HTTP `events/poll` or `events/stream`
receives `-32020` (`HeaderMismatch`) while header annotations were uncached or
stale, the client refreshes `events/list` once and retries with updated headers.
On `stdio` transport, HTTP header annotations have no wire meaning: `events/list`
ignores `x-mcp-header` and retains every valid event definition.

`EventRouter` pre-registers subscription slots before writing `events/stream` on
the wire so early `notifications/events/active` frames arriving ahead of the
RPC response are buffered in order. Each notification is capped at
`MAX_EVENT_NOTIFICATION_BYTES = 4 MiB` with per-subscription queue depth
`EVENT_CHANNEL_CAPACITY = 128`. Receiving `notifications/events/terminated` or
closing the stream starts best-effort cancellation of the underlying SDK
`RequestHandle`, bounded by `CANCEL_TIMEOUT = 2s`. Explicit close and dropping the
stream release local routing and ingress tracking before waiting for cancellation;
a slow cancellation acknowledgment does not change an already delivered event or
committed cursor. The daemon bounds concurrent streams at
`MAX_EVENT_STREAMS = 32`; foreground handshakes cap at
`ACTIVE_HANDSHAKE_TIMEOUT = 30s`, poll intervals enforce
`MIN_POLL_INTERVAL_MS = 1000`, and transient stream reconnects apply exponential
backoff from `INITIAL_BACKOFF = 1s` to `MAX_BACKOFF = 60s`. An active frame
arriving at or after the handshake deadline cannot revive an expired channel.

`events stream` emits pure SEP-3415 `EventOccurrence` objects (`eventId`,
`name`, `timestamp`, `data`, and optional `cursor`) as NDJSON lines on `stdout`
or callback `stdin` from `events/poll` batches and `notifications/events/event`
push notifications. Batch or stream truncation indicators (`truncated: true` on
`events/poll` responses or `notifications/events/active` notifications) write
warnings to `stderr` and never inject synthetic `truncated` fields into
`EventOccurrence` payloads.

`--cursor-file PATH` persists opaque UTF-8 cursors up to
`MAX_CURSOR_BYTES = 64 KiB` via `CursorStore` without stripping whitespace or
line endings. Updates write to a private sibling temporary file
(`.{name}.tmp-{pid}-{seq}-{rand}`, mode `0600` on Unix or owner-only DACL on
Windows), call `sync_all`, atomically replace the target via
`replace_file_with_retry`, and sync the parent directory (unlinking the
temporary file on failure). Push events advance the cursor after stdout flush
or callback confirmation. Active and heartbeat frames can advance it directly.
The retained cursor counts against the active byte budget even without a file.
Replacement reserves its own bytes before either cursor changes.

In poll mode, `events stream` requires an `events` array. A missing, null or
non-array collection exits with `mcp_protocol` (4) before delivery or cursor
mutation. A batch commits its response cursor after all occurrences succeed.
An empty array qualifies immediately. If `--once` stops inside a batch,
the cursor stays at the prior checkpoint. A restart can deliver duplicates.
The standalone `events poll` command returns the original response.

When `-- <CMD>...` is supplied, `CallbackExecutor` runs the callback with
per-event deadline `--exec-timeout` in milliseconds (default
`DEFAULT_EXEC_TIMEOUT = 30s`), teardown grace `GRACEFUL_SHUTDOWN_TIMEOUT = 2s`,
and a `MAX_STDERR_BYTES = 64 KiB` rolling `stderr` capture buffer:

- `--exec-mode oneshot` (default) spawns `<CMD>...` per event inside its own
  Unix process group or Windows kill-on-close Job object, writes one NDJSON
  `EventOccurrence` line to `stdin`, closes `stdin`, and requires exit status
  `0` before committing the cursor. Timeouts or I/O errors terminate and reap
  the full process tree.
- `--exec-mode stream` keeps a persistent worker process across events, writing
  one NDJSON line to `stdin` concurrently with reading one bounded
  (`MAX_ACK_LINE_BYTES = 64 KiB`) JSON acknowledgment line from `stdout`.
  `{"ok":true}` waits for the pending `stdin` write and flush before committing
  the event cursor. An acknowledgment still takes precedence over a broken pipe
  from a callback that has already exited. `{"ok":false,"error":"..."}`, invalid
  JSON, premature `stdout` EOF, or a read error cancels an unfinished `stdin`
  write. These outcomes and timeouts shut down and reap the worker tree before
  surfacing the failure.

## 8. OAuth 2.1 authentication

`mcpcli auth` provides a non-GUI, Unix-style OAuth 2.1 client workflow for
Streamable HTTP MCP servers:

- `mcpcli auth login SERVER [--grant authorization-code|client-credentials] [--scope SCOPE]... [--client-id ID] [--client-secret-stdin] [--client-metadata-url URL] [--token-endpoint URL] [--client-name NAME] [--callback-port PORT] [--callback-path PATH] [--no-browser]`
- `mcpcli auth status [SERVER]`
- `mcpcli auth logout SERVER`

HTTP servers may also declare a per-server `oauth` block in `mcpcli.json`
(`grant_type`, `client_id`, `client_secret`, `client_name`,
`client_metadata_url`, `token_endpoint`, `callback_port`, `callback_path`,
`scopes`, `auth_server_metadata_url`, and `account`). CLI flags on `auth login`
override the server's `oauth` fields for that invocation, and `--scope` merges
and deduplicates onto configured `oauth.scopes`. `--client-id`,
`--client-metadata-url`, and `--client-name` are mutually exclusive in `clap`.
Passing `--client-name` when `oauth.client_id` or `oauth.client_metadata_url`
is set fails validation (exit `2`, `kind: "arguments"`). Passing `--client-id`
or `--client-metadata-url` overrides the other configured identity, clearing
`oauth.client_secret` whenever the effective client ID changes so a secret for
one client is never sent under another client ID. Mode-specific flags are
rejected with exit `2`: `authorization_code` rejects `--token-endpoint` and
`--client-secret-stdin`, while `client_credentials` rejects `--no-browser`,
`--callback-port`, `--callback-path`, `--client-name`, and
`--client-metadata-url`.

When `oauth.auth_server_metadata_url` is omitted (and no direct
`token_endpoint` is active in `client_credentials` mode), `auth login`
discovers Protected Resource Metadata ([RFC 9728](https://datatracker.ietf.org/doc/html/rfc9728))
from the server's `WWW-Authenticate` `resource_metadata` parameter or
well-known endpoint, verifies canonical resource binding, and fetches
Authorization Server Metadata ([RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414)).
When `oauth.auth_server_metadata_url` is set, `auth login` skips RFC 9728
discovery, fetches AS metadata directly from that URL (with HTTPS and DNS SSRF
checks), and uses the server's canonical resource URL as the RFC 8707
`resource` parameter. `AuthorizationServerMetadata.authorization_endpoint` is
optional to support M2M-only authorization servers: `authorization_endpoint`
and `code_challenge_methods_supported` containing `"S256"` are required only
for `authorization_code`, while `client_credentials` validates `token_endpoint`
(and optional `revocation_endpoint`). The returned metadata document must carry
a non-empty `issuer` passing OAuth endpoint validation and matching the
metadata URL under RFC 8414 Section 3.3 and OIDC 1.0 origin and path ownership
rules: same scheme, host, and port, and metadata path matching
`/.well-known/oauth-authorization-server<issuer_path>`,
`/.well-known/openid-configuration<issuer_path>`, or
`<issuer_path>/.well-known/openid-configuration` (with trailing slash
normalization on `<issuer_path>`).

In `authorization_code` mode, `auth login` binds a literal `127.0.0.1:<port>`
loopback HTTP callback listener (`http://127.0.0.1:<port><callback_path>`,
ephemeral port `0` and `"/callback"` by default, per RFC 8252 Section 8.3 to
avoid IPv4/IPv6 `localhost` mismatch) before client resolution. The listener
compares callback paths after URL normalization, including ordinary dot
segments; registration, authorization, and token exchange retain the same
original `redirect_uri`. Client identity resolves in three steps:

1. Pre-registered client (`--client-id` or `oauth.client_id`).
2. Client ID Metadata Document (CIMD, via `--client-metadata-url` or
   `oauth.client_metadata_url`): raw path validation rejects leading/trailing
   whitespace, control characters, `\`, root-only paths, and `.` or `..`
   segments (including percent-encoded variants) before URL normalization. If
   the AS metadata advertises `client_id_metadata_document_supported: true`,
   `mcpcli` uses that URL as `client_id` with
   `token_endpoint_auth_method = "none"` and skips DCR; otherwise it fails
   closed with exit `4` (`kind: "mcp_protocol"`).
3. Dynamic Client Registration ([RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591))
   when neither `client_id` nor `client_metadata_url` is set, registering a
   public native CLI client (`client_name` defaulting to `"mcpcli"`,
   `token_endpoint_auth_method = "none"`,
   `grant_types = ["authorization_code", "refresh_token"]`,
   `response_types = ["code"]`) bound to that invocation's loopback
   `redirect_uri`.

In M2M `client_credentials` mode (`io.modelcontextprotocol/oauth-client-credentials`,
advertised on `2026-07-28` connections and stripped on `<= 2025-11-25`
handshakes), `auth login` requires both `client_id` and a secret supplied via
`oauth.client_secret` or `--client-secret-stdin` (single line up to 16 KiB;
there is no plaintext `--client-secret` argv flag). Passing `--token-endpoint`
or configuring `oauth.token_endpoint` skips RFC 9728/8414 discovery (with CLI
`--token-endpoint` overriding `oauth.auth_server_metadata_url`), defaults
client authentication to `client_secret_basic`, and stores the canonical origin
(`scheme://host[:port]`) of `token_endpoint` in `StoredCredential.issuer`.
`StoredCredential` records `grant_type: Option<String>` (omitted for
`authorization_code`, `"client_credentials"` for M2M), keeping
`credentials.json` at version `1`. `client_secret` is never persisted to disk.

When `oauth.client_secret` is configured with `client_id`, `auth login` acts as
a confidential client. Configured client IDs retain their exact expanded value
through login, refresh, and revocation; CLI `--client-id` retains its existing
surrounding-whitespace trimming. It checks `token_endpoint_auth_methods_supported` in AS
metadata, selecting `"client_secret_basic"` if supported or absent, else
`"client_secret_post"` if supported, and failing with `mcp_protocol` otherwise.
The chosen `token_endpoint_auth_method` (`"none"`, `"client_secret_basic"`, or
`"client_secret_post"`) is saved on `StoredCredential`; `client_secret` itself
is never persisted to `credentials.json`.

Authorization requests always use Authorization Code with PKCE `S256`
([RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)), a cryptographic `state` parameter, and
the `resource` URI from the verified metadata ([RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)).
Credential keys preserve non-root path slashes and query components: `/mcp`,
`/mcp/`, and `/mcp?tenant=a` remain distinct resources. Protected Resource
Metadata discovery inserts the well-known path while preserving the resource query.
`credentials.json` stays at version `1`: when `oauth.account` is omitted, the
storage key is the bare canonical resource URL; when `oauth.account` is set,
the key is `<canonical_resource_url>#account=<account>` (server URLs forbid `#`
fragments, so `#account=` keys cannot collide with bare resource URLs).
Per-resource locks hash the storage key to isolate login, refresh, and logout
per account while keeping `StoredCredential.resource` as the bare canonical URL
for RFC 8707. `auth status` includes `account` when present.

For non-loopback MCP servers, all OAuth metadata, registration, authorization,
token, and revocation endpoints must use `https://` and must not address or
resolve in DNS to loopback, private, link-local, or cloud metadata ranges.
Literal `http://` loopback OAuth endpoints are allowed only when the configured
MCP server URL itself targets loopback (`127.0.0.0/8`, `::1`,
`::ffff:127.0.0.0/104`, or `localhost`).

`auth login` prints the authorization URL to `stderr`, opens the default
browser unless `--no-browser` is passed, and exchanges the authorization code
after constant-time `state` (and optional `iss`) verification. With
`--no-browser`, `auth login` skips browser launch while accepting either the
loopback callback or a pasted redirect URL or authorization code on `stdin` for
SSH and headless sessions. The login deadline covers discovery, response bodies,
the callback, token exchange, and waiting to persist the credential.

Acquired tokens, refresh tokens, expiration timestamps, granted scopes, and
client metadata are stored in a private `credentials.json` file (`0600` on
Unix, owner-only DACL on Windows, updated under a lock via atomic
temporary-file rename). Credential path resolution checks `MCPCLI_CREDENTIALS`
first, then `<MCPCLI_RUNTIME_DIR>/credentials.json` when `MCPCLI_RUNTIME_DIR`
is set; otherwise Unix resolves `$XDG_STATE_HOME/mcpcli/credentials.json` (when
`XDG_STATE_HOME` is an absolute path), `$HOME/.local/state/mcpcli/credentials.json`
(when `HOME` is an absolute path), or `<runtime>/credentials.json`, and Windows
resolves `%LOCALAPPDATA%\mcpcli\state\credentials.json`. Writing to an unusable
selected state path fails without choosing another location. Explicit
`Authorization` headers configured in `mcpcli.json` take precedence over stored
OAuth credentials. Because `credentials.json` is separate from `mcpcli.json`
and excluded from the daemon configuration `digest`, logging in, rotating
tokens, or logging out takes effect immediately on live daemons without
restarting other server sessions.

When a stored access token is within 30 seconds of expiry (`expires_at <= now + 30s`)
or an upstream HTTP server returns any `401 Unauthorized`, `BoundedHttp` renews
the token once under the per-storage-key file lock shared by daemon and oneshot
processes. `HttpAuthManager` retains the configured `oauth_policy`;
`StoredCredential::allows_session` checks the canonical resource, valid
endpoints, and stored `oauth_policy_digest` against that policy. Credentials
without a digest use the explicit policy checks.

- For `authorization_code` credentials with a `refresh_token`, it runs
  `grant_type=refresh_token` with the stored `token_endpoint_auth_method`
  (defaulting to `"none"` when absent). Confidential clients resolve the runtime
  `oauth.client_secret` through `resolvable_client_secret`, which requires the
  configured client ID and applicable grant, token endpoint, and metadata issuer
  bindings to match the stored credential.
- For `client_credentials` credentials, automatic renewal requires the stored
  M2M grant, an allowed session, and the same `resolvable_client_secret` policy
  checks. It re-executes `grant_type=client_credentials`, re-sends the stored
  granted `cred.scopes` when non-empty, and preserves the M2M grant on writeback.
  A matching policy digest allows those granted scopes to differ from configured
  scopes after authorization-server narrowing or CLI `--scope` additions.
  Records without a digest retain the configured-scope fallback check.
  A client ID mismatch or absent runtime secret (for example, after a
  `--client-secret-stdin` login) prevents automatic renewal and requires login
  again when the access token expires.

Login commits and logout use the same lock, so a completed renewal cannot
overwrite a later login or restore a logged-out credential. The complete
renewal exchange, including its response body, has a 15-second deadline. If the
token endpoint returns `invalid_client` or `unauthorized_client`, `mcpcli` clears
`refresh_token` on disk and sets `entry.expires_at = Some(0)` under the credential
lock. Refresh-token renewal also does this for `invalid_grant`. It invalidates only the
matching stored credential: M2M renewal matches the previous access token and
client ID; refresh-token renewal matches the previous refresh token. This
preserves a concurrent `auth login` and withholds invalidated tokens from
upstream requests. `auth status` includes `grantType` and
uses the same session, policy, scope, and runtime-secret checks when deciding
whether expired `client_credentials` credentials remain authenticated through
automatic renewal; the configured server must also be enabled.

The logout deadline covers lock acquisition and local credential deletion.
After deletion, remote RFC 7009 revocation is best effort using the remaining
budget and authenticates with runtime `oauth.client_secret` and stored
`token_endpoint_auth_method` when applicable. For `enabled: false` servers,
`auth logout` deletes the local credential and skips confidential-client remote
revocation so unexpanded `${VAR}` templates are never sent.

When an HTTP server returns `401 Unauthorized` or `403 Forbidden` that cannot
be satisfied automatically, `BoundedHttp` parses RFC 6750 and RFC 9728
`WWW-Authenticate: Bearer` parameters (`error`, `error_description`, `scope`,
`resource_metadata`) and returns structured diagnostics (`kind: "auth_required"`
on `401` and `kind: "insufficient_scope"` on `403`) naming any required scopes
and `mcpcli auth login <SERVER>` without echoing bearer secrets.

## 9. Input validation, media cache, and exit statuses

Tool and event arguments must be a single JSON object with at most 64 nesting
levels and unique keys at every level. Raw JSON input is limited to 1 MiB
while reading. The compact JSON encoding of the parsed object must also fit
within 1 MiB for raw JSON and positional arguments, in both daemon and
`--oneshot` modes. Integer tokens must fit `i64` or `u64`, and other numbers
must preserve their exact decimal value when round-tripped through
`serde_json` (`float_roundtrip`).

Default `stdout` is lossless, terminal-safe text for all commands except
`events stream`, which always emits unmodified SEP-3415 `EventOccurrence`
NDJSON (`--json` is a no-op on `events stream` `stdout`). Output format never
switches on `isatty(stdout)`. Global `--json` writes command results as strict
JSON on `stdout` and operational error diagnostics as `{"error": ...}` on
`stderr` (`--text` is removed). Non-error warnings and authentication prompts
on `stderr` remain text. Help, version, argument-parser diagnostics, and
failures while initializing standard handles or the async runtime also retain
their text format. Command handlers attach a typed `RenderKind` to `Output` in
`src/cli/output.rs`, and `src/cli/finish.rs` delegates rendering to
`Output::write_stdout`. All text output passes through
`discovery::write_safe_text`, `discovery::write_single_line`,
`discovery::write_text_json`, or `discovery::write_compact_text_json` to
neutralize ASCII/C1 control sequences and Unicode bidi overrides.

Under `--json`, `server SERVER` outputs the raw
`{"source":"initialize"|"server/discover","protocolVersion":...,"result":{...}}`
payload from the initial handshake without re-running negotiation on later
calls. In default text mode, `server SERVER` validates that `result` is an
object, resolves `serverInfo` from `result.serverInfo` (falling back to
`result._meta["io.modelcontextprotocol/serverInfo"]`) and `protocolVersion`
from top-level or `result.protocolVersion`, prints
`<name>[ <version>][ (protocol <protocolVersion>)]`, sorted top-level
`Capabilities:` keys when non-empty, and `Instructions:` when present.
Upstream server instructions remain distinct from the local `AGENTS.md` file.
Server descriptions, instructions, and tool or event metadata are untrusted
data and never authorize tool execution or data disclosure.

Under `--json`, `tools SERVER` outputs `{"pages":[...]}` with raw cursors and
metadata intact (or flattened `{"tools":[...]}` when `--filter` or `--summary`
is passed), `inspect SERVER TOOL` outputs the matching raw tool object, and
`call` projects directly from the ingress-verified raw `serde_json::Value` so
unknown fields and explicit `null` members survive intact. In default text
mode, `inspect SERVER TOOL` prints `<name>`, optional non-empty `<description>`,
a lossless compact `Parameters:` list when `inputSchema` satisfies the strict
object-schema predicate (falling back to `Input schema:` + compact JSON on
combinators, `$defs`, `$ref`, non-boolean `additionalProperties`, unknown
keywords, or any property key that is empty, ends with `*`, or contains `:`,
Unicode whitespace, or terminal hazards, and falling back per property to
`- <name>[*]: <compact JSON>` when extra constraints or multiline descriptions
are present), optional `Output schema:` + compact JSON, and optional
`Metadata:` + compact JSON for remaining top-level fields. Administrative
commands `daemon` and `reset` render compact terminal-safe text in default mode
via stateless formatters in `src/discovery.rs` (falling back to
`write_text_json` on malformed payloads): `daemon status|start|restart` prints
`daemon stopped[ (session <session>)]` or `daemon running (<pid/session/version>)`
followed by sorted `servers:` entries (`- <name>: <state>[ (calls=<n>)]`, or
`servers: (none)`); `daemon stop` and clean `daemon run` exit print
`daemon stopped` or `daemon not running`; `daemon reload` prints
`daemon reloaded` (or `daemon unchanged (config already up to date)` when
`reloaded: false`) followed by non-empty `added`/`modified`/`disabled`/`removed`/`unchanged`
lists; and `reset` prints `reset <server>[ (state: <state>)]`. `events list`
and `events poll` remain `RenderKind::JsonFallback`, and `--json` output is
unchanged across all commands. Upstream JSON-RPC errors are preserved in `rpc_error`
(omitted on locally generated errors).

By default, `call` removes Base64 `data` and `blob` strings in place from
`image`, `audio`, and binary `resource` blocks in `result.content` (preserving
text resources that carry a string `text` field alongside `"blob": null`),
decodes them into a private media directory using random hex stems and a fixed
21-MIME extension allowlist (`.mp4`, `.webm`, `.mov`, `.3gp`, `.avi`, `.m4a`,
`.wav`, `.mp3`, `.ogg`, `.flac`, `.aac`, `.aiff`, `.pdf`, `.png`, `.jpg`,
`.gif`, `.webp`, `.bmp`, `.tiff`, `.heic`, `.heif`, or `.bin` for other MIME
types, ignoring upstream URIs), and returns `{result, savedMedia}`. `resources read`
applies the same atomic caching across all `contents[]` string `"blob"` entries
via `MediaStore::extract_resource_contents` under one `prepare_cache_locked`,
one `InflightBatch`, and one `save_index` (rolling back all temporary files on
any decode or capacity error). All other upstream fields, including a remote
`result.savedMedia`, remain untouched. The local top-level `savedMedia` array
(empty when nothing was saved) contains entries (`contentIndex`, `kind`,
`savedPath`, `mimeType`, `bytes`). `--inline-media` skips extraction and
wrapping. With `--json`, it prints the verified MCP result with Base64 strings
and all remote fields untouched. Local records
reserve their path, MIME, kind, and field-name payload before construction and
retain that charge with the result. Path construction and the rollback list
reserve their overlapping allocations separately. MIME matching borrows its
source string.

Media directory resolution uses `<MCPCLI_RUNTIME_DIR>/media` when
`MCPCLI_RUNTIME_DIR` is set; otherwise Unix tries `$XDG_CACHE_HOME/mcpcli/media`,
`$HOME/.cache/mcpcli/media`, and `<runtime>/media`, and Windows uses
`%LOCALAPPDATA%\mcpcli\media` (`0700` or owner-only DACL, independent of Unix
socket path length limits). A canonical cache directory that cannot be
represented as UTF-8 fails with a local cache error before any media file is
published; paths in JSON are never lossy. Both the daemon and `--oneshot`
acquire `<media_dir>/.lock` to serialize garbage collection, the 2 GiB cache
cap, `.tmp-<pid>-<seq>-<rand>` writes (`flush` without `sync_all`), atomic
renames, and `.inflight-<id>.lock` batch leases. Garbage collection skips
active in-flight batches and files within 60 seconds of publication. Completing
local IPC or `--oneshot` stdout writeback records its completion timestamp in
the batch's existing lock file, without acquiring the directory lock. The file
records `writing` before output starts, then a completed timestamp or an
aborted write. GC imports completed timestamps before applying the 60-second
retention window. Ordinary decode or capacity errors roll back that call's
files; explicitly aborted writes do not refresh retention, and crashes before
writeback starts remain recoverable on the next GC pass.

After GC acquires an inactive batch's OS lock, a remaining `writing` or
unreadable record gets one conservative 60-second protection window. GC
persists that new timestamp before retiring the batch, so later collections can
recover its space without blocking other calls. An aborted write keeps its
original publication time. Because cache files survive reboots while the
monotonic clock restarts, GC normalizes future publication and completion
timestamps to the current time once; that preserves a full protection window
without retaining files indefinitely. Oneshot reports completion errors to
stderr and exits nonzero. If daemon completion fails after the IPC response has
been flushed, the daemon reports that local commit failure on its stderr
without emitting a second response frame. Only a missing index starts an empty
cache index. Other index read errors stop GC, and both index reads and atomic
writes use the same 4 MiB limit.

In default text mode, `call` and completed `tasks get` share one lossless inner
renderer (after `tasks get` prints `task <taskId> [<status>]` and any
`statusMessage`). It emits `text` blocks, inline text `resource` blocks
(`type: "resource"` carrying `resource.text`), `resource_link` lines
(`type: "resource_link"` with URI and optional metadata), and
`Saved <kind> [<mimeType>] (<bytes> B): <path>` lines for saved binary media
(including completed `tasks get` responses via `extract_task_result_media`,
which extracts `result.content` media in place without double-wrapping
`"result"`). Under `--inline-media`, non-text binary blocks (`image`, `audio`,
and blob `resource` items across `call`, `tasks get`, `resources read`, and
`skills read --server`) emit
`[inline <type> <mime> (<N> base64 chars); pass --json for raw payload]`
directly on `stdout` instead of dropping them. Unknown content block types or
`resource` blocks lacking both `text` and `blob` emit compact terminal-safe
JSON inline via `write_compact_text_json`. `structuredContent` renders via
`write_text_json` under `Structured content:` whenever present and non-null
(and as `Structured content:\nnull` when explicitly `null` with no other
content), except when `content` emits a single non-empty `text` block of at
most 1 MiB whose strict lossless JSON parse (`mcpcli::json::parse`, rejecting
duplicate keys, depth > 64, trailing data, and numeric precision loss) equals
`structuredContent`. In that duplicate case (common in FastMCP and SDK servers
that mirror `structuredContent` in a text block for compatibility), default
text mode prints only the text block and suppresses the redundant
`Structured content:` section; `--json` continues to output both `content` and
`structuredContent` verbatim. Text output normalizes `CRLF` to `LF`, escapes
bare `CR`, C0/C1
controls, and bidi overrides, and emits nothing for empty text blocks. If
`--oneshot` cleanup fails or is interrupted after a tool result arrives, the
result is still written to stdout before reporting the cleanup failure on
stderr.

Completed `tasks get` preserves generic result objects, including untyped or
mixed content arrays, as JSON. Recognized content-block results (`text`,
`image`, `audio`, `resource`, `resource_link`) use the shared renderer only
when every block satisfies a strict allowed-key and non-empty/non-null
whitelist (no extra keys on the block or nested `resource`, non-empty `text` on
`text` blocks, non-empty `uri`, `name`, and `mimeType` when present, and no
explicit `data: null` or `blob: null`); otherwise `tasks get` falls back to the lossless generic JSON
path (`InlineTaskJson` under `--inline-media`, or full JSON plus `Saved media:`
when local media was extracted). Recognized results retain any top-level result
fields not displayed by the shared renderer under `Result fields:`. An explicit
`structuredContent: null` appears there when another block has already produced
output; `structuredContent` suppressed as a duplicate of a single `text` block
still counts as rendered and is excluded from `Result fields:`. Generic results
include nonempty local `savedMedia` records under `Saved media:`, preserving
their content indexes and file paths. With
`--inline-media`, `InlineTaskJson` retains the full object and array structure
while replacing direct content media `data` and `blob` strings with the same
placeholders used for recognized content blocks.

| Exit | Meaning |
| --- | --- |
| 0 | Command succeeded |
| 1 | Local runtime, media cache, output, or cleanup failure |
| 2 | CLI usage, configuration, argument/path/task-ID validation, schema mismatch, unknown server or local skill, ambiguous remote skill, or `inspect` cannot find the tool |
| 3 | MCP `CallToolResult` returned `isError: true` |
| 4 | MCP protocol/transport/authentication, `call` cannot find the tool, remote skill not found, skill integrity, task failure/input_required/cancellation, or daemon communication failure |
| 5 | Operation or transfer deadline exceeded |
| 6 | Daemon protocol/binary/config mismatch or lost session requiring recovery |
| 130 | Interrupted by `SIGINT` or `Ctrl-C` |
| 143 | Interrupted by `SIGTERM` or `Ctrl-Break` |

`src/cli.rs` captures `json_output` and `DiagnosticContext` (`server`, `tool`,
`is_call`) before moving `Cli` into `retain_cli_input` so early argument and
memory errors honor the active output mode. Under `--json`, operational errors
emit `{"error":{"code":...,"kind":...,"message":...}}` on `stderr` (with
`outcome_unknown: true` when dispatch already occurred). In default text mode,
`stderr` prints `error[<kind>]: <message>` (appending `(code=<code>)`,
`(outcome_unknown=true)`, and `(taskId=<id>)` when present), followed by
`stderr_tail:` and `input_requests:` blocks when present and a targeted
single-line `hint:` for `unknown_server`
(`hint: run 'mcpcli catalog' to list configured servers`), `unknown_tool`,
`schema_mismatch`, and `call`-scoped `mcp_protocol` `-32602` errors; all
interpolated fields pass through `discovery::write_single_line`. Check
`outcome_unknown` alongside the exit status before retrying a failed command.

## 10. Global AGENTS.md and Agent Skills

Offline commands apply progressive disclosure to configured global `AGENTS.md`
files without requiring YAML frontmatter:

- `mcpcli --help` / `-h` (and subcommand help) prints Clap CLI usage only,
  without loading configuration or reading `AGENTS.md`.
- `mcpcli agents` returns the full UTF-8 contents of the configured `AGENTS.md`
  file offline (terminal-escaped via `write_safe_text` in text mode or raw UTF-8
  `{"agents":{"path":...,"content":...}}` under `--json`, and empty stdout or
  `{"agents":null}` when unconfigured).
- `mcpcli catalog` loads and validates `agents` before skill discovery
  and emits a bounded single-line summary:
  leading UTF-8 BOM is stripped for preview extraction, Unicode whitespace is
  folded to single ASCII spaces, and content is capped at 240 Unicode scalar
  values (`MAX_BRIEF_CHARS`, appending `…` when truncated). In text mode, a
  non-empty preview emits the 3-column TSV entry
  `agents <safe_path>\t<preview>\trun 'mcpcli agents' to read full global AGENTS.md if you have not read it yet`
  (an empty preview emits `agents <safe_path>` without the hint),
  passing `<safe_path>` through `safe_path_slot` and final output through
  `write_safe_text`. Under `--json`, `catalog` emits
  `{"agents":{"path":...,"preview":...,"truncated":...}|null,"servers":...,"skills":...,"warnings":...}`
  with raw UTF-8 `preview`.
- `mcpcli search <query>` matches only configured servers (`name`,
  `description`) and local skills (`name`, `description`) offline without
  reading `AGENTS.md`, emitting `{"servers":...,"skills":...,"warnings":...}`
  under `--json`.
- `mcpcli config validate` validates the configured `AGENTS.md` file offline
  without printing its contents.

`mcpcli` never walks working directories or parent repositories for
project-scoped `AGENTS.md` files. Reads pin and canonicalize the parent
directory and open the leaf file without following symlinks, reparse points,
special files, or Windows alternate data streams, while reflecting normal file
edits on the next invocation.

Each `skills` root mounts either a single skill directory containing `SKILL.md`
or a parent directory whose immediate subdirectories contain `SKILL.md`. YAML
frontmatter is parsed with `serde-saphyr` (supporting multiline scalars, BOM,
and `CRLF`) and checked for directory-name agreement and standard field types
while preserving extension fields. Duplicate skill names across distinct roots
fail discovery; repeated paths to the same directory deduplicate with a
warning, invalid individual manifests are skipped with a warning, and missing
configured roots fail. No command executes skill scripts, follows external
links, or treats `allowed-tools` as authorization.

Skill file reads traverse intermediate directories handle-by-handle: Unix uses
`openat` with `O_PATH` (Linux) or `O_SEARCH` (macOS and FreeBSD) plus
`O_NOFOLLOW | O_DIRECTORY` so traversal works beneath `0711` ancestors, reading
leaves with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and `fdopendir`; Windows uses
relative `NtCreateFile` opens from a pinned root handle with reparse points
blocked and `GetFileInformationByHandleEx` directory enumeration. Symlinks,
reparse points, traversal segments, alternate data streams, special files, deep
trees, and non-UTF-8 or binary files are rejected.

`skills builtin` prints the embedded `mcpcli` agent skill guide (synced to
`CARGO_PKG_VERSION`) offline before loading `mcpcli.json`. Remote skills
(`skills list|show|files|read --server <SERVER>`) require `2026-07-28`,
`resources`, and `io.modelcontextprotocol/skills` (plus `directoryRead` for
`--dir`), stay isolated per `(server, uri)` from local skills, enforce clean
relative paths under `<skill_root>/` (rejecting `%`, `..`, `\`, `?`, `#`, and
control characters), verify byte length and `sha256:` digests on static
manifests, reject UTF-8 BOM on remote `SKILL.md` while comparing YAML
frontmatter with mathematical numeric equality, support one `skills/get`
refresh when a `skills/list` entry goes stale, and save binary resources via
`MediaStore` unless `--inline-media` is passed.

| Limit | Value |
| --- | --- |
| CLI arguments / configuration / schema file | 1 MiB each |
| Parsed arguments / schema payload encoded as compact JSON | 1 MiB each, excluding internal IPC metadata |
| Argument and schema container nesting | 64 |
| Process active byte budget | 1 GiB |
| IPC protocol / frame limits | Version 7; 4 MiB request / 512 MiB response or stream frame |
| IPC request read / frame transfer idle | 5 s / 60 s |
| `call` / `tasks get --wait` `--max-timeout` | 1 to 86,400 s (optional; `+3s` daemon / `+5s` client / `+11s` oneshot grace) |
| Concurrent daemon task waiters / event streams | 24 (`MAX_TASK_WAITERS`) / 32 (`MAX_EVENT_STREAMS`) |
| Cross-server `grep` concurrency / limit | 4 (`MAX_GREP_CONCURRENCY`) / 1..=1,000 (default 50) |
| Tool catalog cache TTL | 60 s in-memory per connection (skipped if `budget.used() > limit / 2`) |
| Event notification / queue depth | 4 MiB / 128 notifications per subscription |
| Event catalog pages | 100 (`MAX_EVENT_PAGES`) |
| Cursor file / stream ack / callback stderr | 64 KiB each |
| MCP stdio message / HTTP JSON / SSE | 512 MiB; 32 MiB per frame for `resources/{read,list,templates/list,directory/read}`, `skills/list`, and `tools/list` |
| MCP stdio `stderr` ring buffer / diagnostic tail | 16 KiB / 4 KiB |
| SSE event ID | 8 KiB of UTF-8 bytes |
| Media cache | 2 GiB total, 60 s retention after writeback |
| Tool catalog / resource listing catalog | 256 pages, 10,000 items, 16 MiB (8 KiB max resource URI) |
| Remote skills catalog / resource | 64 pages, 1,024 skills, 16 MiB catalog / 16 MiB resource |
| Global `AGENTS.md` | 1 MiB |
| `catalog` `AGENTS.md` preview | 240 Unicode scalar values |
| Local skill manifest / resource | 1 MiB |
| YAML frontmatter | 64 KiB, with node, depth, and alias budgets |
| Local skills / scanned entries | 1,024 / 4,096 |
| Resource directory depth | 16 |

## 11. Verification

`ci.yml` runs Rust unit, protocol, and multimodal tests, Python unit tests,
and the release CLI E2E suite across Ubuntu 24.04, Alpine 3.23 (x86-64 and
ARM64), FreeBSD 15.1 (x86-64), macOS 15 (Apple silicon), Windows Server 2022
(x86-64), and Windows 11 (ARM64). Native jobs also run Clippy (`-D warnings`);
the Ubuntu job checks formatting. The macOS lane compile-checks the Intel
target. Android lanes check ARM64 and ARMv7 builds and run tests on an
x86-64 API 35 emulator.
Container and FreeBSD lanes enforce the root `0711` traversal test. Windows
lanes run native DACL, reparse-point, and ownership checks and launch daemon
tests via Task Scheduler outside the runner's Job object. Cleanup tests fail
if process inspection errors occur. A separate job runs real `fastexec`,
Playwright MCP, and Chromium over stdio and Streamable HTTP.

The Linux, FreeBSD, macOS and Windows test jobs run `tests/unprivileged.rs`
as an ephemeral standard account via `scripts/ci/run-unix-unprivileged.sh` (using `su-exec` on Alpine)
or `scripts/ci/run-windows-unprivileged.ps1`. Default `run-tests.py` runs
exclude `unprivileged` so the target runs only inside its launcher, keeping
the ignored-test gate intact. The Android emulator runs its own runtime suite
without creating a second user.

Tier 3 compatibility is verified by three additional jobs wired into `gate`:

- `legacy-linux`: builds `x86_64-unknown-linux-musl`, runs `test-tier3-ci.py`,
  runs targeted platform tests and binary smoke in Alpine under
  `scripts/ci/seccomp-linux-3.10.json`, then runs the prebuilt Rust suite and
  unprivileged contract inside a CentOS 7.9 KVM guest (kernel `3.10`, XFS,
  SELinux Enforcing, glibc `2.17`). `cli_e2e.py` and `unittest discover` are
  skipped on CentOS 7 because its stock Python is `3.6.8`.
- `legacy-windows`: builds with `--features legacy-windows` and pinned
  YY-Thunks `v1.2.3`, links `src/platform/win7_ole32_thunk.rs` into each MSVC
  binary and test crate, and runs `scripts/ci/check-win7-imports.py` against
  the release binary, debug binary, and every prebuilt test executable. Fork
  PRs run the legacy suite on `windows-2022`.
- `legacy-windows-win7`: pulls `win7-sp1-ci.qcow2` via HuggingFace OIDC,
  verifies its SHA-256, bundles the pinned Python `3.7.9` embeddable
  distribution for Windows 7 SP1 without KB2533623, and runs the prebuilt legacy suite plus
  `run-windows-unprivileged.ps1` inside Windows 7 SP1 x64 KVM.

On `legacy-windows`, `open_relative` drops `OBJ_DONT_REPARSE` on
`STATUS_INVALID_PARAMETER` while keeping `FILE_OPEN_REPARSE_POINT` and the
post-open `FILE_ATTRIBUTE_REPARSE_POINT` check; `windows_job::spawn_in_job`
falls back to `ToolHelpFallback` with pinned ancestry verification when
nested Jobs are denied (grandchildren whose parent already exited cannot be
guaranteed killed); and `spawn_daemon` retries without
`CREATE_BREAKAWAY_FROM_JOB` on `ERROR_ACCESS_DENIED`, warning on stderr if
`IsProcessInJob` confirms the child remained in the parent Job.

CA discovery differs by OS: Linux honors `SSL_CERT_FILE` and checks the
system CA bundle (such as `/etc/pki/tls/certs/ca-bundle.crt` on CentOS 7),
while Windows uses CryptoAPI root stores (`rustls-platform-verifier`) and does
not honor `SSL_CERT_FILE`.

`release.yml` runs for `v*` tags and manual dispatches. Tagged releases must
match `Cargo.toml` and refer to a commit on `main`. It builds seven archives
with `LICENSE` and `NOTICE`, smoke-tests the extracted Linux binaries on
Alpine and the macOS and Windows binaries on their runners, and cross-builds
the FreeBSD archive. A tag run verifies the complete archive set, writes
`SHA256SUMS`, and publishes the GitHub Release directly; manual dispatch
retains the build artifacts without publishing. See [RELEASING.md](../RELEASING.md)
for the version, commit, and tag sequence.

## 12. References

- [MCP 2026-07-28 transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)
- [MCP 2025-11-25 HTTP lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [MCP Events extension (SEP-3415)](https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx)
- [MCP authorization specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
- [RFC 9728 OAuth 2.0 Protected Resource Metadata](https://datatracker.ietf.org/doc/html/rfc9728)
- [RFC 8414 OAuth 2.0 Authorization Server Metadata](https://datatracker.ietf.org/doc/html/rfc8414)
- [RFC 7591 OAuth 2.0 Dynamic Client Registration](https://datatracker.ietf.org/doc/html/rfc7591)
- [RFC 7636 Proof Key for Code Exchange (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)
- [RFC 8707 Resource Indicators for OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc8707)
- [Official Rust MCP SDK](https://github.com/modelcontextprotocol/rust-sdk)
- [Agent Skills specification](https://agentskills.io/specification)
- [Microsoft Playwright MCP](https://github.com/microsoft/playwright-mcp)
- [fastexec daemon reference](https://github.com/ImoutoHeaven/fastexec-mcp/tree/a9b2985fd21143dc68abd0c04d795deeed91a8e4)
