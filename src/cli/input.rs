use super::args::{Cli, Command, EventsCommand, TasksCommand, usage};
use anyhow::{Context, Result};
use mcpcli::{
    budget::{ByteBudget, ByteLease, Leased},
    ipc::{self, Failure},
    json as input,
    schema::{ExpectedSchema, MAX_SCHEMA_BYTES, MAX_SCHEMA_DEPTH, SchemaMode},
};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

fn argument_memory_failure() -> anyhow::Error {
    Failure::new(
        1,
        "memory_limit_exceeded",
        "Tool arguments exceed the active memory limit",
    )
    .into()
}

fn open_regular_file(path: &Path, kind: &str) -> Result<std::fs::File> {
    let file = mcpcli::platform::open_input(path)
        .with_context(|| format!("cannot read {}", path.display()))
        .map_err(|error| usage(kind, error))?;
    if !file
        .metadata()
        .map_err(|error| usage(kind, error))?
        .is_file()
    {
        return Err(usage(kind, "input must be a regular file"));
    }
    Ok(file)
}

fn commit_utf8_kv_entry(
    map: &mut Map<String, Value>,
    value_lease: &mut ByteLease,
    accumulated: &mut usize,
    key: &str,
    leased_bytes: Leased<Vec<u8>>,
    source_desc: &str,
) -> Result<()> {
    let (raw_bytes, bytes_lease) = leased_bytes.into_parts();
    let raw_len = raw_bytes.len();
    let text = String::from_utf8(raw_bytes).map_err(|_| {
        usage(
            "arguments",
            format!("{source_desc} for {key:?} must be valid UTF-8"),
        )
    })?;
    *accumulated = accumulated.saturating_add(raw_len);
    value_lease.merge(bytes_lease);
    map.insert(key.to_owned(), Value::String(text));
    Ok(())
}

pub(super) async fn read_argument_bytes(
    reader: impl tokio::io::AsyncRead + Unpin,
    process_budget: &std::sync::Arc<ByteBudget>,
) -> Result<Leased<Vec<u8>>> {
    read_argument_bytes_capped(reader, ipc::ARGUMENT_LIMIT, process_budget).await
}

pub(super) async fn read_argument_bytes_capped(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    limit: usize,
    process_budget: &std::sync::Arc<ByteBudget>,
) -> Result<Leased<Vec<u8>>> {
    let mut lease = process_budget.empty_lease();
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let count = reader
            .read(&mut chunk)
            .await
            .map_err(|error| usage("arguments", error))?;
        if count == 0 {
            break;
        }
        let needed = bytes.len().saturating_add(count);
        if needed > limit {
            return Err(usage("arguments", "arguments exceed the 1 MiB limit"));
        }
        if !lease.reserve_vec(&mut bytes, needed, limit) {
            return Err(argument_memory_failure());
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    Ok(Leased::new(bytes, lease))
}

async fn read_stdin_bytes_cancellable(
    reader: impl tokio::io::AsyncRead + Unpin,
    limit: usize,
    budget: Duration,
    process_budget: &std::sync::Arc<ByteBudget>,
    interrupt: Option<&tokio_util::sync::CancellationToken>,
    kind_label: &str,
) -> Result<Leased<Vec<u8>>> {
    let read_fut = timeout(
        budget,
        read_argument_bytes_capped(reader, limit, process_budget),
    );
    if let Some(token) = interrupt {
        tokio::select! {
            biased;
            () = token.cancelled() => Err(Failure::new(
                130,
                "cancelled",
                format!("interrupted while reading {kind_label} from stdin"),
            )
            .into()),
            res = read_fut => res
                .map_err(|_| Failure::new(5, "timeout", format!("timed out reading {kind_label} from stdin")))?,
        }
    } else {
        read_fut.await.map_err(|_| {
            Failure::new(
                5,
                "timeout",
                format!("timed out reading {kind_label} from stdin"),
            )
        })?
    }
}

pub(super) async fn arguments(
    args: &Option<String>,
    file: &Option<PathBuf>,
    stdin: bool,
    budget: Duration,
    process_budget: &std::sync::Arc<ByteBudget>,
) -> Result<Leased<Map<String, Value>>> {
    arguments_cancellable(args, file, stdin, budget, process_budget, None).await
}

pub(super) async fn arguments_cancellable(
    args: &Option<String>,
    file: &Option<PathBuf>,
    stdin: bool,
    budget: Duration,
    process_budget: &std::sync::Arc<ByteBudget>,
    interrupt: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Leased<Map<String, Value>>> {
    let bytes = if let Some(args) = args {
        read_argument_bytes(args.as_bytes(), process_budget).await?
    } else if let Some(path) = file {
        let file = open_regular_file(path, "arguments")?;
        read_argument_bytes(tokio::fs::File::from_std(file), process_budget).await?
    } else if stdin {
        read_stdin_bytes_cancellable(
            tokio::io::stdin(),
            ipc::ARGUMENT_LIMIT,
            budget,
            process_budget,
            interrupt,
            "JSON arguments",
        )
        .await?
    } else {
        read_argument_bytes(&b"{}"[..], process_budget).await?
    };
    let value_lease = process_budget
        .try_acquire(bytes.len())
        .ok_or_else(argument_memory_failure)?;
    let scratch = process_budget
        .try_acquire(input::scratch_bytes(&bytes))
        .ok_or_else(argument_memory_failure)?;
    let value = input::parse(&bytes).map_err(|error| usage("arguments", format!("{error:#}")))?;
    drop(scratch);
    drop(bytes);
    match value {
        Value::Object(arguments) => {
            validate_arguments_size(&arguments)?;
            Ok(Leased::new(arguments, value_lease))
        }
        _ => Err(usage("arguments", "tool arguments must be a JSON object")),
    }
}

fn validate_arguments_size(arguments: &Map<String, Value>) -> Result<()> {
    let encoded = input::serialized_len(arguments)
        .map_err(|error| usage("arguments", format!("{error:#}")))?;
    if encoded > ipc::ARGUMENT_LIMIT {
        return Err(usage("arguments", "arguments exceed the 1 MiB limit"));
    }
    Ok(())
}

pub(super) const MAX_CLIENT_SECRET_BYTES: usize = 16 * 1024;

pub(super) async fn read_client_secret_line(
    mut reader: impl tokio::io::AsyncRead + Unpin,
) -> Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let count = reader.read(&mut byte).await.map_err(|error| {
            usage(
                "arguments",
                format!("cannot read client secret from stdin: {error}"),
            )
        })?;
        if count == 0 || byte[0] == b'\n' {
            break;
        }
        if buf.len() > MAX_CLIENT_SECRET_BYTES {
            return Err(usage(
                "arguments",
                "client secret from stdin exceeds the 16 KiB limit",
            ));
        }
        buf.push(byte[0]);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.len() > MAX_CLIENT_SECRET_BYTES {
        return Err(usage(
            "arguments",
            "client secret from stdin exceeds the 16 KiB limit",
        ));
    }
    if buf.contains(&0) {
        return Err(usage(
            "arguments",
            "client secret from stdin must not contain NUL bytes",
        ));
    }
    let secret = String::from_utf8(buf)
        .map_err(|_| usage("arguments", "client secret from stdin must be valid UTF-8"))?;
    if secret.trim().is_empty() {
        return Err(usage(
            "arguments",
            "client secret from stdin must not be empty",
        ));
    }
    Ok(secret)
}

pub(super) fn validate_task_id(task_id: &str) -> Result<()> {
    if task_id.is_empty() || task_id.len() > 512 || task_id.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(usage(
            "invalid_task_id",
            "task_id must be 1..=512 bytes without ASCII control characters",
        ));
    }
    Ok(())
}

pub(super) async fn load_expected_schema(
    path: &Path,
    mode: SchemaMode,
    process_budget: &std::sync::Arc<ByteBudget>,
) -> Result<Leased<ExpectedSchema>> {
    let file = open_regular_file(path, "schema")?;
    let mut reader = tokio::fs::File::from_std(file);
    let mut lease = process_budget.empty_lease();
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let count = reader
            .read(&mut chunk)
            .await
            .map_err(|error| usage("schema", error))?;
        if count == 0 {
            break;
        }
        let needed = bytes.len().saturating_add(count);
        if needed > MAX_SCHEMA_BYTES {
            return Err(usage("schema", "schema file exceeds the 1 MiB limit"));
        }
        if !lease.reserve_vec(&mut bytes, needed, MAX_SCHEMA_BYTES) {
            return Err(Failure::new(
                1,
                "memory_limit_exceeded",
                "Schema file exceeds the active memory limit",
            )
            .into());
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    let value_lease = process_budget.try_acquire(bytes.len()).ok_or_else(|| {
        Failure::new(
            1,
            "memory_limit_exceeded",
            "Schema file exceeds the active memory limit",
        )
    })?;
    let scratch = process_budget
        .try_acquire(input::scratch_bytes(&bytes))
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Schema file exceeds the active memory limit",
            )
        })?;
    let value = input::parse(&bytes).map_err(|error| usage("schema", format!("{error:#}")))?;
    drop(scratch);
    drop(bytes);
    let parsed =
        mcpcli::schema::parse_expected_schema(value, mode).map_err(|err| usage("schema", err))?;
    if !mcpcli::schema::schema_depth_ok(&parsed.input_schema, MAX_SCHEMA_DEPTH)
        || parsed
            .output_schema
            .as_ref()
            .is_some_and(|s| !mcpcli::schema::schema_depth_ok(s, MAX_SCHEMA_DEPTH))
    {
        return Err(usage(
            "schema",
            format!("schema exceeds maximum nesting depth of {MAX_SCHEMA_DEPTH}"),
        ));
    }
    let encoded = input::serialized_len(&parsed.user_schema())
        .map_err(|error| usage("schema", format!("{error:#}")))?;
    if encoded > MAX_SCHEMA_BYTES {
        return Err(usage("schema", "expected schema exceeds the 1 MiB limit"));
    }
    Ok(Leased::new(parsed, value_lease))
}

pub(super) async fn parse_kv_cli_arguments(
    items: &[String],
    budget: Duration,
    process_budget: &std::sync::Arc<ByteBudget>,
    interrupt: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Leased<Map<String, Value>>> {
    parse_kv_cli_arguments_with_stdin(items, tokio::io::stdin(), budget, process_budget, interrupt)
        .await
}

pub(super) async fn parse_kv_cli_arguments_with_stdin(
    items: &[String],
    stdin: impl tokio::io::AsyncRead + Unpin,
    budget: Duration,
    process_budget: &std::sync::Arc<ByteBudget>,
    interrupt: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Leased<Map<String, Value>>> {
    let mut parsed_items = Vec::with_capacity(items.len());
    let mut seen_keys = HashSet::with_capacity(items.len());
    let mut stdin_count = 0usize;
    for item in items {
        let (key, spec) =
            input::parse_kv_spec(item).map_err(|error| usage("arguments", format!("{error:#}")))?;
        if !seen_keys.insert(key) {
            return Err(usage(
                "arguments",
                format!("duplicate argument key {key:?}"),
            ));
        }
        if matches!(spec, input::KvSpec::Stdin) {
            stdin_count += 1;
            if stdin_count > 1 {
                return Err(usage(
                    "arguments",
                    "at most one '@=-' stdin argument is allowed",
                ));
            }
        }
        parsed_items.push((key, spec));
    }

    let mut map = Map::new();
    let mut value_lease = process_budget.empty_lease();
    let mut accumulated = 0usize;
    let mut stdin_reader = Some(stdin);

    for (key, spec) in parsed_items {
        match spec {
            input::KvSpec::String(val) => {
                let entry_bytes = key.len().saturating_add(val.len());
                accumulated = accumulated.saturating_add(entry_bytes);
                if accumulated > ipc::ARGUMENT_LIMIT {
                    return Err(usage("arguments", "arguments exceed the 1 MiB limit"));
                }
                if !value_lease.try_grow(entry_bytes) {
                    return Err(argument_memory_failure());
                }
                map.insert(key.to_owned(), Value::String(val.to_owned()));
            }
            input::KvSpec::Json(raw) => {
                let mut entry_lease = process_budget
                    .try_acquire(key.len().saturating_add(raw.len()))
                    .ok_or_else(argument_memory_failure)?;
                let scratch = process_budget
                    .try_acquire(input::scratch_bytes(raw.as_bytes()))
                    .ok_or_else(argument_memory_failure)?;
                let parsed = input::parse(raw.as_bytes())
                    .map_err(|error| usage("arguments", format!("{error:#}")))?;
                drop(scratch);
                if !mcpcli::schema::schema_depth_ok(&parsed, MAX_SCHEMA_DEPTH - 1) {
                    return Err(usage(
                        "arguments",
                        format!("arguments exceed maximum nesting depth of {MAX_SCHEMA_DEPTH}"),
                    ));
                }
                let encoded_len = input::serialized_len(&parsed)
                    .map_err(|error| usage("arguments", format!("{error:#}")))?;
                accumulated = accumulated
                    .saturating_add(key.len())
                    .saturating_add(encoded_len);
                if accumulated > ipc::ARGUMENT_LIMIT {
                    return Err(usage("arguments", "arguments exceed the 1 MiB limit"));
                }
                let final_bytes = key.len().saturating_add(encoded_len);
                if final_bytes < entry_lease.bytes() {
                    entry_lease.shrink_to(final_bytes);
                } else if !entry_lease.try_grow(final_bytes - entry_lease.bytes()) {
                    return Err(argument_memory_failure());
                }
                value_lease.merge(entry_lease);
                map.insert(key.to_owned(), parsed);
            }
            input::KvSpec::Stdin => {
                let reader = stdin_reader
                    .take()
                    .expect("pre-pass allows at most one stdin argument");
                accumulated = accumulated.saturating_add(key.len());
                if accumulated > ipc::ARGUMENT_LIMIT {
                    return Err(usage("arguments", "arguments exceed the 1 MiB limit"));
                }
                if !value_lease.try_grow(key.len()) {
                    return Err(argument_memory_failure());
                }
                let remaining = ipc::ARGUMENT_LIMIT.saturating_sub(accumulated);
                let leased_bytes = read_stdin_bytes_cancellable(
                    reader,
                    remaining,
                    budget,
                    process_budget,
                    interrupt,
                    "argument",
                )
                .await?;
                commit_utf8_kv_entry(
                    &mut map,
                    &mut value_lease,
                    &mut accumulated,
                    key,
                    leased_bytes,
                    "stdin argument",
                )?;
            }
            input::KvSpec::File(path) => {
                accumulated = accumulated.saturating_add(key.len());
                if accumulated > ipc::ARGUMENT_LIMIT {
                    return Err(usage("arguments", "arguments exceed the 1 MiB limit"));
                }
                if !value_lease.try_grow(key.len()) {
                    return Err(argument_memory_failure());
                }
                let file = open_regular_file(path, "arguments")?;
                let remaining = ipc::ARGUMENT_LIMIT.saturating_sub(accumulated);
                let leased_bytes = read_argument_bytes_capped(
                    tokio::fs::File::from_std(file),
                    remaining,
                    process_budget,
                )
                .await?;
                let source_desc = format!("file argument {}", path.display());
                commit_utf8_kv_entry(
                    &mut map,
                    &mut value_lease,
                    &mut accumulated,
                    key,
                    leased_bytes,
                    &source_desc,
                )?;
            }
        }
    }

    validate_arguments_size(&map)?;
    Ok(Leased::new(map, value_lease))
}

pub(super) fn copy_event_cursor(
    cursor: Option<&str>,
    lease: &mut ByteLease,
) -> Result<Option<String>> {
    if !lease.try_grow(cursor.map_or(0, str::len)) {
        return Err(argument_memory_failure());
    }
    Ok(cursor.map(str::to_owned))
}

pub(crate) fn retain_cli_input(
    cli: Cli,
    budget: &std::sync::Arc<ByteBudget>,
) -> std::result::Result<Leased<Cli>, Failure> {
    let bytes = match &cli.command {
        Command::Call {
            args: Some(args), ..
        }
        | Command::Tasks {
            command: TasksCommand::Update {
                args: Some(args), ..
            },
        }
        | Command::Events {
            command:
                EventsCommand::Poll {
                    args: Some(args), ..
                }
                | EventsCommand::Stream {
                    args: Some(args), ..
                },
        } => {
            if args.len() > ipc::ARGUMENT_LIMIT {
                return Err(Failure::new(
                    2,
                    "arguments",
                    "arguments exceed the 1 MiB limit",
                ));
            }
            args.capacity()
        }
        Command::Call { kv_args, .. } if !kv_args.is_empty() => {
            let mut total_len = 0usize;
            let mut total_cap = 0usize;
            for item in kv_args {
                total_len = total_len.saturating_add(item.len());
                total_cap = total_cap.saturating_add(item.capacity());
            }
            if total_len > ipc::ARGUMENT_LIMIT {
                return Err(Failure::new(
                    2,
                    "arguments",
                    "arguments exceed the 1 MiB limit",
                ));
            }
            total_cap
        }
        _ => 0,
    };
    // Cursor storage is independent of the JSON argument size limit.
    let cursor_bytes = match &cli.command {
        Command::Events {
            command: EventsCommand::Poll { cursor, .. } | EventsCommand::Stream { cursor, .. },
        } => cursor.as_ref().map_or(0, String::capacity),
        _ => 0,
    };
    let lease = budget
        .try_acquire(bytes.saturating_add(cursor_bytes))
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Tool arguments exceed the active memory limit",
            )
        })?;
    Ok(Leased::new(cli, lease))
}
