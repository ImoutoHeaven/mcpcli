use super::args::{DiagnosticContext, usage};
use anyhow::{Context, Result};
use mcpcli::{
    budget::{ByteBudget, Leased},
    discovery::{
        self, write_compact_text_json, write_safe_text, write_saved_media, write_single_line,
        write_text_json,
    },
    ipc::Failure,
    mcp::McpConnection,
    media::InflightBatch,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io::Write;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RenderKind {
    PlainText(String),
    Search { query: String, text: String },
    JsonFallback,
    DaemonStatus,
    DaemonStop,
    DaemonReload,
    ServerReset,
    Server,
    Tools,
    Inspect,
    Grep,
    Call { inline_media: bool },
    ResourcesList,
    ResourceTemplates,
    ResourceRead { inline_media: bool },
    TaskGet { inline_media: bool },
    TaskAck(String),
    TaskCancelled(String),
    RemoteSkillsList,
    RemoteSkillShow,
    RemoteSkillFiles,
    RemoteSkillRead { inline_media: bool },
}

pub(crate) struct Output {
    pub(crate) value: Option<Value>,
    pub(crate) render: RenderKind,
    pub(crate) code: i32,
    pub(crate) diagnostic: Option<Failure>,
    pub(crate) connection: Option<McpConnection>,
    pub(crate) inflight: Option<InflightBatch>,
    pub(crate) lease: Option<mcpcli::budget::ByteLease>,
}
impl Output {
    pub(crate) fn json(value: Value) -> Self {
        Self::with_render(value, RenderKind::JsonFallback)
    }
    pub(crate) fn with_render(value: Value, render: RenderKind) -> Self {
        Self {
            value: Some(value),
            render,
            code: 0,
            diagnostic: None,
            connection: None,
            inflight: None,
            lease: None,
        }
    }
    pub(crate) fn with_text(value: Value, text: String) -> Self {
        Self::with_render(value, RenderKind::PlainText(text))
    }
    pub(crate) fn empty() -> Self {
        Self {
            value: None,
            render: RenderKind::JsonFallback,
            code: 0,
            diagnostic: None,
            connection: None,
            inflight: None,
            lease: None,
        }
    }
    pub(crate) fn failure(error: anyhow::Error) -> Self {
        let failure = error
            .downcast::<Failure>()
            .unwrap_or_else(|error| Failure::new(1, "runtime", format!("{error:#}")));
        Self {
            value: None,
            render: RenderKind::JsonFallback,
            code: failure.code,
            diagnostic: Some(failure),
            connection: None,
            inflight: None,
            lease: None,
        }
    }
    pub(crate) fn write_stdout(
        &self,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        json_output: bool,
    ) -> std::io::Result<()> {
        let Some(value) = &self.value else {
            return Ok(());
        };
        if json_output {
            serde_json::to_writer(&mut *stdout, value).map_err(std::io::Error::other)?;
            return writeln!(stdout);
        }
        match &self.render {
            RenderKind::PlainText(text) => write_text(stdout, text),
            RenderKind::Search { query, text } => {
                if !text.is_empty() {
                    write_text(stdout, text)
                } else {
                    stderr.write_all(
                        b"hint: no offline catalog matches; to search live tools run: mcpcli grep ",
                    )?;
                    discovery::write_shell_arg(stderr, query)?;
                    stderr.write_all(b"\n")
                }
            }
            RenderKind::JsonFallback => {
                write_text_json(stdout, value)?;
                writeln!(stdout)
            }
            RenderKind::DaemonStatus => discovery::write_daemon_status(stdout, value),
            RenderKind::DaemonStop => discovery::write_daemon_stop(stdout, value),
            RenderKind::DaemonReload => discovery::write_daemon_reload(stdout, value),
            RenderKind::ServerReset => discovery::write_server_reset(stdout, value),
            RenderKind::Server => write_server_text(stdout, value),
            RenderKind::Tools => write_tools_text(stdout, value),
            RenderKind::Inspect => discovery::write_tool(stdout, value),
            RenderKind::Grep => write_grep_text(stdout, stderr, value),
            RenderKind::Call { inline_media } => {
                if value.get("resultType").and_then(Value::as_str) == Some("task") {
                    let task = value.get("task").unwrap_or(value);
                    let task_id = task.get("taskId").and_then(Value::as_str).unwrap_or("");
                    let status = task.get("status").and_then(Value::as_str).unwrap_or("");
                    let msg = task.get("statusMessage").and_then(Value::as_str);
                    discovery::write_task_status(stdout, task_id, status, msg)
                } else {
                    write_tool_text(stdout, value, *inline_media)
                }
            }
            RenderKind::ResourcesList => write_resources_list_text(stdout, value),
            RenderKind::ResourceTemplates => write_resource_templates_text(stdout, value),
            RenderKind::ResourceRead { inline_media } => {
                write_resource_read_text(stdout, value, *inline_media)
            }
            RenderKind::TaskGet { inline_media } => {
                write_task_get_text(stdout, value, *inline_media)
            }
            RenderKind::TaskAck(task_id) => discovery::write_task_ack(stdout, task_id),
            RenderKind::TaskCancelled(task_id) => discovery::write_task_cancelled(stdout, task_id),
            RenderKind::RemoteSkillsList => {
                let items = value
                    .get("skills")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice);
                discovery::write_remote_skills_list(stdout, items)
            }
            RenderKind::RemoteSkillShow => {
                let srv = value.get("server").and_then(Value::as_str).unwrap_or("");
                let uri = value.get("uri").and_then(Value::as_str).unwrap_or("");
                let dynamic = value
                    .get("dynamic")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let content = value.get("content").and_then(Value::as_str).unwrap_or("");
                discovery::write_remote_skill_show(stdout, srv, uri, dynamic, content)
            }
            RenderKind::RemoteSkillFiles => {
                let entries = value
                    .get("resources")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice);
                discovery::write_remote_skill_files(stdout, entries)
            }
            RenderKind::RemoteSkillRead { inline_media } => {
                write_remote_skill_read_text(stdout, value, *inline_media)
            }
        }
    }
    pub(crate) fn with_connection(mut self, connection: Option<McpConnection>) -> Self {
        self.connection = connection;
        self
    }
    pub(crate) fn with_inflight(mut self, inflight: Option<InflightBatch>) -> Self {
        self.inflight = inflight;
        self
    }
    pub(crate) fn with_lease(mut self, lease: Option<mcpcli::budget::ByteLease>) -> Self {
        match (&mut self.lease, lease) {
            (Some(current), Some(extra)) => current.merge(extra),
            (None, lease) => self.lease = lease,
            _ => {}
        }
        self
    }
    pub(crate) fn cleanup(mut self, error: Option<Failure>) -> Self {
        if let Some(error) = error {
            if let Some(original) = &mut self.diagnostic {
                original.message = format!("{}; additionally: {}", original.message, error.message);
            } else {
                if self.code == 0 {
                    self.code = error.code;
                }
                self.diagnostic = Some(error);
            }
        }
        self
    }
}

pub(crate) struct RemoteOutput {
    pub(crate) value: Value,
    pub(crate) connection: Option<McpConnection>,
    pub(crate) inflight: Option<InflightBatch>,
    pub(crate) lease: Option<mcpcli::budget::ByteLease>,
}
impl RemoteOutput {
    pub(crate) fn into_output(self, render: impl FnOnce(Value) -> Result<Output>) -> Output {
        render(self.value)
            .unwrap_or_else(Output::failure)
            .with_connection(self.connection)
            .with_inflight(self.inflight)
            .with_lease(self.lease)
    }
}

pub(crate) fn brief(value: &str) -> String {
    let line = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = line.chars();
    let mut result: String = chars.by_ref().take(240).collect();
    if chars.next().is_some() {
        result.push('…');
    }
    result
}

pub(crate) fn validate_server_result(value: &Value) -> Result<&Map<String, Value>> {
    let root = value.as_object().context("invalid server information")?;
    root.get("result")
        .and_then(Value::as_object)
        .context("invalid MCP server result")
}

pub(crate) fn write_server_text(stdout: &mut impl Write, value: &Value) -> std::io::Result<()> {
    let result = validate_server_result(value).map_err(std::io::Error::other)?;
    let root = value.as_object().expect("validated server root");
    let server_info = result
        .get("serverInfo")
        .and_then(Value::as_object)
        .or_else(|| {
            result
                .get("_meta")
                .and_then(|meta| meta.get("io.modelcontextprotocol/serverInfo"))
                .and_then(Value::as_object)
        });
    let protocol_version = root
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            result
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        });
    let name = server_info
        .and_then(|info| info.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("<unnamed>");
    let version = server_info
        .and_then(|info| info.get("version"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    write_single_line(stdout, name)?;
    if let Some(version) = version {
        stdout.write_all(b" ")?;
        write_single_line(stdout, version)?;
    }
    if let Some(protocol_version) = protocol_version {
        stdout.write_all(b" (protocol ")?;
        write_single_line(stdout, protocol_version)?;
        stdout.write_all(b")")?;
    }
    stdout.write_all(b"\n")?;

    if let Some(caps) = result
        .get("capabilities")
        .and_then(Value::as_object)
        .filter(|c| !c.is_empty())
    {
        let mut keys: Vec<&str> = caps.keys().map(String::as_str).collect();
        keys.sort_unstable();
        stdout.write_all(b"Capabilities: ")?;
        for (index, key) in keys.iter().enumerate() {
            if index > 0 {
                stdout.write_all(b", ")?;
            }
            write_single_line(stdout, key)?;
        }
        stdout.write_all(b"\n")?;
    }

    if let Some(instructions) = result.get("instructions").and_then(Value::as_str) {
        stdout.write_all(b"\nInstructions:\n")?;
        write_safe_text(stdout, instructions)?;
        if !instructions.is_empty() && !instructions.ends_with('\n') {
            stdout.write_all(b"\n")?;
        }
    }
    Ok(())
}

pub(crate) fn listed_tools(value: &Value) -> Result<impl Iterator<Item = &Value>> {
    let pages = value["pages"]
        .as_array()
        .context("invalid tool list pages")?;
    anyhow::ensure!(
        pages.iter().all(|page| page["tools"].is_array()),
        "invalid tool list page"
    );
    Ok(pages
        .iter()
        .flat_map(|page| page["tools"].as_array().unwrap()))
}

pub(crate) fn write_tools_text(stdout: &mut impl Write, value: &Value) -> std::io::Result<()> {
    fn render_tools<'a>(
        stdout: &mut impl Write,
        tools: impl Iterator<Item = &'a Value>,
    ) -> std::io::Result<()> {
        let parts = tools.enumerate().flat_map(|(index, tool)| {
            let name = tool["name"].as_str().unwrap_or("<unnamed>");
            let description = tool["description"]
                .as_str()
                .filter(|description| !description.is_empty());
            [
                (index > 0).then_some("\n\n"),
                Some(name),
                description.map(|_| "\n"),
                description,
            ]
            .into_iter()
            .flatten()
        });
        discovery::write_text_parts(stdout, parts)
    }

    if let Some(tools) = value.get("tools").and_then(Value::as_array) {
        render_tools(stdout, tools.iter())
    } else {
        let tools = listed_tools(value).map_err(std::io::Error::other)?;
        render_tools(stdout, tools)
    }
}

pub(crate) fn project_tools(
    mut value: Value,
    filter: Option<&str>,
    summary: bool,
    budget: &std::sync::Arc<ByteBudget>,
) -> Result<Leased<Value>> {
    let _ = listed_tools(&value)?;
    let mut projection_lease = budget.empty_lease();
    let needle = filter.map(str::to_lowercase);
    let mut selected = Vec::new();
    let Value::Array(pages) = value["pages"].take() else {
        unreachable!("validated pages")
    };
    for mut page in pages {
        let Value::Array(tools) = page["tools"].take() else {
            unreachable!("validated tools")
        };
        for tool in tools {
            let mut matched = needle.is_none();
            if let Some(needle) = &needle {
                for field in ["name", "description"] {
                    if let Some(text) = tool.get(field).and_then(Value::as_str) {
                        // Cover UTF-8 lowercasing and its allocation growth before copying.
                        let _scratch = budget
                            .try_acquire(text.len().saturating_mul(4))
                            .ok_or_else(|| {
                                Failure::new(
                                    1,
                                    "memory_limit_exceeded",
                                    "Tool filtering exceeds the active memory limit",
                                )
                            })?;
                        if text.to_lowercase().contains(needle) {
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                let tool = if summary {
                    let mut description_lease =
                        budget.try_acquire(2 * 4 * 257).ok_or_else(|| {
                            Failure::new(
                                1,
                                "memory_limit_exceeded",
                                "Tool summary exceeds the active memory limit",
                            )
                        })?;
                    let tool = discovery::summarize_tool(tool);
                    let bytes = match tool.get("description") {
                        Some(Value::String(description)) => description.capacity(),
                        _ => 0,
                    };
                    description_lease.shrink_to(bytes);
                    projection_lease.merge(description_lease);
                    tool
                } else {
                    tool
                };
                selected.push(tool);
            }
        }
    }
    let mut output = Map::new();
    output.insert("tools".into(), Value::Array(selected));
    Ok(Leased::new(Value::Object(output), projection_lease))
}

pub(crate) fn take_listed_tool(value: &mut Value, name: &str) -> Result<Value> {
    let _ = listed_tools(value)?;
    for page in value["pages"].as_array_mut().expect("validated pages") {
        for tool in page["tools"].as_array_mut().expect("validated tools") {
            if tool["name"].as_str() == Some(name) {
                return Ok(tool.take());
            }
        }
    }
    Err(usage("unknown_tool", format!("unknown tool {name:?}")))
}

fn write_inline_media_placeholder(
    stdout: &mut impl Write,
    kind: &str,
    mime: Option<&str>,
    b64_len: usize,
) -> std::io::Result<()> {
    let mime = mime
        .filter(|m| !m.is_empty())
        .unwrap_or("application/octet-stream");
    stdout.write_all(b"[inline ")?;
    write_single_line(stdout, kind)?;
    stdout.write_all(b" ")?;
    write_single_line(stdout, mime)?;
    write!(
        stdout,
        " ({b64_len} base64 chars); pass --json for raw payload]"
    )
}

fn index_saved_media(saved_media: Option<&[Value]>) -> BTreeMap<usize, &Value> {
    let mut saved_by_index = BTreeMap::new();
    if let Some(entries) = saved_media {
        for entry in entries {
            if let Some(index) = entry.get("contentIndex").and_then(Value::as_u64) {
                saved_by_index.insert(index as usize, entry);
            }
        }
    }
    saved_by_index
}

pub(crate) const MAX_STRUCTURED_DEDUP_BYTES: usize = 1 << 20;

fn json_lossless_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            x == y && x.as_f64().map(f64::to_bits) == y.as_f64().map(f64::to_bits)
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| json_lossless_eq(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|bv| json_lossless_eq(v, bv)))
        }
        _ => a == b,
    }
}

fn structured_matches_text(text: &str, structured: &Value) -> bool {
    if text.len() > MAX_STRUCTURED_DEDUP_BYTES {
        return false;
    }
    let first_matches = matches!(
        (
            structured,
            text.trim_start_matches([' ', '\t', '\r', '\n'])
                .as_bytes()
                .first()
        ),
        (Value::Object(_), Some(b'{'))
            | (Value::Array(_), Some(b'['))
            | (Value::String(_), Some(b'"'))
            | (Value::Bool(true), Some(b't'))
            | (Value::Bool(false), Some(b'f'))
            | (Value::Number(_), Some(b'-' | b'0'..=b'9'))
            | (Value::Null, Some(b'n'))
    );
    if !first_matches {
        return false;
    }
    let bytes = text.as_bytes();
    let Some(_parse_lease) = ByteBudget::global().try_acquire(
        bytes
            .len()
            .saturating_add(mcpcli::json::scratch_bytes(bytes)),
    ) else {
        return false;
    };
    mcpcli::json::parse(bytes)
        .ok()
        .is_some_and(|parsed| json_lossless_eq(&parsed, structured))
}

fn write_tool_result_inner(
    stdout: &mut impl Write,
    remote: &Value,
    saved_by_index: &BTreeMap<usize, &Value>,
    inline_media: bool,
    leading_blank_line: bool,
) -> std::io::Result<bool> {
    enum Part<'a> {
        Text(&'a str),
        ResourceText {
            uri: &'a str,
            mime: Option<&'a str>,
            text: &'a str,
        },
        ResourceLink {
            name: Option<&'a str>,
            mime: Option<&'a str>,
            uri: &'a str,
        },
        Saved(&'a Value),
        InlineMedia {
            kind: &'a str,
            mime: Option<&'a str>,
            b64_len: usize,
        },
        UnknownJson(&'a Value),
    }
    let mut emitted = false;
    let mut ends_with_lf = false;
    let mut single_text = None;
    let mut part_count = 0usize;
    let content = remote
        .get("content")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let mut parts = content
        .iter()
        .enumerate()
        .filter_map(|(index, block)| {
            let block_type = block.get("type").and_then(Value::as_str);
            if block_type == Some("text") {
                match block.get("text").and_then(Value::as_str) {
                    Some("") => None,
                    Some(text) => Some(Part::Text(text)),
                    None => Some(Part::UnknownJson(block)),
                }
            } else if let Some(saved) = saved_by_index.get(&index) {
                Some(Part::Saved(saved))
            } else if inline_media && matches!(block_type, Some("image" | "audio")) {
                let kind = block_type.unwrap();
                let mime = block.get("mimeType").and_then(Value::as_str);
                let b64_len = block
                    .get("data")
                    .and_then(Value::as_str)
                    .map_or(0, str::len);
                Some(Part::InlineMedia {
                    kind,
                    mime,
                    b64_len,
                })
            } else if block_type == Some("resource") {
                if let Some(res) = block.get("resource").and_then(Value::as_object) {
                    if let Some(blob) = res.get("blob").and_then(Value::as_str) {
                        if inline_media {
                            let mime = res.get("mimeType").and_then(Value::as_str);
                            Some(Part::InlineMedia {
                                kind: "resource",
                                mime,
                                b64_len: blob.len(),
                            })
                        } else {
                            Some(Part::UnknownJson(block))
                        }
                    } else if res.get("blob").is_none_or(Value::is_null)
                        && let Some(text) = res.get("text").and_then(Value::as_str)
                    {
                        let uri = res.get("uri").and_then(Value::as_str).unwrap_or("");
                        let mime = res
                            .get("mimeType")
                            .and_then(Value::as_str)
                            .filter(|m| !m.is_empty());
                        if uri.is_empty() && text.is_empty() {
                            None
                        } else {
                            Some(Part::ResourceText { uri, mime, text })
                        }
                    } else {
                        Some(Part::UnknownJson(block))
                    }
                } else {
                    Some(Part::UnknownJson(block))
                }
            } else if block_type == Some("resource_link")
                && let Some(uri) = block
                    .get("uri")
                    .and_then(Value::as_str)
                    .filter(|u| !u.is_empty())
            {
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|n| !n.is_empty());
                let mime = block
                    .get("mimeType")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty());
                Some(Part::ResourceLink { name, mime, uri })
            } else {
                Some(Part::UnknownJson(block))
            }
        })
        .peekable();
    while let Some(part) = parts.next() {
        part_count += 1;
        single_text = match (part_count, &part) {
            (1, Part::Text(text)) => Some(*text),
            _ => None,
        };
        if emitted || leading_blank_line {
            stdout.write_all(b"\n")?;
        }
        emitted = true;
        let followed_by_lf = parts.peek().is_some();
        let tail = match part {
            Part::Text(text) => text,
            Part::ResourceText { uri, mime, text } => {
                if !uri.is_empty() {
                    stdout.write_all(b"Resource ")?;
                    if let Some(mime) = mime {
                        stdout.write_all(b"[")?;
                        write_single_line(stdout, mime)?;
                        stdout.write_all(b"] ")?;
                    }
                    write_single_line(stdout, uri)?;
                    if !text.is_empty() {
                        stdout.write_all(b":\n")?;
                        text
                    } else {
                        ""
                    }
                } else {
                    text
                }
            }
            Part::ResourceLink { name, mime, uri } => {
                stdout.write_all(b"Resource link")?;
                if let Some(mime) = mime {
                    stdout.write_all(b" [")?;
                    write_single_line(stdout, mime)?;
                    stdout.write_all(b"]")?;
                }
                if let Some(name) = name {
                    stdout.write_all(b" ")?;
                    write_single_line(stdout, name)?;
                }
                stdout.write_all(b": ")?;
                write_single_line(stdout, uri)?;
                ""
            }
            Part::Saved(saved) => {
                let kind = saved["kind"].as_str().unwrap_or("media");
                let mime = saved["mimeType"]
                    .as_str()
                    .unwrap_or("application/octet-stream");
                let bytes = saved["bytes"].as_u64().unwrap_or(0);
                let path = saved["savedPath"].as_str().unwrap_or("");
                write_saved_media(stdout, kind, mime, bytes, path)?;
                ""
            }
            Part::InlineMedia {
                kind,
                mime,
                b64_len,
            } => {
                write_inline_media_placeholder(stdout, kind, mime, b64_len)?;
                ""
            }
            Part::UnknownJson(block) => {
                write_compact_text_json(stdout, block)?;
                ""
            }
        };
        // Joining text blocks inserts LF. Preserve CRLF normalization even when
        // the CR belongs to the preceding block and the LF is the separator.
        let tail = if followed_by_lf {
            tail.strip_suffix('\r').unwrap_or(tail)
        } else {
            tail
        };
        write_safe_text(stdout, tail)?;
        ends_with_lf = tail.ends_with('\n');
    }
    let mut structured_written = false;
    if let Some(structured) = remote.get("structuredContent") {
        if single_text.is_some_and(|text| structured_matches_text(text, structured)) {
            structured_written = true;
        } else if !structured.is_null() || !emitted {
            if !emitted {
                if leading_blank_line {
                    stdout.write_all(b"\n")?;
                }
                stdout.write_all(b"Structured content:\n")?;
            } else if ends_with_lf {
                stdout.write_all(b"\nStructured content:\n")?;
            } else {
                stdout.write_all(b"\n\nStructured content:\n")?;
            }
            write_text_json(stdout, structured)?;
            stdout.write_all(b"\n")?;
            structured_written = true;
            emitted = true;
            ends_with_lf = true;
        }
    }
    if emitted && !ends_with_lf {
        stdout.write_all(b"\n")?;
    }
    Ok(structured_written)
}

pub(crate) fn write_tool_text(
    stdout: &mut impl Write,
    result: &Value,
    inline_media: bool,
) -> std::io::Result<()> {
    let saved_media = if inline_media {
        None
    } else {
        result
            .get("savedMedia")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
    };
    let remote = if inline_media {
        result
    } else {
        &result["result"]
    };
    let saved_by_index = index_saved_media(saved_media);
    write_tool_result_inner(stdout, remote, &saved_by_index, inline_media, false).map(|_| ())
}

fn task_block_is_renderable(
    block: &Value,
    index: usize,
    saved_by_index: &BTreeMap<usize, &Value>,
) -> bool {
    let Some(block) = block.as_object() else {
        return false;
    };
    let Some(kind) = block.get("type").and_then(Value::as_str) else {
        return false;
    };
    let saved = saved_by_index.contains_key(&index);
    let non_empty_str = |object: &Map<String, Value>, key| {
        object
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    };
    let optional_non_empty_str = |object: &Map<String, Value>, key| {
        object
            .get(key)
            .is_none_or(|v| v.as_str().is_some_and(|s| !s.is_empty()))
    };
    match kind {
        "text" => {
            block.keys().all(|k| matches!(k.as_str(), "type" | "text"))
                && non_empty_str(block, "text")
        }
        "image" | "audio" => {
            block
                .keys()
                .all(|k| matches!(k.as_str(), "type" | "mimeType" | "data"))
                && non_empty_str(block, "mimeType")
                && if saved {
                    !block.contains_key("data")
                } else {
                    block.get("data").is_some_and(Value::is_string)
                }
        }
        "resource" => {
            block
                .keys()
                .all(|k| matches!(k.as_str(), "type" | "resource"))
                && block
                    .get("resource")
                    .and_then(Value::as_object)
                    .is_some_and(|resource| {
                        resource
                            .keys()
                            .all(|k| matches!(k.as_str(), "uri" | "mimeType" | "text" | "blob"))
                            && non_empty_str(resource, "uri")
                            && optional_non_empty_str(resource, "mimeType")
                            && if saved {
                                !resource.contains_key("text") && !resource.contains_key("blob")
                            } else {
                                (resource.get("text").is_some_and(Value::is_string)
                                    && !resource.contains_key("blob"))
                                    || (!resource.contains_key("text")
                                        && resource.get("blob").is_some_and(Value::is_string))
                            }
                    })
        }
        "resource_link" => {
            block
                .keys()
                .all(|k| matches!(k.as_str(), "type" | "uri" | "name" | "mimeType"))
                && non_empty_str(block, "uri")
                && optional_non_empty_str(block, "name")
                && optional_non_empty_str(block, "mimeType")
        }
        _ => true,
    }
}

struct InlineMediaPlaceholder<'a> {
    kind: &'a str,
    mime: Option<&'a str>,
    base64_len: usize,
}

impl std::fmt::Display for InlineMediaPlaceholder<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct FormatterWriter<'a, 'b>(&'a mut std::fmt::Formatter<'b>);
        impl Write for FormatterWriter<'_, '_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let text = std::str::from_utf8(bytes).map_err(std::io::Error::other)?;
                self.0
                    .write_str(text)
                    .map_err(|_| std::io::Error::other("cannot format media placeholder"))?;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        write_inline_media_placeholder(
            &mut FormatterWriter(formatter),
            self.kind,
            self.mime,
            self.base64_len,
        )
        .map_err(|_| std::fmt::Error)
    }
}

impl serde::Serialize for InlineMediaPlaceholder<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[derive(Clone, Copy)]
enum TaskJsonScope {
    Result,
    Content,
    Block,
    Resource,
}

struct InlineTaskJson<'a>(&'a Value, TaskJsonScope);

impl serde::Serialize for InlineTaskJson<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        if matches!(self.1, TaskJsonScope::Content)
            && let Some(content) = self.0.as_array()
        {
            let mut sequence = serializer.serialize_seq(Some(content.len()))?;
            for block in content {
                sequence.serialize_element(&InlineTaskJson(block, TaskJsonScope::Block))?;
            }
            return sequence.end();
        }
        let Some(object) = self.0.as_object() else {
            return self.0.serialize(serializer);
        };
        let mut map = serializer.serialize_map(Some(object.len()))?;
        for (key, value) in object {
            let child = match self.1 {
                TaskJsonScope::Result if key == "content" => Some(TaskJsonScope::Content),
                TaskJsonScope::Block
                    if key == "resource"
                        && object.get("type").and_then(Value::as_str) == Some("resource") =>
                {
                    Some(TaskJsonScope::Resource)
                }
                _ => None,
            };
            if let Some(scope) = child {
                map.serialize_entry(key, &InlineTaskJson(value, scope))?;
                continue;
            }
            let kind = match self.1 {
                TaskJsonScope::Block if key == "data" => object
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|kind| matches!(*kind, "image" | "audio")),
                TaskJsonScope::Resource if key == "blob" => Some("resource"),
                _ => None,
            };
            if let (Some(kind), Some(data)) = (kind, value.as_str()) {
                map.serialize_entry(
                    key,
                    &InlineMediaPlaceholder {
                        kind,
                        mime: object.get("mimeType").and_then(Value::as_str),
                        base64_len: data.len(),
                    },
                )?;
            } else {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
    }
}

pub(crate) fn write_task_get_text(
    stdout: &mut impl Write,
    value: &Value,
    inline_media: bool,
) -> std::io::Result<()> {
    let task = value.get("task").filter(|v| v.is_object()).unwrap_or(value);
    let task_id = task.get("taskId").and_then(Value::as_str).unwrap_or("");
    let status = task.get("status").and_then(Value::as_str).unwrap_or("");
    let status_message = task.get("statusMessage").and_then(Value::as_str);
    discovery::write_task_status(stdout, task_id, status, status_message)?;

    match status {
        "completed" => {
            if let Some(result) = value.get("result").or_else(|| task.get("result")) {
                let saved_media = if inline_media {
                    None
                } else {
                    value
                        .get("savedMedia")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                };
                let saved_by_index = index_saved_media(saved_media);
                let is_tool_result = result.as_object().is_some_and(|object| {
                    let only_content_fields = object
                        .keys()
                        .all(|key| matches!(key.as_str(), "content" | "structuredContent"));
                    match object.get("content") {
                        Some(Value::Array(content)) if !content.is_empty() => {
                            content.iter().enumerate().all(|(index, block)| {
                                task_block_is_renderable(block, index, &saved_by_index)
                            })
                        }
                        Some(Value::Array(_)) => only_content_fields,
                        None => only_content_fields && object.contains_key("structuredContent"),
                        _ => false,
                    }
                });
                if is_tool_result {
                    let structured_written = write_tool_result_inner(
                        stdout,
                        result,
                        &saved_by_index,
                        inline_media,
                        true,
                    )?;
                    let excluded: &[&str] = if structured_written {
                        &["content", "structuredContent"]
                    } else {
                        &["content"]
                    };
                    let object = result.as_object().expect("verified tool result object");
                    if object.keys().any(|key| !excluded.contains(&key.as_str())) {
                        stdout.write_all(b"\nResult fields:\n")?;
                        write_text_json(stdout, &discovery::ObjectWithout(object, excluded))?;
                        stdout.write_all(b"\n")?;
                    }
                } else {
                    stdout.write_all(b"\n")?;
                    if inline_media {
                        write_text_json(stdout, &InlineTaskJson(result, TaskJsonScope::Result))?;
                    } else {
                        write_text_json(stdout, result)?;
                    }
                    stdout.write_all(b"\n")?;
                    if let Some(saved_media) = saved_media.filter(|entries| !entries.is_empty()) {
                        stdout.write_all(b"\nSaved media:\n")?;
                        write_text_json(stdout, &saved_media)?;
                        stdout.write_all(b"\n")?;
                    }
                }
            }
        }
        "failed" => {
            if let Some(error) = value.get("error").or_else(|| task.get("error")) {
                stdout.write_all(b"\n")?;
                write_text_json(stdout, error)?;
                stdout.write_all(b"\n")?;
            }
        }
        "input_required" => {
            if let Some(requests) = value
                .get("inputRequests")
                .or_else(|| task.get("inputRequests"))
            {
                stdout.write_all(b"\n")?;
                write_text_json(stdout, requests)?;
                stdout.write_all(b"\n")?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn write_remote_skill_read_text(
    stdout: &mut impl Write,
    value: &Value,
    inline_media: bool,
) -> std::io::Result<()> {
    if let Some(content) = value.get("content").and_then(Value::as_str) {
        write_text(stdout, content)
    } else if !inline_media
        && let Some(saved) = value
            .get("savedMedia")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
    {
        let kind = saved["kind"].as_str().unwrap_or("media");
        let mime = saved["mimeType"]
            .as_str()
            .unwrap_or("application/octet-stream");
        let bytes = saved["bytes"].as_u64().unwrap_or(0);
        let path = saved["savedPath"].as_str().unwrap_or("");
        write_saved_media(stdout, kind, mime, bytes, path)?;
        stdout.write_all(b"\n")
    } else if inline_media && let Some(blob) = value.get("blob").and_then(Value::as_str) {
        let mime = value.get("mimeType").and_then(Value::as_str);
        write_inline_media_placeholder(stdout, "resource", mime, blob.len())?;
        stdout.write_all(b"\n")
    } else {
        write_text_json(stdout, value)?;
        writeln!(stdout)
    }
}

/// Terminal boundary for text-mode stdout.
pub(crate) fn write_text(stdout: &mut impl Write, text: &str) -> std::io::Result<()> {
    write_safe_text(stdout, text)?;
    if !text.is_empty() && !text.ends_with('\n') {
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

fn write_resource_entries_text(
    stdout: &mut impl Write,
    value: &Value,
    items_key: &str,
    uri_key: &str,
) -> std::io::Result<()> {
    let pages = value
        .get("pages")
        .and_then(Value::as_array)
        .ok_or_else(|| std::io::Error::other("invalid resource list pages"))?;
    for page in pages {
        let items = page
            .get(items_key)
            .and_then(Value::as_array)
            .ok_or_else(|| std::io::Error::other("invalid resource list page"))?;
        for item in items {
            let uri = item.get(uri_key).and_then(Value::as_str).unwrap_or("");
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let mime = item
                .get("mimeType")
                .and_then(Value::as_str)
                .filter(|m| !m.is_empty());
            write_single_line(stdout, uri)?;
            stdout.write_all(b"\t")?;
            write_single_line(stdout, name)?;
            if let Some(mime) = mime {
                stdout.write_all(b" [")?;
                write_single_line(stdout, mime)?;
                stdout.write_all(b"]")?;
            }
            stdout.write_all(b"\n")?;
        }
    }
    Ok(())
}

pub(crate) fn write_resources_list_text(
    stdout: &mut impl Write,
    value: &Value,
) -> std::io::Result<()> {
    write_resource_entries_text(stdout, value, "resources", "uri")
}

pub(crate) fn write_resource_templates_text(
    stdout: &mut impl Write,
    value: &Value,
) -> std::io::Result<()> {
    write_resource_entries_text(stdout, value, "resourceTemplates", "uriTemplate")
}

pub(crate) fn write_resource_read_text(
    stdout: &mut impl Write,
    result: &Value,
    inline_media: bool,
) -> std::io::Result<()> {
    let saved_by_index = index_saved_media(
        (!inline_media)
            .then(|| {
                result
                    .get("savedMedia")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
            })
            .flatten(),
    );
    let remote = if inline_media {
        result
    } else {
        &result["result"]
    };
    let contents = remote
        .get("contents")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    enum Part<'a> {
        Text(&'a str),
        Saved(&'a Value),
        InlineMedia {
            mime: Option<&'a str>,
            b64_len: usize,
        },
    }
    let mut emitted = false;
    let mut ends_with_lf = false;
    let mut parts = contents
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            if let Some(saved) = saved_by_index.get(&index) {
                Some(Part::Saved(saved))
            } else if let Some(text) = item.get("text").and_then(Value::as_str) {
                (!text.is_empty()).then_some(Part::Text(text))
            } else {
                item.get("blob")
                    .and_then(Value::as_str)
                    .map(|blob| Part::InlineMedia {
                        mime: item.get("mimeType").and_then(Value::as_str),
                        b64_len: blob.len(),
                    })
            }
        })
        .peekable();
    while let Some(part) = parts.next() {
        if emitted {
            stdout.write_all(b"\n")?;
        }
        emitted = true;
        let followed_by_lf = parts.peek().is_some();
        let tail = match part {
            Part::Text(text) => text,
            Part::Saved(saved) => {
                let mime = saved["mimeType"]
                    .as_str()
                    .unwrap_or("application/octet-stream");
                let bytes = saved["bytes"].as_u64().unwrap_or(0);
                let path = saved["savedPath"].as_str().unwrap_or("");
                write_saved_media(stdout, "resource", mime, bytes, path)?;
                ""
            }
            Part::InlineMedia { mime, b64_len } => {
                write_inline_media_placeholder(stdout, "resource", mime, b64_len)?;
                ""
            }
        };
        let tail = if followed_by_lf {
            tail.strip_suffix('\r').unwrap_or(tail)
        } else {
            tail
        };
        write_safe_text(stdout, tail)?;
        ends_with_lf = tail.ends_with('\n');
    }
    if emitted && !ends_with_lf {
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

pub(crate) fn write_grep_text(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    value: &Value,
) -> std::io::Result<()> {
    if let Some(matches) = value.get("matches").and_then(Value::as_array) {
        for item in matches {
            let server = item.get("server").and_then(Value::as_str).unwrap_or("");
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let desc = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            write_single_line(stdout, server)?;
            stdout.write_all(b" / ")?;
            write_single_line(stdout, name)?;
            stdout.write_all(b"\t")?;
            write_single_line(stdout, desc)?;
            stdout.write_all(b"\n")?;
        }
    }
    if let Some(errors) = value.get("errors").and_then(Value::as_array) {
        for entry in errors {
            let server = entry.get("server").and_then(Value::as_str).unwrap_or("");
            let kind = entry
                .get("error")
                .and_then(|e| e.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("error");
            let message = entry
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("");
            stderr.write_all(b"mcpcli: grep ")?;
            write_single_line(stderr, server)?;
            stderr.write_all(b" [")?;
            write_single_line(stderr, kind)?;
            stderr.write_all(b"]: ")?;
            write_single_line(stderr, message)?;
            stderr.write_all(b"\n")?;
        }
    }
    Ok(())
}

struct JsonTerminalSafeWriter<'a, W: Write> {
    inner: &'a mut W,
    pending: [u8; 4],
    pending_len: usize,
}

impl<'a, W: Write> JsonTerminalSafeWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            pending: [0; 4],
            pending_len: 0,
        }
    }

    fn write_utf8_chunk(&mut self, text: &str) -> std::io::Result<()> {
        let mut start = 0usize;
        for (idx, ch) in text.char_indices() {
            if discovery::is_terminal_hazard(ch) {
                self.inner.write_all(&text.as_bytes()[start..idx])?;
                write!(self.inner, "\\u{:04x}", ch as u32)?;
                start = idx + ch.len_utf8();
            }
        }
        self.inner.write_all(&text.as_bytes()[start..])
    }

    fn finish(self) -> std::io::Result<()> {
        if self.pending_len > 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "incomplete UTF-8 sequence in JSON diagnostic",
            ));
        }
        Ok(())
    }
}

impl<W: Write> Write for JsonTerminalSafeWriter<'_, W> {
    fn write(&mut self, mut bytes: &[u8]) -> std::io::Result<usize> {
        let total = bytes.len();
        if self.pending_len > 0 {
            while self.pending_len < 4 && !bytes.is_empty() {
                self.pending[self.pending_len] = bytes[0];
                self.pending_len += 1;
                bytes = &bytes[1..];
                match std::str::from_utf8(&self.pending[..self.pending_len]) {
                    Ok(valid) => {
                        let s = valid;
                        let mut copy = [0u8; 4];
                        let len = s.len();
                        copy[..len].copy_from_slice(s.as_bytes());
                        self.pending_len = 0;
                        let text = std::str::from_utf8(&copy[..len]).expect("checked UTF-8");
                        self.write_utf8_chunk(text)?;
                        break;
                    }
                    Err(e) if e.error_len().is_none() => {}
                    Err(e) => return Err(std::io::Error::other(e)),
                }
            }
            if self.pending_len > 0 {
                return Ok(total);
            }
        }
        match std::str::from_utf8(bytes) {
            Ok(valid) => self.write_utf8_chunk(valid)?,
            Err(e) if e.error_len().is_none() => {
                let valid_len = e.valid_up_to();
                if valid_len > 0 {
                    let valid = std::str::from_utf8(&bytes[..valid_len]).expect("valid prefix");
                    self.write_utf8_chunk(valid)?;
                }
                let tail = &bytes[valid_len..];
                self.pending[..tail.len()].copy_from_slice(tail);
                self.pending_len = tail.len();
            }
            Err(e) => return Err(std::io::Error::other(e)),
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) fn write_diagnostic(
    stderr: &mut impl Write,
    error: &Failure,
    json_output: bool,
    diag_ctx: &DiagnosticContext,
) -> std::io::Result<()> {
    if json_output {
        #[derive(serde::Serialize)]
        struct Diagnostic<'a> {
            error: &'a Failure,
        }
        let mut safe = JsonTerminalSafeWriter::new(stderr);
        serde_json::to_writer(&mut safe, &Diagnostic { error }).map_err(std::io::Error::other)?;
        safe.finish()?;
        return writeln!(stderr);
    }

    stderr.write_all(b"error[")?;
    write_single_line(stderr, &error.kind)?;
    stderr.write_all(b"]: ")?;
    write_single_line(stderr, &error.message)?;
    if let Some(code) = error
        .rpc_error
        .as_deref()
        .and_then(|rpc| rpc.get("code"))
        .and_then(Value::as_i64)
    {
        write!(stderr, " (code={code})")?;
    }
    if error.outcome_unknown {
        stderr.write_all(b" (outcome_unknown=true)")?;
    }
    if let Some(task_id) = error
        .data
        .as_ref()
        .and_then(|d| d.get("taskId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        stderr.write_all(b" (taskId=")?;
        write_single_line(stderr, task_id)?;
        stderr.write_all(b")")?;
    }
    stderr.write_all(b"\n")?;

    if let Some(tail) = error
        .data
        .as_ref()
        .and_then(|d| d.get("stderr_tail"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        stderr.write_all(b"stderr_tail:\n")?;
        write_safe_text(stderr, tail)?;
        if !tail.ends_with('\n') {
            stderr.write_all(b"\n")?;
        }
    }

    if let Some(requests) = error
        .data
        .as_ref()
        .and_then(|d| d.get("inputRequests"))
        .filter(|v| !v.is_null())
    {
        stderr.write_all(b"input_requests:\n")?;
        write_text_json(stderr, requests)?;
        stderr.write_all(b"\n")?;
    }

    match error.kind.as_str() {
        "unknown_server" => {
            stderr.write_all(b"hint: run 'mcpcli catalog' to list configured servers\n")?;
        }
        "unknown_tool" => {
            if let Some(server) = diag_ctx.server.as_deref().filter(|s| !s.is_empty()) {
                stderr.write_all(b"hint: run 'mcpcli tools ")?;
                write_single_line(stderr, server)?;
                stderr.write_all(b" --summary'")?;
                if let Some(tool) = diag_ctx.tool.as_deref().filter(|s| !s.is_empty()) {
                    stderr.write_all(b" or 'mcpcli grep ")?;
                    write_single_line(stderr, tool)?;
                    stderr.write_all(b"'")?;
                }
                stderr.write_all(b"\n")?;
            }
        }
        "schema_mismatch" => {
            if let (Some(server), Some(tool)) = (
                diag_ctx.server.as_deref().filter(|s| !s.is_empty()),
                diag_ctx.tool.as_deref().filter(|s| !s.is_empty()),
            ) {
                stderr.write_all(b"hint: run 'mcpcli inspect ")?;
                write_single_line(stderr, server)?;
                stderr.write_all(b" ")?;
                write_single_line(stderr, tool)?;
                stderr.write_all(b"' to view the live schema\n")?;
            }
        }
        "mcp_protocol"
            if diag_ctx.is_call
                && error
                    .rpc_error
                    .as_deref()
                    .and_then(|rpc| rpc.get("code"))
                    .and_then(Value::as_i64)
                    == Some(-32602) =>
        {
            if let (Some(server), Some(tool)) = (
                diag_ctx.server.as_deref().filter(|s| !s.is_empty()),
                diag_ctx.tool.as_deref().filter(|s| !s.is_empty()),
            ) {
                stderr.write_all(b"hint: check parameter names and types with 'mcpcli inspect ")?;
                write_single_line(stderr, server)?;
                stderr.write_all(b" ")?;
                write_single_line(stderr, tool)?;
                stderr.write_all(b"'\n")?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    struct ByteByByteWriter(Vec<u8>);
    impl Write for ByteByByteWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.0.push(buf[0]);
            Ok(1)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_diagnostic_escapes_c1_osc52_del_and_bidi_into_valid_json() {
        let mut fail = Failure::new(
            4,
            "mcp_protocol",
            "osc52:\u{009d}52;c;c2VjcmV0\u{009c} csi:\u{009b}31m del:\u{007f} bidi:\u{202e}\u{2066}",
        );
        fail.rpc_error = Some(Arc::new(json!({
            "code": -32000,
            "message": "nested \u{009d}52;c;YWJj\u{0007} \u{061c}"
        })));

        let mut direct = Vec::new();
        write_diagnostic(&mut direct, &fail, true, &DiagnosticContext::default()).unwrap();
        let mut chunked = ByteByByteWriter(Vec::new());
        write_diagnostic(&mut chunked, &fail, true, &DiagnosticContext::default()).unwrap();
        assert_eq!(direct, chunked.0);

        let raw = String::from_utf8(direct).unwrap();
        assert!(raw.ends_with('\n'));
        assert!(raw.contains("\\u009d52;c;c2VjcmV0\\u009c"));
        assert!(raw.contains("\\u009b31m"));
        assert!(raw.contains("\\u007f"));
        assert!(raw.contains("\\u202e\\u2066"));
        assert!(raw.contains("\\u061c"));
        for forbidden in [
            '\u{007f}', '\u{009b}', '\u{009c}', '\u{009d}', '\u{061c}', '\u{202e}', '\u{2066}',
        ] {
            assert!(!raw.contains(forbidden), "raw stderr leaked {forbidden:?}");
        }

        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["error"]["message"], fail.message);
        assert_eq!(
            parsed["error"]["rpc_error"]["message"],
            "nested \u{009d}52;c;YWJj\u{0007} \u{061c}"
        );
    }

    #[test]
    fn task_get_preserves_generic_result_shapes_and_fields() {
        for result in [
            json!({"content": "finished report", "format": "text/plain"}),
            json!({"content": {"title": "Résumé", "body": ""}, "complete": false}),
            json!({"content": "", "structuredContent": {"count": 0}}),
            json!({"content": false, "structuredContent": {"count": 1}}),
            json!({"content": null, "structuredContent": null}),
            json!({"content": ["report line"], "format": "text/plain"}),
            json!({"content": [{"title": "report"}], "format": "report"}),
            json!({"content": ["caption", {"title": "report"}], "format": "report"}),
            json!({"content": [], "format": "text/plain"}),
            json!({"structuredContent": {"count": 1}, "format": "report"}),
            json!({"content": [{"type": "text", "text": 123}], "format": "report"}),
            json!({"content": [{"type": "text", "title": "report"}]}),
            json!({"content": [{"type": "image", "mimeType": "image/png"}]}),
            json!({"content": [{"type": "audio", "mimeType": "audio/wav", "data": 123}]}),
            json!({"content": [{"type": "resource", "resource": {"uri": 123, "text": "report"}}]}),
            json!({"content": [{"type": "resource_link", "uri": 123, "name": "report"}]}),
            json!({"content": [{"type": "text", "text": "report", "page": 1}]}),
            json!({"content": [{"type": "text", "text": "report", "page": 2}]}),
            json!({"content": [{"type": "text", "text": ""}]}),
            json!({"content": [{"type": "text", "text": "", "page": 1}]}),
            json!({"content": [{"type": "resource_link", "uri": "file:///a", "page": 1, "description": "desc"}]}),
            json!({"content": [{"type": "resource_link", "uri": "file:///a", "name": ""}]}),
            json!({"content": [{"type": "resource_link", "uri": "file:///a", "mimeType": ""}]}),
            json!({"content": [{"type": "resource", "page": 1, "resource": {"uri": "file:///a", "text": "ok"}}]}),
            json!({"content": [{"type": "resource", "resource": {"uri": "file:///a", "text": "ok", "size": 2}}]}),
            json!({"content": [{"type": "resource", "resource": {"uri": "file:///a", "mimeType": "", "text": "ok"}}]}),
            json!({"content": [{"type": "resource", "resource": {"uri": "file:///a", "text": "ok", "blob": null}}]}),
            json!({"content": [{"type": "image", "mimeType": "", "data": null}]}),
            json!({"content": [{"type": "audio", "mimeType": "audio/wav", "data": null}]}),
        ] {
            for inline_media in [false, true] {
                let mut output = Vec::new();
                write_task_get_text(
                    &mut output,
                    &json!({"taskId": "t-generic", "status": "completed", "result": result}),
                    inline_media,
                )
                .unwrap();
                let rendered = String::from_utf8(output).unwrap();
                let body = rendered
                    .strip_prefix("task t-generic [completed]\n\n")
                    .expect("the generic result must follow the task status");
                assert_eq!(serde_json::from_str::<Value>(body).unwrap(), result);
            }
        }
    }

    #[test]
    fn task_get_preserves_typed_result_fields_and_media_in_both_modes() {
        for structured in [json!({"count": 1}), Value::Null] {
            for inline_media in [false, true] {
                let mut image = json!({"type": "image", "mimeType": "image/png"});
                if inline_media {
                    image["data"] = json!("AQID");
                }
                let mut output = Vec::new();
                write_task_get_text(
                    &mut output,
                    &json!({
                        "taskId": "t-media",
                        "status": "completed",
                        "result": {
                            "content": [{"type": "text", "text": "report line"}, image],
                            "structuredContent": structured,
                            "format": "report",
                            "isError": false,
                            "_meta": null
                        },
                        "savedMedia": [{
                            "contentIndex": 1, "kind": "image", "mimeType": "image/png",
                            "bytes": 3, "savedPath": "/tmp/report.png"
                        }]
                    }),
                    inline_media,
                )
                .unwrap();
                let rendered = String::from_utf8(output).unwrap();
                let (body, fields) = rendered.split_once("\nResult fields:\n").unwrap();
                assert_eq!(body.matches("report line").count(), 1);
                if inline_media {
                    assert!(body.contains(
                        "[inline image image/png (4 base64 chars); pass --json for raw payload]"
                    ));
                    assert!(!rendered.contains("AQID"));
                } else {
                    assert!(body.contains("Saved image [image/png] (3 B): /tmp/report.png"));
                }
                let mut expected_fields =
                    json!({"format": "report", "isError": false, "_meta": null});
                if structured.is_null() {
                    expected_fields["structuredContent"] = Value::Null;
                } else {
                    let (_, value) = body.split_once("Structured content:\n").unwrap();
                    assert_eq!(serde_json::from_str::<Value>(value).unwrap(), structured);
                }
                assert_eq!(
                    serde_json::from_str::<Value>(fields).unwrap(),
                    expected_fields
                );
            }
        }
    }

    #[test]
    fn task_get_preserves_unknown_typed_blocks_and_remaining_fields() {
        let block = json!({"type": "report", "body": {"title": "Résumé", "complete": false}});
        let mut output = Vec::new();
        write_task_get_text(
            &mut output,
            &json!({
                "taskId": "t-report", "status": "completed",
                "result": {"content": [block], "format": "report"}
            }),
            false,
        )
        .unwrap();
        let rendered = String::from_utf8(output).unwrap();
        let (body, fields) = rendered.split_once("\nResult fields:\n").unwrap();
        let body = body.strip_prefix("task t-report [completed]\n\n").unwrap();
        assert_eq!(serde_json::from_str::<Value>(body).unwrap(), block);
        assert_eq!(
            serde_json::from_str::<Value>(fields).unwrap(),
            json!({"format": "report"})
        );
    }

    #[test]
    fn task_get_generic_inline_media_preserves_shape_without_raw_payloads() {
        let result = json!({
            "content": [
                "caption",
                {"type": "image", "mimeType": "image/png", "data": "AQID"},
                {"type": "audio", "mimeType": "audio/wav", "data": "BAUG"},
                {"type": "resource", "resource": {
                    "uri": "file:///report.bin", "mimeType": "application/octet-stream", "blob": "BwgJ"
                }}
            ],
            "format": "report",
            "structuredContent": {"type": "image", "data": "keep this value"},
            "extra": {"content": [{"type": "image", "data": "keep this too"}]}
        });
        let mut expected = result.clone();
        expected["content"][1]["data"] =
            json!("[inline image image/png (4 base64 chars); pass --json for raw payload]");
        expected["content"][2]["data"] =
            json!("[inline audio audio/wav (4 base64 chars); pass --json for raw payload]");
        expected["content"][3]["resource"]["blob"] = json!(
            "[inline resource application/octet-stream (4 base64 chars); pass --json for raw payload]"
        );
        let mut output = Vec::new();
        write_task_get_text(
            &mut output,
            &json!({"taskId": "t-inline", "status": "completed", "result": result}),
            true,
        )
        .unwrap();
        let rendered = String::from_utf8(output).unwrap();
        let body = rendered
            .strip_prefix("task t-inline [completed]\n\n")
            .unwrap();
        assert_eq!(serde_json::from_str::<Value>(body).unwrap(), expected);
    }

    #[test]
    fn task_get_generic_saved_media_keeps_result_and_complete_records() {
        let result = json!({
            "content": ["caption", {"type": "image", "mimeType": "image/png"}],
            "format": "report",
            "structuredContent": null
        });
        let saved = json!([{
            "contentIndex": 1, "kind": "image", "mimeType": "image/png",
            "bytes": 3, "savedPath": "/tmp/report.png"
        }]);
        let mut output = Vec::new();
        write_task_get_text(
            &mut output,
            &json!({"taskId": "t-saved", "status": "completed", "result": result, "savedMedia": saved}),
            false,
        )
        .unwrap();
        let rendered = String::from_utf8(output).unwrap();
        let (body, records) = rendered.split_once("\n\nSaved media:\n").unwrap();
        let body = body.strip_prefix("task t-saved [completed]\n\n").unwrap();
        assert_eq!(serde_json::from_str::<Value>(body).unwrap(), result);
        assert_eq!(serde_json::from_str::<Value>(records).unwrap(), saved);
    }

    #[test]
    fn task_get_media_extra_fields_preserve_saved_and_inline_placeholders() {
        for (result, saved) in [
            (
                json!({"content": [{"type": "image", "mimeType": "image/png", "page": 1}]}),
                json!([{"contentIndex": 0, "kind": "image", "mimeType": "image/png", "bytes": 3, "savedPath": "/tmp/p1.png"}]),
            ),
            (
                json!({"content": [{"type": "audio", "mimeType": "", "annotations": {"k": "v"}}]}),
                json!([{"contentIndex": 0, "kind": "audio", "mimeType": "audio/wav", "bytes": 4, "savedPath": "/tmp/a.wav"}]),
            ),
            (
                json!({"content": [{"type": "image", "mimeType": "image/png", "data": null}]}),
                json!([{"contentIndex": 0, "kind": "image", "mimeType": "image/png", "bytes": 3, "savedPath": "/tmp/null.png"}]),
            ),
            (
                json!({"content": [{"type": "resource", "resource": {"uri": "file:///r.bin", "mimeType": "application/octet-stream", "blob": null}}]}),
                json!([{"contentIndex": 0, "kind": "resource", "mimeType": "application/octet-stream", "bytes": 3, "savedPath": "/tmp/r.bin"}]),
            ),
        ] {
            let mut output = Vec::new();
            write_task_get_text(
                &mut output,
                &json!({"taskId": "t-saved-extra", "status": "completed", "result": result, "savedMedia": saved}),
                false,
            )
            .unwrap();
            let rendered = String::from_utf8(output).unwrap();
            let (body, records) = rendered.split_once("\n\nSaved media:\n").unwrap();
            let body = body
                .strip_prefix("task t-saved-extra [completed]\n\n")
                .unwrap();
            assert_eq!(serde_json::from_str::<Value>(body).unwrap(), result);
            assert_eq!(serde_json::from_str::<Value>(records).unwrap(), saved);
        }

        for (result, expected_placeholder_path, expected_placeholder) in [
            (
                json!({"content": [{"type": "image", "mimeType": "image/png", "data": "AQID", "page": 1}]}),
                "data",
                "[inline image image/png (4 base64 chars); pass --json for raw payload]",
            ),
            (
                json!({"content": [{"type": "audio", "mimeType": "", "data": "BAUG"}]}),
                "data",
                "[inline audio application/octet-stream (4 base64 chars); pass --json for raw payload]",
            ),
            (
                json!({"content": [{"type": "resource", "resource": {"uri": "file:///r.bin", "mimeType": "application/octet-stream", "blob": "BwgJ", "size": 3}}]}),
                "blob",
                "[inline resource application/octet-stream (4 base64 chars); pass --json for raw payload]",
            ),
        ] {
            let mut expected = result.clone();
            if expected_placeholder_path == "data" {
                expected["content"][0]["data"] = json!(expected_placeholder);
            } else {
                expected["content"][0]["resource"]["blob"] = json!(expected_placeholder);
            }
            let mut output = Vec::new();
            write_task_get_text(
                &mut output,
                &json!({"taskId": "t-inline-extra", "status": "completed", "result": result}),
                true,
            )
            .unwrap();
            let rendered = String::from_utf8(output).unwrap();
            let body = rendered
                .strip_prefix("task t-inline-extra [completed]\n\n")
                .unwrap();
            assert_eq!(serde_json::from_str::<Value>(body).unwrap(), expected);
        }
    }

    #[test]
    fn task_get_renders_structured_only_results_including_null() {
        for structured in [json!({"count": 0}), Value::Null] {
            let mut output = Vec::new();
            write_task_get_text(
                &mut output,
                &json!({
                    "taskId": "t-structured",
                    "status": "completed",
                    "result": {"structuredContent": structured}
                }),
                false,
            )
            .unwrap();
            let rendered = String::from_utf8(output).unwrap();
            let body = rendered
                .strip_prefix("task t-structured [completed]\n\nStructured content:\n")
                .expect("structured-only results must keep their text rendering");
            assert_eq!(serde_json::from_str::<Value>(body).unwrap(), structured);
        }
    }

    #[test]
    fn resource_grep_and_saved_text_fold_multiline_slots_and_skip_empty_resource_text() {
        let mut res_out = Vec::new();
        write_resources_list_text(
            &mut res_out,
            &json!({
                "pages": [{
                    "resources": [{
                        "uri": "file:///a\tb\nc",
                        "name": "title\r\nforged\tcol",
                        "mimeType": "text/plain]\nforged_row\tbad [x/y\u{202e}"
                    }]
                }]
            }),
        )
        .unwrap();
        let res_str = String::from_utf8(res_out).unwrap();
        assert_eq!(res_str.lines().count(), 1);
        assert_eq!(
            res_str,
            "file:///a b c\ttitle forged col [text/plain] forged_row bad [x/y\\u{202e}]\n"
        );

        let mut grep_out = Vec::new();
        let mut grep_err = Vec::new();
        write_grep_text(
            &mut grep_out,
            &mut grep_err,
            &json!({
                "matches": [{
                    "server": "srv\na",
                    "name": "tool\tb",
                    "description": "line1\r\nline2\tcol\u{202e}"
                }],
                "errors": [{
                    "server": "bad\nsrv",
                    "error": {"code": 4, "kind": "mcp\terr", "message": "boom\r\nspoof\u{009d}"}
                }]
            }),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(grep_out).unwrap(),
            "srv a / tool b\tline1 line2 col\\u{202e}\n"
        );
        assert_eq!(
            String::from_utf8(grep_err).unwrap(),
            "mcpcli: grep bad srv [mcp err]: boom spoof\\u{9d}\n"
        );

        // Empty text resource emits zero bytes on stdout.
        let mut empty_read = Vec::new();
        write_resource_read_text(
            &mut empty_read,
            &json!({
                "result": {"contents": [{"uri": "file:///empty.txt", "text": ""}]},
                "savedMedia": []
            }),
            false,
        )
        .unwrap();
        assert!(empty_read.is_empty());

        let mut saved_read = Vec::new();
        write_resource_read_text(
            &mut saved_read,
            &json!({
                "result": {"contents": [
                    {"uri": "file:///empty.txt", "text": ""},
                    {"uri": "file:///img.png", "mimeType": "image/png"}
                ]},
                "savedMedia": [{
                    "contentIndex": 1,
                    "kind": "resource",
                    "mimeType": "image/png]\nSaved fake [text/plain",
                    "bytes": 12,
                    "savedPath": "/tmp/m\n1.png"
                }]
            }),
            false,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(saved_read).unwrap(),
            "Saved resource [image/png] Saved fake [text/plain] (12 B): /tmp/m 1.png\n"
        );
    }
}
