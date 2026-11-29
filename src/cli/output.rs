use super::args::usage;
use anyhow::{Context, Result};
use mcpcli::{
    budget::{ByteBudget, Leased},
    discovery::{self, write_safe_text, write_saved_media, write_single_line, write_text_json},
    ipc::Failure,
    mcp::McpConnection,
    media::InflightBatch,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io::Write;

pub(crate) struct Output {
    pub(crate) value: Option<Value>,
    pub(crate) text: Option<String>,
    pub(crate) code: i32,
    pub(crate) diagnostic: Option<Failure>,
    pub(crate) connection: Option<McpConnection>,
    pub(crate) inflight: Option<InflightBatch>,
    pub(crate) lease: Option<mcpcli::budget::ByteLease>,
}
impl Output {
    pub(crate) fn json(value: Value) -> Self {
        Self {
            value: Some(value),
            text: None,
            code: 0,
            diagnostic: None,
            connection: None,
            inflight: None,
            lease: None,
        }
    }
    pub(crate) fn with_text(value: Value, text: String) -> Self {
        Self {
            value: Some(value),
            text: Some(text),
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
            text: None,
            code: failure.code,
            diagnostic: Some(failure),
            connection: None,
            inflight: None,
            lease: None,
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

pub(crate) struct ServerView<'a> {
    root: &'a Map<String, Value>,
    result: &'a Map<String, Value>,
}

impl serde::Serialize for ServerView<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.root.len()))?;
        for (key, value) in self.root {
            if key == "result" {
                map.serialize_entry(
                    key,
                    &discovery::ObjectWithout(self.result, &["instructions"]),
                )?;
            } else {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
    }
}

pub(crate) fn server_view(value: &Value) -> Result<ServerView<'_>> {
    let root = value.as_object().context("invalid server information")?;
    let result = root
        .get("result")
        .and_then(Value::as_object)
        .context("invalid MCP server result")?;
    Ok(ServerView { root, result })
}

pub(crate) fn write_server_text(stdout: &mut impl Write, value: &Value) -> std::io::Result<()> {
    let view = server_view(value).map_err(std::io::Error::other)?;
    write_text_json(stdout, &view)?;
    if let Some(instructions) = view.result.get("instructions").and_then(Value::as_str) {
        stdout.write_all(b"\n\nInstructions:\n")?;
        write_safe_text(stdout, instructions)?;
        if !instructions.is_empty() && !instructions.ends_with('\n') {
            stdout.write_all(b"\n")?;
        }
    } else {
        stdout.write_all(b"\n")?;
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
        first_line: bool,
    ) -> std::io::Result<()> {
        let parts = tools.enumerate().flat_map(|(index, tool)| {
            let name = tool["name"].as_str().unwrap_or("<unnamed>");
            let description = tool["description"]
                .as_str()
                .filter(|description| !description.is_empty())
                .and_then(|description| {
                    if first_line {
                        description
                            .lines()
                            .map(str::trim)
                            .find(|line| !line.is_empty())
                    } else {
                        Some(description)
                    }
                });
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
        render_tools(stdout, tools.iter(), true)
    } else {
        let tools = listed_tools(value).map_err(std::io::Error::other)?;
        render_tools(stdout, tools, false)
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

pub(crate) fn write_tool_text(
    stdout: &mut impl Write,
    result: &Value,
    inline_media: bool,
) -> std::io::Result<()> {
    let mut saved_by_index = BTreeMap::new();
    if !inline_media && let Some(entries) = result.get("savedMedia").and_then(Value::as_array) {
        for entry in entries {
            if let Some(index) = entry.get("contentIndex").and_then(Value::as_u64) {
                saved_by_index.insert(index as usize, entry);
            }
        }
    }
    let remote = if inline_media {
        result
    } else {
        &result["result"]
    };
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
    }
    let mut omitted = 0;
    let mut emitted = false;
    let mut ends_with_lf = false;
    let content = remote
        .get("content")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let mut parts = content
        .iter()
        .enumerate()
        .filter_map(|(index, block)| {
            if block["type"] == "text" {
                block["text"]
                    .as_str()
                    .filter(|text| !text.is_empty())
                    .map(Part::Text)
            } else if let Some(saved) = saved_by_index.get(&index) {
                Some(Part::Saved(saved))
            } else if block["type"] == "resource"
                && let Some(res) = block.get("resource").and_then(Value::as_object)
                && res.get("blob").is_none_or(Value::is_null)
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
            } else if block["type"] == "resource_link"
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
                omitted += 1;
                None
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
    if omitted > 0 {
        eprintln!(
            "mcpcli: {omitted} non-text content block(s) are available in default JSON output"
        );
    }
    if let Some(structured) = remote.get("structuredContent") {
        if !emitted {
            write_text_json(stdout, structured)?;
            emitted = true;
            ends_with_lf = false;
        } else {
            eprintln!("mcpcli: structuredContent is available in default JSON output");
        }
    }
    if emitted && !ends_with_lf {
        stdout.write_all(b"\n")?;
    }
    Ok(())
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
    let mut saved_by_index = BTreeMap::new();
    if !inline_media && let Some(entries) = result.get("savedMedia").and_then(Value::as_array) {
        for entry in entries {
            if let Some(index) = entry.get("contentIndex").and_then(Value::as_u64) {
                saved_by_index.insert(index as usize, entry);
            }
        }
    }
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
    }
    let mut omitted = 0usize;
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
            } else if item.get("blob").and_then(Value::as_str).is_some() {
                omitted += 1;
                None
            } else {
                None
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
        };
        let tail = if followed_by_lf {
            tail.strip_suffix('\r').unwrap_or(tail)
        } else {
            tail
        };
        write_safe_text(stdout, tail)?;
        ends_with_lf = tail.ends_with('\n');
    }
    if omitted > 0 {
        eprintln!("mcpcli: {omitted} binary resource item(s) are available in default JSON output");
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

pub(crate) fn write_diagnostic(stderr: &mut impl Write, error: &Failure) -> std::io::Result<()> {
    #[derive(serde::Serialize)]
    struct Diagnostic<'a> {
        error: &'a Failure,
    }
    let mut safe = JsonTerminalSafeWriter::new(stderr);
    serde_json::to_writer(&mut safe, &Diagnostic { error }).map_err(std::io::Error::other)?;
    safe.finish()?;
    writeln!(stderr)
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
        write_diagnostic(&mut direct, &fail).unwrap();
        let mut chunked = ByteByByteWriter(Vec::new());
        write_diagnostic(&mut chunked, &fail).unwrap();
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
