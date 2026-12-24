use serde::ser::SerializeMap;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Write};

pub const BUILTIN_SKILL_NAME: &str = "mcpcli";
pub const BUILTIN_SKILL_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const BUILTIN_SKILL_MD: &str = concat!(
    "---\n",
    "name: mcpcli\n",
    "description: Discover configured MCP servers and skills, search tools across servers, inspect tool schemas, call tools with KEY=VALUE, KEY:=VALUE, and KEY@= arguments, read MCP resources, manage async MCP tasks, and authenticate over OAuth.\n",
    "version: \"",
    env!("CARGO_PKG_VERSION"),
    "\"\n",
    "---\n\n",
    "# mcpcli\n\n",
    "Default output is compact, terminal-safe text on stdout (except `events stream`, which emits NDJSON). Pass `--json` for strict JSON output and JSON stderr diagnostics.\n\n",
    "## Discovery\n\n",
    "1. Run `mcpcli catalog` to preview the configured global `AGENTS.md` and list configured server descriptions and local skill metadata without starting servers; run `mcpcli agents` to read the full global `AGENTS.md` offline if not yet read, or `mcpcli search <query>` to filter configured servers and local skills offline.\n",
    "2. Run `mcpcli grep <pattern>` to search live tool names and descriptions across enabled servers.\n",
    "3. Run `mcpcli tools <server>` to list tool names and descriptions (text mode omits JSON schemas; use `mcpcli tools <server> --summary` for one-line descriptions and schema-free `--json`, or `--filter <substring>` to narrow results).\n",
    "4. Run `mcpcli inspect <server> <tool>` to read the full input and output schema before calling a tool.\n\n",
    "```bash\n",
    "mcpcli grep <pattern> [--server <server>]... [--connected-only] [--case-sensitive] [--limit <n>] [--refresh]\n",
    "```\n\n",
    "The daemon caches each server's tool catalog for 60s and clears it on `tools/list_changed`. Pass `--refresh` on `tools`, `inspect`, `call`, or `grep` to bypass the cache.\n\n",
    "## Schema gate\n\n",
    "Pin an expected tool snapshot or raw input schema file with `--schema <file>` on `inspect` or `call`:\n\n",
    "```bash\n",
    "mcpcli inspect <server> <tool> --schema tool.json\n",
    "mcpcli call <server> <tool> --schema tool.json --schema-mode exact query=rust\n",
    "```\n\n",
    "`--schema-mode` defaults to `compatible`, which allows backward-compatible changes such as new optional input fields or widening `integer` to `number`. Use `exact` for normalized deep equality. A mismatch exits with code `2` before sending `tools/call`.\n\n",
    "## Calling tools\n\n",
    "Pass arguments as positional pairs (`KEY=VALUE` for literal strings, `KEY:=VALUE` for strict JSON values, `KEY@=-` for raw UTF-8 stdin, `KEY@=PATH` for a raw UTF-8 file), or pass a full JSON object via `--args <json>`, `--args-file <path>`, or `--stdin`. At most one `KEY@=-` binding is allowed per call. Use `--` before keys that start with `-`:\n\n",
    "```bash\n",
    "mcpcli call <server> <tool> query=mcpcli limit:=10 enabled:=true\n",
    "mcpcli call <server> <tool> body@=- < prompt.txt\n",
    "mcpcli call <server> <tool> content@=README.md\n",
    "mcpcli call <server> <tool> -- -flag:=1\n",
    "```\n\n",
    "## Async MCP tasks\n\n",
    "`mcpcli call` polls `resultType: \"task\"` responses until completion by default. Use `--detach` to return the task handle immediately, then manage it with `tasks` (alias `task`):\n\n",
    "```bash\n",
    "mcpcli call <server> <tool> --detach query=long_job\n",
    "mcpcli tasks get <server> <task_id> --wait --max-timeout 60\n",
    "mcpcli tasks update <server> <task_id> --args '{\"confirm\":true}'\n",
    "mcpcli tasks cancel <server> <task_id>\n",
    "```\n\n",
    "## Resources\n\n",
    "List and read MCP resources with `resources` (alias `resource`). Binary blobs are saved to the media cache by default; pass `--inline-media` (with `--json` for raw base64 payloads) to keep media inline:\n\n",
    "```bash\n",
    "mcpcli resources list <server>\n",
    "mcpcli resources templates <server>\n",
    "mcpcli resources read <server> <uri> [--inline-media]\n",
    "```\n\n",
    "## Skills\n\n",
    "Omit `--server` to inspect local configured skills, or pass `--server <server>` to read remote skills exposed over MCP:\n\n",
    "```bash\n",
    "mcpcli skills list --server <server>\n",
    "mcpcli skills show --server <server> <name_or_uri>\n",
    "mcpcli skills files --server <server> [--dir <rel_dir>] <name_or_uri>\n",
    "mcpcli skills read --server <server> [--inline-media] <name_or_uri> <rel_path>\n",
    "mcpcli skills builtin\n",
    "```\n\n",
    "## OAuth\n\n",
    "Authenticate HTTP servers with `mcpcli auth login <server>`. Pass `--client-metadata-url <url>` for a Client ID Metadata Document (CIMD) in authorization-code flow, or `--grant client-credentials` for headless M2M tokens with `--client-secret-stdin` (or a configured `client_secret`) and an optional direct `--token-endpoint`:\n\n",
    "```bash\n",
    "mcpcli auth login <server> --client-metadata-url <url>\n",
    "mcpcli auth login <server> --grant client-credentials --client-id <id> --client-secret-stdin [--token-endpoint <url>]\n",
    "```\n\n",
    "## Exit codes\n\n",
    "| Code | Meaning |\n",
    "| --- | --- |\n",
    "| `0` | Success |\n",
    "| `1` | Internal or memory limit error |\n",
    "| `2` | CLI usage, configuration, argument, path, task ID, or schema mismatch error |\n",
    "| `3` | Tool completed with `isError: true` |\n",
    "| `4` | MCP protocol, skill integrity, task failure, or cancellation error |\n",
    "| `5` | Timeout |\n",
    "| `6` | Session lost or daemon protocol mismatch |\n",
);

/// Serialize selected fields by reference without cloning their values.
pub struct ObjectWithout<'a>(pub &'a Map<String, Value>, pub &'a [&'a str]);

impl serde::Serialize for ObjectWithout<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let count = self
            .0
            .keys()
            .filter(|key| !self.1.contains(&key.as_str()))
            .count();
        let mut map = serializer.serialize_map(Some(count))?;
        for (key, value) in self.0 {
            if !self.1.contains(&key.as_str()) {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
    }
}

fn is_primitive_schema_type(ty: &str) -> bool {
    matches!(
        ty,
        "string" | "integer" | "number" | "boolean" | "null" | "array" | "object"
    )
}

fn is_compact_property_key(key: &str) -> bool {
    !key.is_empty()
        && !key.ends_with('*')
        && !key
            .chars()
            .any(|c| c == ':' || c.is_whitespace() || is_terminal_hazard(c))
}

struct CompactInputSchema<'a> {
    properties: Option<&'a Map<String, Value>>,
    required: BTreeSet<&'a str>,
    additional_properties_false: bool,
}

impl<'a> CompactInputSchema<'a> {
    fn parse(schema: &'a Value) -> Option<Self> {
        let obj = schema.as_object()?;
        if !obj.keys().all(|k| {
            matches!(
                k.as_str(),
                "type" | "properties" | "required" | "additionalProperties" | "$schema"
            )
        }) {
            return None;
        }
        if obj.get("type").and_then(Value::as_str) != Some("object") {
            return None;
        }
        let additional_properties_false = match obj.get("additionalProperties") {
            None => false,
            Some(Value::Bool(b)) => !*b,
            Some(_) => return None,
        };
        let properties = match obj.get("properties") {
            None => None,
            Some(Value::Object(map)) => {
                if map.keys().any(|key| !is_compact_property_key(key)) {
                    return None;
                }
                Some(map)
            }
            Some(_) => return None,
        };
        let mut required = BTreeSet::new();
        if let Some(req_val) = obj.get("required") {
            let req_arr = req_val.as_array()?;
            for item in req_arr {
                let name = item.as_str()?;
                if !properties.is_some_and(|props| props.contains_key(name)) {
                    return None;
                }
                required.insert(name);
            }
        }
        Some(Self {
            properties,
            required,
            additional_properties_false,
        })
    }
}

struct CompactProperty<'a> {
    type_expr: String,
    default: Option<&'a Value>,
    description: Option<&'a str>,
}

impl<'a> CompactProperty<'a> {
    fn parse(prop: &'a Value) -> Option<Self> {
        let obj = prop.as_object()?;
        if !obj.keys().all(|k| {
            matches!(
                k.as_str(),
                "type" | "enum" | "default" | "description" | "items"
            )
        }) {
            return None;
        }

        let type_val = obj.get("type");
        let enum_val = obj.get("enum");
        let items_val = obj.get("items");

        let type_expr = match (type_val, enum_val) {
            (Some(ty), None) => match ty {
                Value::String(s) if is_primitive_schema_type(s) => {
                    if let Some(items) = items_val {
                        if s != "array" {
                            return None;
                        }
                        let items_obj = items.as_object()?;
                        if items_obj.len() != 1 {
                            return None;
                        }
                        let item_ty = items_obj.get("type").and_then(Value::as_str)?;
                        if !is_primitive_schema_type(item_ty) {
                            return None;
                        }
                        format!("array<{item_ty}>")
                    } else {
                        s.clone()
                    }
                }
                Value::Array(arr) if !arr.is_empty() => {
                    if items_val.is_some() {
                        return None;
                    }
                    let mut types: Vec<&str> = Vec::with_capacity(arr.len());
                    for elem in arr {
                        let s = elem.as_str()?;
                        if !is_primitive_schema_type(s) || types.contains(&s) {
                            return None;
                        }
                        types.push(s);
                    }
                    types.join("|")
                }
                _ => return None,
            },
            (None, Some(Value::Array(arr))) if !arr.is_empty() => {
                if items_val.is_some() {
                    return None;
                }
                let mut expr = String::from("enum(");
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        expr.push_str(", ");
                    }
                    let encoded = serde_json::to_string(item).ok()?;
                    expr.push_str(&encoded);
                }
                expr.push(')');
                expr
            }
            _ => return None,
        };

        let description = match obj.get("description") {
            None => None,
            Some(Value::String(s)) if !s.contains(['\n', '\r']) => Some(s.as_str()),
            Some(_) => return None,
        };

        Some(Self {
            type_expr,
            default: obj.get("default"),
            description,
        })
    }
}

fn write_compact_parameters(
    stdout: &mut impl Write,
    schema: &CompactInputSchema<'_>,
) -> io::Result<()> {
    let Some(properties) = schema.properties.filter(|props| !props.is_empty()) else {
        stdout.write_all(b"Parameters: (none)")?;
        if schema.additional_properties_false {
            stdout.write_all(b" (additionalProperties: false)")?;
        }
        return stdout.write_all(b"\n");
    };

    if schema.additional_properties_false {
        stdout.write_all(b"Parameters (additionalProperties: false):\n")?;
    } else {
        stdout.write_all(b"Parameters:\n")?;
    }

    let mut keys: Vec<&str> = properties.keys().map(String::as_str).collect();
    keys.sort_unstable();
    for key in keys {
        let prop = &properties[key];
        stdout.write_all(b"- ")?;
        write_single_line(stdout, key)?;
        if schema.required.contains(key) {
            stdout.write_all(b"*")?;
        }
        stdout.write_all(b": ")?;
        if let Some(compact) = CompactProperty::parse(prop) {
            write_single_line(stdout, &compact.type_expr)?;
            if let Some(default) = compact.default {
                stdout.write_all(b" = ")?;
                write_compact_text_json(stdout, default)?;
            }
            if let Some(description) = compact.description.filter(|d| !d.trim().is_empty()) {
                stdout.write_all(b" - ")?;
                write_single_line(stdout, description)?;
            }
        } else {
            write_compact_text_json(stdout, prop)?;
        }
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

/// Inspect exact schemas while retaining their existing owned payload.
pub fn write_tool(stdout: &mut impl Write, tool: &Value) -> io::Result<()> {
    let Some(object) = tool.as_object() else {
        write_text_json(stdout, tool)?;
        return writeln!(stdout);
    };
    let title = single_line(
        object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>"),
        128,
    );
    stdout.write_all(title.as_bytes())?;
    let mut emitted = !title.is_empty();
    let mut ends_with_lf = false;
    if let Some(description) = object
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        stdout.write_all(b"\n\n")?;
        write_safe_text(stdout, description)?;
        emitted = true;
        ends_with_lf = description.ends_with('\n');
    }
    if let Some(schema) = object.get("inputSchema") {
        stdout.write_all(if ends_with_lf { b"\n" } else { b"\n\n" })?;
        if let Some(compact) = CompactInputSchema::parse(schema) {
            write_compact_parameters(stdout, &compact)?;
            emitted = true;
            ends_with_lf = true;
        } else {
            stdout.write_all(b"Input schema:\n")?;
            write_compact_text_json(stdout, schema)?;
            emitted = true;
            ends_with_lf = false;
        }
    }
    if let Some(output_schema) = object.get("outputSchema") {
        stdout.write_all(if ends_with_lf { b"\n" } else { b"\n\n" })?;
        stdout.write_all(b"Output schema:\n")?;
        write_compact_text_json(stdout, output_schema)?;
        emitted = true;
        ends_with_lf = false;
    }
    let excluded = ["name", "description", "inputSchema", "outputSchema"];
    if object.keys().any(|key| !excluded.contains(&key.as_str())) {
        stdout.write_all(if ends_with_lf { b"\n" } else { b"\n\n" })?;
        stdout.write_all(b"Metadata:\n")?;
        write_compact_text_json(stdout, &ObjectWithout(object, &excluded))?;
        emitted = true;
        ends_with_lf = false;
    }
    if emitted && !ends_with_lf {
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

/// Match ASCII/C1 control codes and Unicode bidirectional overrides/isolates.
#[inline]
pub fn is_terminal_hazard(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Write borrowed text spans, escaping controls without a second full string.
pub fn write_safe_text(stdout: &mut impl Write, text: &str) -> io::Result<()> {
    let mut start = 0;
    for (index, character) in text.char_indices() {
        if character == '\r' && text.as_bytes().get(index + 1) == Some(&b'\n') {
            stdout.write_all(&text.as_bytes()[start..index])?;
            start = index + 1;
        } else if is_terminal_hazard(character) && !matches!(character, '\n' | '\t') {
            stdout.write_all(&text.as_bytes()[start..index])?;
            write!(stdout, "{}", character.escape_default())?;
            start = index + character.len_utf8();
        }
    }
    stdout.write_all(&text.as_bytes()[start..])
}

/// Write a single-line metadata slot by folding line/tab breaks to `' '` and escaping hazards.
pub fn write_single_line(stdout: &mut impl Write, text: &str) -> io::Result<()> {
    let mut pending_fold = false;
    let mut emitted_any = false;
    let mut prev_space = false;
    for character in text.chars() {
        if matches!(character, '\r' | '\n' | '\t' | '\u{2028}' | '\u{2029}') {
            pending_fold = emitted_any;
            continue;
        }
        if pending_fold && character == ' ' {
            continue;
        }
        if pending_fold {
            if !prev_space {
                stdout.write_all(b" ")?;
            }
            pending_fold = false;
        }
        if is_terminal_hazard(character) {
            write!(stdout, "{}", character.escape_default())?;
            prev_space = false;
        } else {
            let mut buf = [0u8; 4];
            stdout.write_all(character.encode_utf8(&mut buf).as_bytes())?;
            prev_space = character == ' ';
        }
        emitted_any = true;
    }
    Ok(())
}

/// Normalize a description into a single line of at most `max_chars` escaped scalar values.
pub fn truncate_single_line(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(text.len().min(max_chars));
    let mut count = 0usize;
    let mut space = false;
    let mut push = |c: char| {
        if c.is_whitespace() {
            space = count > 0;
            return true;
        }
        if space {
            if count >= max_chars {
                return false;
            }
            out.push(' ');
            count += 1;
            space = false;
        }
        if count >= max_chars {
            return false;
        }
        out.push(c);
        count += 1;
        true
    };
    for character in text.chars() {
        let keep = if matches!(character, '\r' | '\n' | '\t') {
            push(' ')
        } else if is_terminal_hazard(character) {
            character.escape_default().all(&mut push)
        } else {
            push(character)
        };
        if !keep {
            break;
        }
    }
    out
}

pub fn write_saved_media(
    stdout: &mut impl Write,
    kind: &str,
    mime: &str,
    bytes: u64,
    path: &str,
) -> io::Result<()> {
    stdout.write_all(b"Saved ")?;
    write_single_line(stdout, kind)?;
    stdout.write_all(b" [")?;
    write_single_line(stdout, mime)?;
    write!(stdout, "] ({bytes} B): ")?;
    write_single_line(stdout, path)
}

/// Preserve CRLF normalization when adjacent borrowed spans meet at a newline.
pub fn write_text_parts<'a>(
    stdout: &mut impl Write,
    parts: impl IntoIterator<Item = &'a str>,
) -> io::Result<()> {
    let mut parts = parts.into_iter().filter(|part| !part.is_empty()).peekable();
    let mut emitted = false;
    let mut ends_with_lf = false;
    while let Some(part) = parts.next() {
        let part = if parts.peek().is_some_and(|next| next.starts_with('\n')) {
            part.strip_suffix('\r').unwrap_or(part)
        } else {
            part
        };
        write_safe_text(stdout, part)?;
        emitted |= !part.is_empty();
        ends_with_lf = part.ends_with('\n');
    }
    if emitted && !ends_with_lf {
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

struct SafeWriter<'a, W>(&'a mut W);

impl<W: Write> Write for SafeWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Serde JSON writes complete UTF-8 string fragments and ASCII syntax.
        let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
        write_safe_text(self.0, text)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub fn write_text_json(stdout: &mut impl Write, value: &impl serde::Serialize) -> io::Result<()> {
    serde_json::to_writer_pretty(SafeWriter(stdout), value).map_err(io::Error::from)
}

pub fn write_compact_text_json<T: serde::Serialize + ?Sized>(
    out: &mut impl Write,
    value: &T,
) -> io::Result<()> {
    serde_json::to_writer(SafeWriter(out), value).map_err(io::Error::from)
}

/// Stop formatting once the preview is full, including across a list or error chain.
pub(crate) fn diagnostic_preview(
    render: impl FnOnce(&mut dyn fmt::Write) -> fmt::Result,
) -> String {
    struct Prefix(String);
    impl fmt::Write for Prefix {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            let remaining = 1024 - self.0.len();
            if text.len() > remaining {
                self.0
                    .push_str(&text[..text.floor_char_boundary(remaining)]);
                return Err(fmt::Error);
            }
            self.0.push_str(text);
            Ok(())
        }
    }

    let mut prefix = Prefix(String::new());
    if render(&mut prefix).is_err() {
        prefix.0.push('…');
    }
    prefix.0
}

pub fn safe_text(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\r' && characters.peek() == Some(&'\n') {
            continue;
        }
        if is_terminal_hazard(character) && !matches!(character, '\n' | '\t') {
            result.extend(character.escape_default());
        } else {
            result.push(character);
        }
    }
    result
}

pub fn summary_description(text: &str) -> Option<String> {
    let mut result = String::with_capacity(256 * 4 + '…'.len_utf8());
    for line in text.split_inclusive('\n') {
        let line = match line.strip_suffix('\n') {
            Some(line) => line.strip_suffix('\r').unwrap_or(line),
            None => line,
        };
        result.clear();
        let mut count = 0usize;
        let mut last_nonspace = 0usize;
        let mut truncated = false;
        let mut push = |character: char| {
            if count == 0 && character.is_whitespace() {
                return true;
            }
            count = count.saturating_add(1);
            if count <= 256 {
                result.push(character);
                if !character.is_whitespace() {
                    last_nonspace = result.len();
                }
            }
            count <= 256 || character.is_whitespace()
        };
        for character in line.chars() {
            let keep = if is_terminal_hazard(character) && character != '\t' {
                character.escape_default().all(&mut push)
            } else {
                push(character)
            };
            if !keep {
                truncated = true;
                break;
            }
        }
        if truncated {
            result.push('…');
        } else {
            result.truncate(last_nonspace);
        }
        if !result.is_empty() {
            result.shrink_to_fit();
            return Some(result);
        }
    }
    None
}

pub fn summarize_tool(mut tool: Value) -> Value {
    let Some(object) = tool.as_object_mut() else {
        return tool;
    };
    let mut summary = Map::new();
    if let Some(name) = object.remove("name").filter(Value::is_string) {
        summary.insert("name".into(), name);
    }
    if let Some(Value::String(description)) = object.remove("description")
        && let Some(description) = summary_description(&description)
    {
        summary.insert("description".into(), Value::String(description));
    }
    if let Some(annotations) = object.remove("annotations").filter(Value::is_object) {
        summary.insert("annotations".into(), annotations);
    }
    Value::Object(summary)
}

pub fn write_remote_skills_list(stdout: &mut impl Write, skills: &[Value]) -> io::Result<()> {
    for skill in skills {
        let frontmatter = skill.get("frontmatter").and_then(Value::as_object);
        let name = skill
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| {
                frontmatter
                    .and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        let uri = skill.get("uri").and_then(Value::as_str).unwrap_or("");
        let desc = skill
            .get("description")
            .and_then(Value::as_str)
            .or_else(|| {
                frontmatter
                    .and_then(|f| f.get("description"))
                    .and_then(Value::as_str)
            })
            .and_then(summary_description)
            .unwrap_or_default();
        write!(
            stdout,
            "{}\t{}\t",
            single_line(name, 256),
            single_line(uri, 2048),
        )?;
        write_single_line(stdout, &desc)?;
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

pub fn write_remote_skill_show(
    stdout: &mut impl Write,
    server: &str,
    uri: &str,
    dynamic: bool,
    content: &str,
) -> io::Result<()> {
    write!(
        stdout,
        "Origin: {} ({})",
        single_line(server, 256),
        single_line(uri, 2048)
    )?;
    if dynamic {
        stdout.write_all(b" [dynamic, unverified]")?;
    }
    stdout.write_all(b"\n\n")?;
    write_safe_text(stdout, content)?;
    if !content.is_empty() && !content.ends_with('\n') {
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

pub fn write_remote_skill_files(stdout: &mut impl Write, entries: &[Value]) -> io::Result<()> {
    for entry in entries {
        let label = entry
            .get("path")
            .and_then(Value::as_str)
            .or_else(|| entry.get("uri").and_then(Value::as_str))
            .unwrap_or("");
        stdout.write_all(single_line(label, 2048).as_bytes())?;
        if let Some(size) = entry.get("size").and_then(Value::as_u64) {
            write!(stdout, "\t{size}")?;
        }
        if let Some(extra) = entry
            .get("digest")
            .and_then(Value::as_str)
            .or_else(|| entry.get("mimeType").and_then(Value::as_str))
        {
            write!(stdout, "\t{}", single_line(extra, 256))?;
        }
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

pub fn write_task_status(
    stdout: &mut impl Write,
    task_id: &str,
    status: &str,
    status_message: Option<&str>,
) -> io::Result<()> {
    writeln!(
        stdout,
        "task {} [{}]",
        single_line(task_id, 512),
        single_line(status, 64)
    )?;
    if let Some(message) = status_message.filter(|m| !m.is_empty()) {
        write_safe_text(stdout, message)?;
        if !message.ends_with('\n') {
            stdout.write_all(b"\n")?;
        }
    }
    Ok(())
}

pub fn write_task_ack(stdout: &mut impl Write, task_id: &str) -> io::Result<()> {
    writeln!(stdout, "acknowledged {}", single_line(task_id, 512))
}

/// Format a single-line, terminal-safe, POSIX shell-copy-pasteable argument.
pub fn write_shell_arg(stdout: &mut impl Write, text: &str) -> io::Result<()> {
    let mut buf = Vec::with_capacity(text.len());
    write_single_line(&mut buf, text)?;
    let s = std::str::from_utf8(&buf).map_err(io::Error::other)?;
    if !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/' | b':'))
    {
        return stdout.write_all(s.as_bytes());
    }
    if s.starts_with('-') {
        stdout.write_all(b"-- ")?;
    }
    stdout.write_all(b"'")?;
    for (i, part) in s.split('\'').enumerate() {
        if i > 0 {
            stdout.write_all(b"'\\''")?;
        }
        stdout.write_all(part.as_bytes())?;
    }
    stdout.write_all(b"'")
}

pub fn write_daemon_status(stdout: &mut impl Write, value: &Value) -> io::Result<()> {
    let Some(obj) = value.as_object() else {
        write_text_json(stdout, value)?;
        return writeln!(stdout);
    };
    let Some(running) = obj.get("running").and_then(Value::as_bool) else {
        write_text_json(stdout, value)?;
        return writeln!(stdout);
    };
    let session = obj
        .get("session")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if !running {
        stdout.write_all(b"daemon stopped")?;
        if let Some(session) = session {
            stdout.write_all(b" (session ")?;
            write_single_line(stdout, session)?;
            stdout.write_all(b")")?;
        }
        return stdout.write_all(b"\n");
    }

    stdout.write_all(b"daemon running")?;
    let pid = obj.get("pid").and_then(Value::as_u64);
    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if pid.is_some() || session.is_some() || version.is_some() {
        stdout.write_all(b" (")?;
        let mut first = true;
        if let Some(pid) = pid {
            write!(stdout, "pid {pid}")?;
            first = false;
        }
        if let Some(session) = session {
            if !first {
                stdout.write_all(b", ")?;
            }
            stdout.write_all(b"session ")?;
            write_single_line(stdout, session)?;
            first = false;
        }
        if let Some(version) = version {
            if !first {
                stdout.write_all(b", ")?;
            }
            stdout.write_all(b"version ")?;
            write_single_line(stdout, version)?;
        }
        stdout.write_all(b")")?;
    }
    stdout.write_all(b"\n")?;

    let Some(servers) = obj
        .get("servers")
        .and_then(Value::as_object)
        .filter(|map| !map.is_empty())
    else {
        return stdout.write_all(b"servers: (none)\n");
    };
    stdout.write_all(b"servers:\n")?;
    let mut names: Vec<&str> = servers.keys().map(String::as_str).collect();
    names.sort_unstable();
    for name in names {
        let info = &servers[name];
        let state = info
            .get("state")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        stdout.write_all(b"- ")?;
        write_single_line(stdout, name)?;
        stdout.write_all(b": ")?;
        write_single_line(stdout, state)?;
        if let Some(calls) = info.get("calls").and_then(Value::as_u64) {
            write!(stdout, " (calls={calls})")?;
        }
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

pub fn write_daemon_stop(stdout: &mut impl Write, value: &Value) -> io::Result<()> {
    let Some(stopped) = value
        .as_object()
        .and_then(|obj| obj.get("stopped"))
        .and_then(Value::as_bool)
    else {
        write_text_json(stdout, value)?;
        return writeln!(stdout);
    };
    stdout.write_all(if stopped {
        b"daemon stopped\n"
    } else {
        b"daemon not running\n"
    })
}

pub fn write_daemon_reload(stdout: &mut impl Write, value: &Value) -> io::Result<()> {
    let Some(obj) = value.as_object() else {
        write_text_json(stdout, value)?;
        return writeln!(stdout);
    };
    let Some(reloaded) = obj.get("reloaded").and_then(Value::as_bool) else {
        write_text_json(stdout, value)?;
        return writeln!(stdout);
    };
    stdout.write_all(if reloaded {
        b"daemon reloaded\n"
    } else {
        b"daemon unchanged (config already up to date)\n"
    })?;
    for label in ["added", "modified", "disabled", "removed", "unchanged"] {
        let Some(items) = obj.get(label).and_then(Value::as_array) else {
            continue;
        };
        let mut names = items.iter().filter_map(Value::as_str).peekable();
        if names.peek().is_none() {
            continue;
        }
        stdout.write_all(label.as_bytes())?;
        stdout.write_all(b": ")?;
        for (i, name) in names.enumerate() {
            if i > 0 {
                stdout.write_all(b", ")?;
            }
            write_single_line(stdout, name)?;
        }
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

pub fn write_server_reset(stdout: &mut impl Write, value: &Value) -> io::Result<()> {
    let Some(obj) = value.as_object() else {
        write_text_json(stdout, value)?;
        return writeln!(stdout);
    };
    let Some(server) = obj
        .get("server")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        write_text_json(stdout, value)?;
        return writeln!(stdout);
    };
    stdout.write_all(b"reset ")?;
    write_single_line(stdout, server)?;
    if let Some(state) = obj
        .get("state")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        stdout.write_all(b" (state: ")?;
        write_single_line(stdout, state)?;
        stdout.write_all(b")")?;
    }
    stdout.write_all(b"\n")
}

pub fn write_task_cancelled(stdout: &mut impl Write, task_id: &str) -> io::Result<()> {
    writeln!(stdout, "cancelled {}", single_line(task_id, 512))
}

fn single_line(text: &str, limit: usize) -> String {
    let mut result = String::new();
    let mut count = 0;
    let mut space = false;
    let mut push = |character: char| {
        if character.is_whitespace() {
            space = count > 0;
            return true;
        }
        if space {
            if count == limit {
                return false;
            }
            result.push(' ');
            count += 1;
            space = false;
        }
        if count == limit {
            return false;
        }
        result.push(character);
        count += 1;
        true
    };
    let mut characters = text.chars().peekable();
    let mut truncated = false;
    while let Some(character) = characters.next() {
        if character == '\r' && characters.peek() == Some(&'\n') {
            continue;
        }
        let complete = if is_terminal_hazard(character) && !matches!(character, '\n' | '\t') {
            character.escape_default().all(&mut push)
        } else {
            push(character)
        };
        if !complete {
            truncated = true;
            break;
        }
    }
    if truncated {
        result.push('…');
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn render_tool(tool: &Value) -> String {
        let mut bytes = Vec::new();
        write_tool(&mut bytes, tool).unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn inspect_preserves_exact_complex_schema_and_other_metadata() {
        let schema = json!({"type":"object","properties":{"fooBar":{"$ref":"#/$defs/item"},"foo_bar":{"type":["string","null"]}},"$defs":{"item":{"oneOf":[{"type":"integer"},{"type":"string"}]}}});
        let tool = json!({"name":"complex","description":"Works with complex values.","inputSchema":schema,"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true},"_meta":{"vendor":"value"}});
        let rendered = render_tool(&tool);
        assert!(rendered.contains(&format!(
            "\n\nInput schema:\n{}\n\nOutput schema:\n{{\"type\":\"object\"}}\n\nMetadata:\n",
            serde_json::to_string(&schema).unwrap()
        )));
        assert!(rendered.contains("readOnlyHint"));
        assert!(rendered.contains("vendor"));
        assert!(!rendered.contains("--foo-bar"));
        // outputSchema is rendered in its own section, not duplicated in Metadata.
        let metadata_section = rendered.split("\n\nMetadata:\n").nth(1).unwrap();
        assert!(!metadata_section.contains("outputSchema"));
    }

    #[test]
    fn write_compact_text_json_is_single_line_and_escapes_hazards() {
        let value = json!({
            "text": "line1\nline2\u{1b}[31m\u{85}\u{202e}rtl",
            "n": 42
        });
        let mut out = Vec::new();
        write_compact_text_json(&mut out, &value).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(!rendered.contains('\n'));
        assert!(!rendered.contains('\r'));
        assert!(!rendered.contains('\u{1b}'));
        assert!(!rendered.contains('\u{85}'));
        assert!(!rendered.contains('\u{202e}'));
        assert!(rendered.contains("\\u001b[31m"));
        assert!(rendered.contains("\\u{85}"));
        assert!(rendered.contains("\\u{202e}"));
        assert!(rendered.contains("\"n\":42"));
    }

    #[test]
    fn inspect_renders_compact_parameters_and_property_variants() {
        let tool = json!({
            "name": "search_docs",
            "description": "Search indexed documents.\n",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "required": ["query", "tags"],
                "properties": {
                    "z_mode": {
                        "enum": ["fast", "accurate", 2, null],
                        "default": "fast",
                        "description": "Search\tmode\u{202e}!"
                    },
                    "query": {
                        "type": "string",
                        "description": "Search query"
                    },
                    "limit": {
                        "type": "integer",
                        "default": 10
                    },
                    "tags": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Filter tags"
                    },
                    "raw_list": {
                        "type": "array"
                    },
                    "cursor": {
                        "type": ["string", "null"],
                        "default": null,
                        "description": ""
                    }
                }
            },
            "outputSchema": {"type": "object", "properties": {"count": {"type": "integer"}}}
        });
        let rendered = render_tool(&tool);
        let expected = concat!(
            "search_docs\n\n",
            "Search indexed documents.\n\n",
            "Parameters (additionalProperties: false):\n",
            "- cursor: string|null = null\n",
            "- limit: integer = 10\n",
            "- query*: string - Search query\n",
            "- raw_list: array\n",
            "- tags*: array<string> - Filter tags\n",
            "- z_mode: enum(\"fast\", \"accurate\", 2, null) = \"fast\" - Search mode\\u{202e}!\n\n",
            "Output schema:\n",
            "{\"properties\":{\"count\":{\"type\":\"integer\"}},\"type\":\"object\"}\n",
        );
        assert_eq!(rendered, expected);
    }

    #[test]
    fn inspect_renders_empty_parameters_and_omits_empty_description() {
        let tool = json!({
            "name": "ping",
            "description": "",
            "inputSchema": {"type": "object"}
        });
        assert_eq!(render_tool(&tool), "ping\n\nParameters: (none)\n");

        let strict_empty = json!({
            "name": "ping_strict",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": false
            }
        });
        assert_eq!(
            render_tool(&strict_empty),
            "ping_strict\n\nParameters: (none) (additionalProperties: false)\n"
        );

        let open_empty = json!({
            "name": "ping_open",
            "inputSchema": {
                "type": "object",
                "additionalProperties": true
            }
        });
        assert_eq!(
            render_tool(&open_empty),
            "ping_open\n\nParameters: (none)\n"
        );
    }

    #[test]
    fn inspect_falls_back_to_input_schema_when_top_level_ineligible() {
        let ineligible_schemas = [
            json!({"type": "string"}),
            json!({"properties": {"a": {"type": "string"}}}),
            json!({"type": "object", "additionalProperties": {"type": "string"}}),
            json!({"type": "object", "properties": "not-an-object"}),
            json!({"type": "object", "required": ["ghost"]}),
            json!({"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a", "ghost"]}),
            json!({"type": "object", "properties": {"a": {"type": "string"}}, "required": [123]}),
            json!({"type": "object", "title": "SearchInput", "properties": {}}),
            json!({"type": "object", "oneOf": [{"required": ["a"]}]}),
            json!({"type": "object", "minProperties": 1}),
            json!({"type": "object", "properties": {"bad\tkey": {"type": "string"}}}),
            json!({"type": "object", "properties": {"bad\nkey": {"type": "string"}}}),
            json!({"type": "object", "properties": {"bad\rkey": {"type": "string"}}}),
            json!({"type": "object", "properties": {"bad\u{1b}key": {"type": "string"}}}),
        ];
        for schema in ineligible_schemas {
            let tool = json!({"name": "t", "inputSchema": schema});
            let rendered = render_tool(&tool);
            assert_eq!(
                rendered,
                format!(
                    "t\n\nInput schema:\n{}\n",
                    serde_json::to_string(&schema).unwrap()
                ),
                "expected fallback for schema {schema}"
            );
        }

        let bidi_schema =
            json!({"type": "object", "properties": {"bad\u{202e}key": {"type": "string"}}});
        let bidi_tool = json!({"name": "t", "inputSchema": bidi_schema});
        assert_eq!(
            render_tool(&bidi_tool),
            "t\n\nInput schema:\n{\"properties\":{\"bad\\u{202e}key\":{\"type\":\"string\"}},\"type\":\"object\"}\n"
        );
    }

    #[test]
    fn inspect_preserves_parameter_names_ending_with_required_marker() {
        let schema = json!({
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "query*": {"type": "string"}
            },
            "required": ["query"]
        });
        let tool = json!({"name": "search", "inputSchema": schema});
        let rendered = render_tool(&tool);
        let fallback = rendered
            .strip_prefix("search\n\nInput schema:\n")
            .expect("a literal trailing star must preserve the full schema");
        assert_eq!(serde_json::from_str::<Value>(fallback).unwrap(), schema);
    }

    #[test]
    fn inspect_rejects_ambiguous_or_whitespace_property_keys_and_keeps_normal_keys_compact() {
        // Separator collision pair must render differently, with colon-bearing key falling back.
        let compact_tool = json!({
            "name": "collide",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "x": {"type": "string", "description": "y: integer"}
                }
            }
        });
        let colliding_schema = json!({
            "type": "object",
            "properties": {
                "x: string - y": {"type": "integer"}
            }
        });
        let colliding_tool = json!({"name": "collide", "inputSchema": colliding_schema});
        let rendered_compact = render_tool(&compact_tool);
        let rendered_colliding = render_tool(&colliding_tool);
        assert_ne!(rendered_compact, rendered_colliding);
        assert_eq!(
            rendered_compact,
            "collide\n\nParameters:\n- x: string - y: integer\n"
        );
        let fallback = rendered_colliding
            .strip_prefix("collide\n\nInput schema:\n")
            .expect("colon-bearing key must fall back to Input schema");
        assert_eq!(
            serde_json::from_str::<Value>(fallback).unwrap(),
            colliding_schema
        );

        for bad_key in ["", " a", "a ", "a b", "a\u{00a0}b", "a:b"] {
            let schema = json!({
                "type": "object",
                "properties": {
                    bad_key: {"type": "string"}
                }
            });
            let tool = json!({"name": "t", "inputSchema": schema});
            let rendered = render_tool(&tool);
            let fallback = rendered
                .strip_prefix("t\n\nInput schema:\n")
                .unwrap_or_else(|| panic!("expected fallback for key {bad_key:?}, got {rendered}"));
            assert_eq!(serde_json::from_str::<Value>(fallback).unwrap(), schema);
        }

        let normal_tool = json!({
            "name": "normal",
            "inputSchema": {
                "type": "object",
                "required": ["a_b"],
                "properties": {
                    "a_b": {"type": "string"},
                    "a-b": {"type": "integer"},
                    "a.b": {"type": "boolean"},
                    "$id": {"type": "string"}
                }
            }
        });
        assert_eq!(
            render_tool(&normal_tool),
            concat!(
                "normal\n\n",
                "Parameters:\n",
                "- $id: string\n",
                "- a-b: integer\n",
                "- a.b: boolean\n",
                "- a_b*: string\n",
            )
        );
    }

    #[test]
    fn inspect_omits_separator_for_tab_and_whitespace_only_descriptions() {
        let tool = json!({
            "name": "tabs",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tab_only": {"type": "string", "description": "\t"},
                    "tabs_and_spaces": {"type": "integer", "default": 5, "description": " \t  \t "}
                }
            }
        });
        assert_eq!(
            render_tool(&tool),
            concat!(
                "tabs\n\n",
                "Parameters:\n",
                "- tab_only: string\n",
                "- tabs_and_spaces: integer = 5\n",
            )
        );
    }

    #[test]
    fn inspect_falls_back_per_property_when_property_ineligible() {
        let tool = json!({
            "name": "mixed",
            "inputSchema": {
                "type": "object",
                "required": ["constrained", "multiline"],
                "properties": {
                    "ok": {"type": "boolean", "default": false},
                    "constrained": {"type": "integer", "minimum": 1, "maximum": 100},
                    "both_type_and_enum": {"type": "string", "enum": ["a", "b"]},
                    "neither": {"description": "untyped"},
                    "empty_enum": {"enum": []},
                    "dup_union": {"type": ["string", "string"]},
                    "bad_items_on_str": {"type": "string", "items": {"type": "string"}},
                    "bad_items_on_union": {"type": ["array", "null"], "items": {"type": "string"}},
                    "extra_items_key": {"type": "array", "items": {"type": "string", "minLength": 1}},
                    "multiline": {"type": "string", "description": "line 1\nline 2"},
                    "cr_desc": {"type": "string", "description": "line 1\rline 2"}
                }
            }
        });
        let rendered = render_tool(&tool);
        assert!(rendered.starts_with("mixed\n\nParameters:\n"));
        assert!(rendered.contains("- ok: boolean = false\n"));
        assert!(
            rendered
                .contains("- constrained*: {\"maximum\":100,\"minimum\":1,\"type\":\"integer\"}\n")
        );
        assert!(
            rendered
                .contains("- both_type_and_enum: {\"enum\":[\"a\",\"b\"],\"type\":\"string\"}\n")
        );
        assert!(rendered.contains("- neither: {\"description\":\"untyped\"}\n"));
        assert!(rendered.contains("- empty_enum: {\"enum\":[]}\n"));
        assert!(rendered.contains("- dup_union: {\"type\":[\"string\",\"string\"]}\n"));
        assert!(rendered.contains(
            "- bad_items_on_str: {\"items\":{\"type\":\"string\"},\"type\":\"string\"}\n"
        ));
        assert!(rendered.contains("- bad_items_on_union: {\"items\":{\"type\":\"string\"},\"type\":[\"array\",\"null\"]}\n"));
        assert!(rendered.contains("- extra_items_key: {\"items\":{\"minLength\":1,\"type\":\"string\"},\"type\":\"array\"}\n"));
        assert!(
            rendered.contains(
                "- multiline*: {\"description\":\"line 1\\nline 2\",\"type\":\"string\"}\n"
            )
        );
        assert!(
            rendered
                .contains("- cr_desc: {\"description\":\"line 1\\rline 2\",\"type\":\"string\"}\n")
        );
    }

    #[test]
    fn bounded_name_rendering_preserves_whitespace_and_escape_truncation() {
        for name in [
            "  one\t two\r\n  three  ",
            "é\u{85}  😀\r",
            "one\u{a0}two",
            "",
            "  ",
        ] {
            let expected = safe_text(name)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            for limit in [0, 1, 5, 128] {
                let mut chars = expected.chars();
                let mut shortened: String = chars.by_ref().take(limit).collect();
                if chars.next().is_some() {
                    shortened.push('…');
                }
                assert_eq!(single_line(name, limit), shortened);
            }
        }
        assert_eq!(
            single_line(&"name".repeat(64 << 10), 128).chars().count(),
            129
        );
    }

    #[test]
    fn safe_text_preserves_crlf_lines_while_escaping_bare_cr() {
        assert_eq!(safe_text("one\r\ntwo\r\n"), "one\ntwo\n");
        assert_eq!(safe_text("spoof\roverwrite"), "spoof\\roverwrite");
        assert_eq!(safe_text("mixed\r\r\nline"), "mixed\\r\nline");
    }

    #[test]
    fn summary_bounds_work_before_normalizing_long_descriptions() {
        assert_eq!(
            summary_description(&format!("word{}\nignored", " ".repeat(64 << 10))),
            Some("word".into())
        );
        assert_eq!(
            summary_description(&format!("word{}end", " ".repeat(64 << 10))),
            Some(format!("word{}…", " ".repeat(252)))
        );
        assert_eq!(summary_description("\u{85}\nnext"), Some("\\u{85}".into()));
        assert_eq!(
            summary_description("\r\n\t \nlast\r"),
            Some("last\\r".into())
        );
        assert_eq!(
            summary_description(&"😀".repeat(64 << 10))
                .unwrap()
                .chars()
                .count(),
            257
        );
    }

    #[test]
    fn summarize_tool_projects_first_non_empty_line_and_annotations() {
        let long_line = "😀".repeat(260);
        let tool = json!({
            "name": "search_docs",
            "description": format!("\n  \r\n  {long_line}\nSecond line ignored"),
            "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "_meta": {"internal": 1}
        });
        let summary = summarize_tool(tool);
        assert_eq!(summary["name"], "search_docs");
        let desc = summary["description"].as_str().unwrap();
        assert_eq!(desc.chars().count(), 257);
        assert!(desc.ends_with('…'));
        assert_eq!(
            summary["annotations"],
            json!({"readOnlyHint": true, "openWorldHint": false})
        );
        assert!(summary.get("inputSchema").is_none());
        assert!(summary.get("_meta").is_none());

        let blank_desc = summarize_tool(json!({
            "name": "noop",
            "description": "  \r\n\t  ",
            "inputSchema": {}
        }));
        assert_eq!(blank_desc, json!({"name": "noop"}));

        let control_desc = summarize_tool(json!({
            "name": "ctrl",
            "description": "first\u{1b}[31mred\rnext\nsecond"
        }));
        assert_eq!(control_desc["description"], "first\\u{1b}[31mred\\rnext");
    }

    #[test]
    fn builtin_skill_guide_has_frontmatter_version_and_core_commands() {
        assert!(BUILTIN_SKILL_MD.starts_with("---\nname: mcpcli\n"));
        assert!(BUILTIN_SKILL_MD.contains(BUILTIN_SKILL_VERSION));
        for needle in [
            "catalog",
            "mcpcli agents",
            "mcpcli search",
            "mcpcli grep <pattern>",
            "--connected-only",
            "--case-sensitive",
            "--limit",
            "--refresh",
            "60s",
            "tools <server> --summary",
            "--filter",
            "inspect <server> <tool> --schema",
            "--json",
            "KEY=VALUE",
            "KEY:=VALUE",
            "KEY@=-",
            "KEY@=PATH",
            "--detach",
            "tasks get",
            "tasks update",
            "tasks cancel",
            "resources list <server>",
            "resources templates <server>",
            "resources read <server> <uri> [--inline-media]",
            "alias `resource`",
            "skills list --server",
            "--client-metadata-url",
            "--grant client-credentials",
            "--client-id",
            "--client-secret-stdin",
            "--token-endpoint",
            "| `0` |",
            "| `6` |",
        ] {
            assert!(BUILTIN_SKILL_MD.contains(needle), "missing {needle}");
        }
        assert!(!BUILTIN_SKILL_MD.contains("--text"));
        assert!(BUILTIN_SKILL_MD.is_ascii());
        assert!(!BUILTIN_SKILL_MD.contains('—'));
        assert!(!BUILTIN_SKILL_MD.contains('–'));
    }

    #[test]
    fn remote_skill_and_task_text_renderers_escape_control_chars() {
        let mut out = Vec::new();
        write_remote_skills_list(
            &mut out,
            &[json!({
                "name": "demo\u{1b}[31m",
                "uri": "skill://demo/SKILL.md\r",
                "description": "first\u{1b}[0m line\nsecond"
            })],
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "demo\\u{1b}[31m\tskill://demo/SKILL.md\\r\tfirst\\u{1b}[0m line\n"
        );

        let mut out = Vec::new();
        write_remote_skills_list(
            &mut out,
            &[json!({
                "name": "tsv-safe",
                "uri": "skill://tsv/SKILL.md",
                "description": "col1\tcol2\u{2028}col3\u{2029}col4"
            })],
        )
        .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(!rendered.contains('\u{2028}') && !rendered.contains('\u{2029}'));
        assert_eq!(
            rendered
                .trim_end_matches('\n')
                .split('\t')
                .collect::<Vec<_>>(),
            vec!["tsv-safe", "skill://tsv/SKILL.md", "col1 col2 col3 col4"]
        );

        let mut out = Vec::new();
        write_remote_skill_show(
            &mut out,
            "srv",
            "skill://demo/SKILL.md",
            true,
            "body\u{1b}[31m\r\nnext",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Origin: srv (skill://demo/SKILL.md) [dynamic, unverified]\n\nbody\\u{1b}[31m\nnext\n"
        );

        let mut out = Vec::new();
        write_remote_skill_files(
            &mut out,
            &[json!({"path": "refs/a.md", "size": 42, "digest": "sha256:abc"})],
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "refs/a.md\t42\tsha256:abc\n"
        );

        let mut out = Vec::new();
        write_task_status(&mut out, "t-1", "failed", Some("boom\u{1b}[31m")).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "task t-1 [failed]\nboom\\u{1b}[31m\n"
        );

        let mut out = Vec::new();
        write_task_ack(&mut out, "t-1").unwrap();
        write_task_cancelled(&mut out, "t-2").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "acknowledged t-1\ncancelled t-2\n"
        );
    }

    #[test]
    fn bidi_and_c1_hazards_are_escaped_and_single_line_helpers_fold_breaks() {
        let bidi_chars = [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ];
        for ch in bidi_chars {
            assert!(is_terminal_hazard(ch), "expected Bidi hazard for {ch:?}");
            let input = format!("pre{ch}post");
            let escaped = safe_text(&input);
            assert!(!escaped.contains(ch));
            assert!(escaped.contains(&ch.escape_default().to_string()));

            let mut buf = Vec::new();
            write_safe_text(&mut buf, &input).unwrap();
            assert_eq!(String::from_utf8(buf).unwrap(), escaped);

            let summary = summary_description(&input).unwrap();
            assert!(!summary.contains(ch));
            assert_eq!(single_line(&input, 64), escaped);

            let mut json_buf = Vec::new();
            write_text_json(&mut json_buf, &json!({"k": input})).unwrap();
            let rendered_json = String::from_utf8(json_buf).unwrap();
            assert!(!rendered_json.contains(ch));
        }

        let mut line = Vec::new();
        write_single_line(&mut line, "\r\nalpha\n  beta\tgamma\r\u{202e}end\n").unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "alpha beta gamma \\u{202e}end"
        );

        let mut saved = Vec::new();
        write_saved_media(
            &mut saved,
            "image\nspoof",
            "image/png]\nSaved fake [text/plain",
            42,
            "/tmp/dir\r\nfile\u{202e}.png",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(saved).unwrap(),
            "Saved image spoof [image/png] Saved fake [text/plain] (42 B): /tmp/dir file\\u{202e}.png"
        );

        let huge = format!("head\r\n\t{}\u{202e}", "x".repeat(16 << 20));
        let truncated = truncate_single_line(&huge, 256);
        assert_eq!(truncated.chars().count(), 256);
        assert!(truncated.starts_with("head x"));
        assert!(!truncated.contains(['\r', '\n', '\t', '\u{202e}']));
        assert!(truncated.capacity() <= 1024);
    }

    #[test]
    fn write_shell_arg_formats_safe_quoted_dash_and_hazard_inputs() {
        let fmt = |text: &str| {
            let mut out = Vec::new();
            write_shell_arg(&mut out, text).unwrap();
            String::from_utf8(out).unwrap()
        };

        assert_eq!(fmt("click"), "click");
        assert_eq!(fmt("a_b.c-d/e:f0"), "a_b.c-d/e:f0");
        assert_eq!(fmt("pull request"), "'pull request'");
        assert_eq!(fmt("-flag"), "-- '-flag'");
        assert_eq!(fmt("-a'b"), "-- '-a'\\''b'");
        assert_eq!(fmt("a'b"), "'a'\\''b'");
        assert_eq!(fmt(""), "''");
        assert_eq!(fmt("\t\r\n"), "''");
        assert_eq!(fmt("   "), "'   '");
        assert_eq!(
            fmt("foo\u{1b}[31mbar\u{202e}baz\nnext"),
            "'foo\\u{1b}[31mbar\\u{202e}baz next'"
        );
    }

    #[test]
    fn daemon_and_reset_formatters_render_compact_text_and_fall_back_safely() {
        type Formatter = fn(&mut Vec<u8>, &Value) -> io::Result<()>;
        let render = |f: Formatter, value: &Value| {
            let mut out = Vec::new();
            f(&mut out, value).unwrap();
            String::from_utf8(out).unwrap()
        };

        // write_daemon_status: running with meta and mixed server states
        let running = json!({
            "running": true,
            "pid": 1234,
            "session": "default",
            "version": "0.12.0",
            "servers": {
                "zeta": {"state": "busy"},
                "alpha": {"state": "connected", "calls": 5},
                "beta": {"state": "disabled", "calls": 0},
                "gamma": {}
            }
        });
        assert_eq!(
            render(write_daemon_status, &running),
            concat!(
                "daemon running (pid 1234, session default, version 0.12.0)\n",
                "servers:\n",
                "- alpha: connected (calls=5)\n",
                "- beta: disabled (calls=0)\n",
                "- gamma: unknown\n",
                "- zeta: busy\n",
            )
        );

        // write_daemon_status: running with no meta and empty/absent servers
        assert_eq!(
            render(
                write_daemon_status,
                &json!({"running": true, "servers": {}})
            ),
            "daemon running\nservers: (none)\n"
        );
        assert_eq!(
            render(write_daemon_status, &json!({"running": true, "pid": 42})),
            "daemon running (pid 42)\nservers: (none)\n"
        );

        // write_daemon_status: stopped with and without session
        assert_eq!(
            render(
                write_daemon_status,
                &json!({"running": false, "session": "dev"})
            ),
            "daemon stopped (session dev)\n"
        );
        assert_eq!(
            render(write_daemon_status, &json!({"running": false})),
            "daemon stopped\n"
        );

        // write_daemon_status: terminal-hazard sanitization
        let hazardous_status = json!({
            "running": true,
            "session": "s\u{1b}[31m\nnext",
            "version": "1.0\u{202e}",
            "servers": {
                "srv\u{1b}[0m": {"state": "lost\r\nbad", "calls": 2}
            }
        });
        assert_eq!(
            render(write_daemon_status, &hazardous_status),
            concat!(
                "daemon running (session s\\u{1b}[31m next, version 1.0\\u{202e})\n",
                "servers:\n",
                "- srv\\u{1b}[0m: lost bad (calls=2)\n",
            )
        );

        // write_daemon_stop
        assert_eq!(
            render(write_daemon_stop, &json!({"stopped": true})),
            "daemon stopped\n"
        );
        assert_eq!(
            render(write_daemon_stop, &json!({"stopped": false})),
            "daemon not running\n"
        );

        // write_daemon_reload: reloaded true and false, deterministic order, skips empty
        let reloaded = json!({
            "reloaded": true,
            "unchanged": ["keep"],
            "added": ["a", "b\u{202e}"],
            "modified": [],
            "removed": ["old\nname"]
        });
        assert_eq!(
            render(write_daemon_reload, &reloaded),
            concat!(
                "daemon reloaded\n",
                "added: a, b\\u{202e}\n",
                "removed: old name\n",
                "unchanged: keep\n",
            )
        );
        assert_eq!(
            render(write_daemon_reload, &json!({"reloaded": false})),
            "daemon unchanged (config already up to date)\n"
        );

        // write_server_reset: with and without state, plus hazards
        assert_eq!(
            render(
                write_server_reset,
                &json!({"server": "docs", "state": "lazy"})
            ),
            "reset docs (state: lazy)\n"
        );
        assert_eq!(
            render(write_server_reset, &json!({"server": "docs"})),
            "reset docs\n"
        );
        assert_eq!(
            render(
                write_server_reset,
                &json!({"server": "srv\u{1b}[31m", "state": "ok\u{202e}"})
            ),
            "reset srv\\u{1b}[31m (state: ok\\u{202e})\n"
        );

        // Malformed payload fallbacks for all 4 formatters
        let malformed_cases: &[(Formatter, Value)] = &[
            (write_daemon_status, json!(["not-an-object"])),
            (write_daemon_status, json!({"running": "yes"})),
            (write_daemon_stop, json!(null)),
            (write_daemon_stop, json!({"stopped": 1})),
            (write_daemon_reload, json!("bad")),
            (write_daemon_reload, json!({})),
            (write_server_reset, json!(123)),
            (write_server_reset, json!({"server": ""})),
        ];
        for (formatter, payload) in malformed_cases {
            let rendered = render(*formatter, payload);
            assert!(rendered.ends_with('\n'));
            assert_eq!(serde_json::from_str::<Value>(&rendered).unwrap(), *payload);
        }
    }
}
