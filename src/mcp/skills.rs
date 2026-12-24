//! Remote MCP Skills client (SEP-2640): capability gating, selector resolution,
//! clean-URI manifest validation, integrity verification, and single-retry self-healing.
use std::{collections::HashSet, time::Duration};

use rmcp::model::{
    ErrorCode, GetSkillRequestParams, PaginatedRequestParams, ProtocolVersion,
    ReadResourceDirectoryRequestParams, ServerPeerInfo, Skill, SkillResource, SkillResources,
    skill_name_from_uri,
};
use serde_json::{Map, Value};
use tokio::time::{Instant, timeout};

use super::{
    connection::McpConnection,
    ingress::{busy_capture, observed_result, service_failure},
    resources::{read_resource_raw, validate_resource_uri},
    types::McpOpError as Failure,
};
use crate::{
    budget::{ByteLease, Leased, format_bytes},
    media::{DecodeError, InflightBatch, MediaStore, decode_base64_leased},
};

pub const MAX_SKILL_PAGES: usize = 64;
pub const MAX_REMOTE_SKILLS: usize = 1024;
pub const MAX_SKILL_CONTENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SELECTOR_BYTES: usize = 2048;

pub(super) fn check_skills_capability(
    info: Option<&ServerPeerInfo>,
    require_dir: bool,
) -> std::result::Result<(), Failure> {
    let Some(info) = info else {
        return Err(Failure::new(
            4,
            "mcp_protocol",
            "MCP server info is missing",
        ));
    };
    if info.protocol_version < ProtocolVersion::V_2026_07_28 {
        return Err(Failure::new(
            4,
            "mcp_protocol",
            format!(
                "MCP server protocol version {} does not support skills (requires >= 2026-07-28)",
                info.protocol_version
            ),
        ));
    }
    if info.capabilities.resources.is_none() {
        return Err(Failure::new(
            4,
            "mcp_protocol",
            "MCP server does not advertise the resources capability required for skills",
        ));
    }
    if !info.capabilities.supports_skills() {
        return Err(Failure::new(
            4,
            "mcp_protocol",
            "MCP server does not advertise the io.modelcontextprotocol/skills extension",
        ));
    }
    if require_dir && !info.capabilities.supports_directory_read() {
        return Err(Failure::new(
            4,
            "mcp_protocol",
            "MCP server does not advertise skills directoryRead support",
        ));
    }
    Ok(())
}

/// Returns `Ok(true)` for a full skill URI (`scheme://.../SKILL.md`) and
/// `Ok(false)` for a short name or `<prefix>/<name>` selector.
pub fn validate_selector(selector: &str) -> std::result::Result<bool, Failure> {
    if selector.is_empty()
        || selector.len() > MAX_SELECTOR_BYTES
        || selector.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Failure::new(
            2,
            "invalid_skill_uri",
            "Remote skill selector must be 1..=2048 bytes without ASCII control characters",
        ));
    }
    if selector.contains("://") {
        if skill_name_from_uri(selector).is_none() {
            return Err(Failure::new(
                2,
                "invalid_skill_uri",
                format!(
                    "Invalid remote skill URI {selector:?}: must end with '/<name>/SKILL.md' without '?' or '#'"
                ),
            ));
        }
        return Ok(true);
    }
    if selector.bytes().any(|b| matches!(b, b'?' | b'#' | b'\\')) {
        return Err(Failure::new(
            2,
            "invalid_skill_uri",
            format!("Invalid remote skill selector {selector:?}"),
        ));
    }
    for segment in selector.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Failure::new(
                2,
                "invalid_skill_uri",
                format!("Invalid remote skill selector {selector:?}"),
            ));
        }
    }
    Ok(false)
}

fn skill_root(skill_uri: &str) -> std::result::Result<&str, Failure> {
    skill_uri.strip_suffix("/SKILL.md").ok_or_else(|| {
        Failure::new(
            4,
            "skill_integrity",
            format!("Skill URI {skill_uri:?} does not end with '/SKILL.md'"),
        )
    })
}

fn validate_static_manifest(skill: &Skill) -> std::result::Result<(), Failure> {
    let SkillResources::Files(files) = &skill.resources else {
        return Ok(());
    };
    for entry in files {
        crate::skills::validate_manifest_entry_uri(&skill.uri, &entry.uri).map_err(|err| {
            Failure::new(
                4,
                "skill_integrity",
                format!(
                    "Skill {:?} manifest entry {:?} failed URI validation: {err}",
                    skill.uri, entry.uri
                ),
            )
        })?;
    }
    Ok(())
}

fn payload_bytes(value: &impl serde::Serialize) -> std::result::Result<usize, Failure> {
    crate::json::serialized_len(value).map_err(|err| {
        Failure::new(
            4,
            "mcp_protocol",
            format!("Remote skills payload could not be measured: {err}"),
        )
    })
}

fn frontmatter_map(
    skill: &Skill,
    budget: &std::sync::Arc<crate::budget::ByteBudget>,
) -> std::result::Result<Leased<Map<String, Value>>, Failure> {
    let lease = budget
        .try_acquire(payload_bytes(&skill.frontmatter)?)
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Remote skill frontmatter exceeds the active memory limit",
            )
        })?;
    match serde_json::to_value(&skill.frontmatter) {
        Ok(Value::Object(map)) => Ok(Leased::new(map, lease)),
        _ => Err(Failure::new(
            4,
            "skill_integrity",
            "Skill frontmatter could not be represented as a JSON object",
        )),
    }
}

fn is_invalid_params(failure: &Failure) -> bool {
    failure
        .rpc_error
        .as_deref()
        .and_then(|err| err.get("code"))
        .and_then(Value::as_i64)
        == Some(i64::from(ErrorCode::INVALID_PARAMS.0))
}

fn remaining_budget(deadline: Instant, context: &str) -> std::result::Result<Duration, Failure> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Failure::new(5, "timeout", format!("{context} timed out")));
    }
    Ok(remaining)
}

async fn walk_skills(
    conn: &McpConnection,
    _server: &str,
    deadline: Instant,
) -> std::result::Result<(Vec<Skill>, Vec<Value>, ByteLease), Failure> {
    let budget = remaining_budget(deadline, "Remote skills listing")?;
    if conn.termination.is_terminated() {
        conn.abort_service();
        let err = conn
            .attach_stderr_tail(conn.termination.failure(false))
            .await;
        return Err(Failure::from_error(err, false));
    }
    conn.termination.clear_transient();
    let _capture = conn
        .ingress
        .capture()
        .ok_or_else(|| Failure::from_error(busy_capture(), false))?;

    let listing = async {
        let mut lease = conn.limits.budget.empty_lease();
        let mut cursors_lease = conn.limits.budget.empty_lease();
        let mut seen_uris_lease = conn.limits.budget.empty_lease();
        let mut raw_skills = Vec::new();
        let mut typed_skills = Vec::new();
        let mut cursors = HashSet::new();
        let mut seen_uris = HashSet::new();
        let mut cursor: Option<String> = None;
        let mut bytes = 0usize;

        for _ in 0..MAX_SKILL_PAGES {
            let mut params = PaginatedRequestParams::default();
            params.cursor = cursor;
            let list_fut = conn.peer.list_skills(Some(params));
            let mut page = tokio::select! {
                biased;
                () = conn.termination.cancelled() => {
                    conn.abort_service();
                    return Err(Failure::from_error(conn.termination.failure(false), false));
                }
                res = list_fut => res.map_err(|e| {
                    Failure::from_error(
                        service_failure(e, false, &conn.ingress, &conn.termination),
                        false,
                    )
                })?,
            };
            let (_, mut raw_page, page_lease) =
                observed_result(conn.ingress.take(), Some("skills/list"), false)
                    .map_err(|e| Failure::from_error(e, false))?;
            lease.merge(page_lease);

            let page_bytes = crate::json::serialized_len(&raw_page).map_err(|e| {
                Failure::new(4, "mcp_protocol", format!("Invalid skills/list page: {e}"))
            })?;
            bytes = bytes.saturating_add(page_bytes);
            if bytes > conn.limits.max_tool_catalog_bytes {
                return Err(Failure::new(
                    4,
                    "mcp_protocol",
                    format!(
                        "Remote skills catalog exceeds the {} size limit",
                        format_bytes(conn.limits.max_tool_catalog_bytes)
                    ),
                ));
            }

            let items = raw_page
                .get_mut("skills")
                .and_then(Value::as_array_mut)
                .map(std::mem::take)
                .ok_or_else(|| {
                    Failure::new(
                        4,
                        "mcp_protocol",
                        "skills/list response missing 'skills' array",
                    )
                })?;

            for item in items {
                if !lease.try_grow(payload_bytes(&item)?) {
                    return Err(Failure::new(
                        1,
                        "memory_limit_exceeded",
                        "Remote skill catalog copies exceed the active memory limit",
                    ));
                }
                let skill: Skill = serde_json::from_value(item.clone()).map_err(|e| {
                    Failure::new(
                        4,
                        "mcp_protocol",
                        format!("Invalid skill entry in skills/list: {e}"),
                    )
                })?;
                if !seen_uris_lease.try_grow(skill.uri.len()) {
                    return Err(Failure::new(
                        1,
                        "memory_limit_exceeded",
                        "Remote skill URIs exceed the active memory limit",
                    ));
                }
                if !seen_uris.insert(skill.uri.clone()) {
                    return Err(Failure::new(
                        4,
                        "mcp_protocol",
                        format!("Remote skills catalog listed duplicate URI {:?}", skill.uri),
                    ));
                }
                if typed_skills.len() >= MAX_REMOTE_SKILLS {
                    return Err(Failure::new(
                        4,
                        "mcp_protocol",
                        format!(
                            "Remote skills catalog exceeds the {MAX_REMOTE_SKILLS} skill limit"
                        ),
                    ));
                }
                validate_static_manifest(&skill)?;
                typed_skills.push(skill);
                raw_skills.push(item);
            }

            cursor = page.next_cursor.take();
            drop(page);
            if let Some(c) = &cursor {
                if !cursors_lease.try_grow(c.len()) {
                    return Err(Failure::new(
                        1,
                        "memory_limit_exceeded",
                        "Remote skills cursors exceed the active memory limit",
                    ));
                }
                if !cursors.insert(c.clone()) {
                    return Err(Failure::new(
                        4,
                        "mcp_protocol",
                        "Remote skills catalog repeated a pagination cursor",
                    ));
                }
            } else {
                return Ok((typed_skills, raw_skills, lease));
            }
        }
        Err(Failure::new(
            4,
            "mcp_protocol",
            format!("Remote skills catalog exceeds the {MAX_SKILL_PAGES}-page pagination limit"),
        ))
    };

    match timeout(budget, listing).await {
        Ok(Ok(res)) => Ok(res),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(Failure::new(
            5,
            "timeout",
            "Remote skills listing timed out",
        )),
    }
}

async fn get_skill_once(
    conn: &McpConnection,
    _server: &str,
    uri: &str,
    deadline: Instant,
) -> std::result::Result<Leased<Skill>, Failure> {
    let budget = remaining_budget(deadline, "Remote skill lookup")?;
    if conn.termination.is_terminated() {
        conn.abort_service();
        let err = conn
            .attach_stderr_tail(conn.termination.failure(false))
            .await;
        return Err(Failure::from_error(err, false));
    }
    conn.termination.clear_transient();
    let _capture = conn
        .ingress
        .capture()
        .ok_or_else(|| Failure::from_error(busy_capture(), false))?;

    let req = async {
        let fut = conn
            .peer
            .get_skill(GetSkillRequestParams::new(uri.to_owned()));
        let res = tokio::select! {
            biased;
            () = conn.termination.cancelled() => {
                conn.abort_service();
                return Err(Failure::from_error(conn.termination.failure(false), false));
            }
            res = fut => res.map_err(|e| {
                Failure::from_error(
                    service_failure(e, false, &conn.ingress, &conn.termination),
                    false,
                )
            })?,
        };
        let (_, raw, lease) = observed_result(conn.ingress.take(), Some("skills/get"), false)
            .map_err(|e| Failure::from_error(e, false))?;
        drop(raw);
        if res.skill.uri != uri {
            return Err(Failure::new(
                4,
                "mcp_protocol",
                "MCP skills/get returned a different skill URI",
            ));
        }
        validate_static_manifest(&res.skill)?;
        Ok(Leased::new(res.skill, lease))
    };

    match timeout(budget, req).await {
        Ok(res) => res,
        Err(_) => Err(Failure::new(5, "timeout", "Remote skill lookup timed out")),
    }
}

async fn resolve_remote_skill(
    conn: &McpConnection,
    server: &str,
    selector: &str,
    deadline: Instant,
) -> std::result::Result<(Leased<Skill>, bool), Failure> {
    let is_full_uri = validate_selector(selector)?;
    if is_full_uri {
        let skill = get_skill_once(conn, server, selector, deadline).await?;
        return Ok((skill, false));
    }
    let candidate_uri = format!("skill://{selector}/SKILL.md");
    match get_skill_once(conn, server, &candidate_uri, deadline).await {
        Ok(skill) => Ok((skill, false)),
        Err(err) if is_invalid_params(&err) => {
            let (skills, raw, lease) = walk_skills(conn, server, deadline).await?;
            drop(raw);
            let suffix = format!("/{selector}/SKILL.md");
            let mut matches: Vec<Skill> = skills
                .into_iter()
                .filter(|skill| {
                    if selector.contains('/') {
                        skill.uri.ends_with(&suffix)
                    } else {
                        skill.frontmatter.name == selector
                    }
                })
                .collect();
            match matches.len() {
                0 => Err(Failure::new(
                    4,
                    "mcp_protocol",
                    format!("Remote skill {selector:?} was not found on server {server:?}"),
                )),
                1 => Ok((
                    Leased::new(matches.pop().expect("checked len 1"), lease),
                    true,
                )),
                _ => {
                    let candidates: Vec<Value> =
                        matches.into_iter().map(|s| Value::String(s.uri)).collect();
                    let mut fail = Failure::new(
                        2,
                        "ambiguous_skill",
                        format!(
                            "Remote skill selector {selector:?} matched multiple skills on server {server:?}"
                        ),
                    );
                    let mut data = Map::new();
                    data.insert("candidates".into(), Value::Array(candidates));
                    fail.data = Some(Box::new(Value::Object(data)));
                    fail.lease = Some(std::sync::Arc::new(lease));
                    Err(fail)
                }
            }
        }
        Err(err) => Err(err),
    }
}

async fn read_resource_single(
    conn: &McpConnection,
    _server: &str,
    uri: &str,
    deadline: Instant,
) -> std::result::Result<(Value, ByteLease), Failure> {
    validate_resource_uri(uri).map_err(|err| {
        Failure::new(
            4,
            "skill_integrity",
            format!(
                "Remote skill resource URI failed validation: {}",
                err.message
            ),
        )
    })?;
    let (mut raw, lease) = read_resource_raw(conn, uri, deadline).await?;
    let Some(contents) = raw.get_mut("contents").and_then(Value::as_array_mut) else {
        return Err(Failure::new(
            4,
            "mcp_protocol",
            "resources/read response is missing 'contents' array",
        ));
    };
    if contents.len() != 1 {
        return Err(Failure::new(
            4,
            "mcp_protocol",
            format!(
                "resources/read returned {} content items; expected exactly 1",
                contents.len()
            ),
        ));
    }
    let item = contents.remove(0);
    if item.get("uri").and_then(Value::as_str) != Some(uri) {
        return Err(Failure::new(
            4,
            "skill_integrity",
            format!("resources/read returned mismatched URI for {uri:?}"),
        ));
    }
    Ok((item, lease))
}

async fn walk_directory(
    conn: &McpConnection,
    _server: &str,
    dir_uri: &str,
    deadline: Instant,
) -> std::result::Result<(Vec<Value>, ByteLease), Failure> {
    let budget = remaining_budget(deadline, "Remote skill directory listing")?;
    if conn.termination.is_terminated() {
        conn.abort_service();
        let err = conn
            .attach_stderr_tail(conn.termination.failure(false))
            .await;
        return Err(Failure::from_error(err, false));
    }
    conn.termination.clear_transient();
    let _capture = conn
        .ingress
        .capture()
        .ok_or_else(|| Failure::from_error(busy_capture(), false))?;

    let listing = async {
        let mut lease = conn.limits.budget.empty_lease();
        let mut cursors_lease = conn.limits.budget.empty_lease();
        let mut resources = Vec::new();
        let mut cursors = HashSet::new();
        let mut cursor: Option<String> = None;
        let mut bytes = 0usize;

        for _ in 0..MAX_SKILL_PAGES {
            let mut params = ReadResourceDirectoryRequestParams::new(dir_uri.to_owned());
            params.cursor = cursor;
            let fut = conn.peer.read_resource_directory(params);
            let mut page = tokio::select! {
                biased;
                () = conn.termination.cancelled() => {
                    conn.abort_service();
                    return Err(Failure::from_error(conn.termination.failure(false), false));
                }
                res = fut => res.map_err(|e| {
                    Failure::from_error(
                        service_failure(e, false, &conn.ingress, &conn.termination),
                        false,
                    )
                })?,
            };
            let (_, mut raw_page, page_lease) =
                observed_result(conn.ingress.take(), Some("resources/directory/read"), false)
                    .map_err(|e| Failure::from_error(e, false))?;
            lease.merge(page_lease);

            let page_bytes = crate::json::serialized_len(&raw_page).map_err(|e| {
                Failure::new(
                    4,
                    "mcp_protocol",
                    format!("Invalid resources/directory/read page: {e}"),
                )
            })?;
            bytes = bytes.saturating_add(page_bytes);
            if bytes > conn.limits.max_tool_catalog_bytes {
                return Err(Failure::new(
                    4,
                    "mcp_protocol",
                    format!(
                        "Remote skill directory listing exceeds the {} size limit",
                        format_bytes(conn.limits.max_tool_catalog_bytes)
                    ),
                ));
            }

            let items = raw_page
                .get_mut("resources")
                .and_then(Value::as_array_mut)
                .map(std::mem::take)
                .unwrap_or_default();
            resources.extend(items);

            cursor = page.next_cursor.take();
            drop(page);
            if let Some(c) = &cursor {
                if !cursors_lease.try_grow(c.len()) {
                    return Err(Failure::new(
                        1,
                        "memory_limit_exceeded",
                        "Remote skill directory cursors exceed the active memory limit",
                    ));
                }
                if !cursors.insert(c.clone()) {
                    return Err(Failure::new(
                        4,
                        "mcp_protocol",
                        "Remote skill directory listing repeated a pagination cursor",
                    ));
                }
            } else {
                return Ok((resources, lease));
            }
        }
        Err(Failure::new(
            4,
            "mcp_protocol",
            format!(
                "Remote skill directory listing exceeds the {MAX_SKILL_PAGES}-page pagination limit"
            ),
        ))
    };

    match timeout(budget, listing).await {
        Ok(res) => res,
        Err(_) => Err(Failure::new(
            5,
            "timeout",
            "Remote skill directory listing timed out",
        )),
    }
}

pub async fn skills_list(
    conn: &McpConnection,
    server: &str,
    budget: Duration,
) -> std::result::Result<(Value, ByteLease), Failure> {
    check_skills_capability(conn.peer.peer_info().as_deref(), false)?;
    let deadline = Instant::now() + budget;
    let (_typed, raw_skills, mut lease) = walk_skills(conn, server, deadline).await?;
    if !lease.try_grow(payload_bytes(&server)?.saturating_add(32)) {
        return Err(Failure::new(
            1,
            "memory_limit_exceeded",
            "Remote skill listing exceeds the active memory limit",
        ));
    }
    let mut out = Map::new();
    out.insert("server".into(), Value::String(server.to_owned()));
    out.insert("skills".into(), Value::Array(raw_skills));
    Ok((Value::Object(out), lease))
}

async fn fetch_and_verify_skill_md(
    conn: &McpConnection,
    server: &str,
    skill: &Skill,
    deadline: Instant,
) -> std::result::Result<(String, ByteLease), Failure> {
    let (mut item, lease) = read_resource_single(conn, server, &skill.uri, deadline).await?;
    let Some(Value::String(text)) = item.as_object_mut().and_then(|o| o.remove("text")) else {
        return Err(Failure::new(
            4,
            "skill_integrity",
            format!(
                "Remote SKILL.md {:?} did not return UTF-8 text content",
                skill.uri
            ),
        ));
    };
    if text.len() > MAX_SKILL_CONTENT_BYTES {
        return Err(Failure::new(
            4,
            "skill_integrity",
            format!(
                "Remote SKILL.md {:?} exceeds the {} content limit",
                skill.uri,
                format_bytes(MAX_SKILL_CONTENT_BYTES)
            ),
        ));
    }
    if let SkillResources::Files(files) = &skill.resources {
        let entry = files.iter().find(|f| f.uri == skill.uri).ok_or_else(|| {
            Failure::new(
                4,
                "skill_integrity",
                format!(
                    "Skill manifest {:?} does not contain its own SKILL.md",
                    skill.uri
                ),
            )
        })?;
        entry.verify(text.as_bytes()).map_err(|err| {
            Failure::new(
                4,
                "skill_integrity",
                format!("Remote SKILL.md integrity check failed: {err}"),
            )
        })?;
    }
    let expected_fm = frontmatter_map(skill, &conn.limits.budget)?;
    crate::skills::verify_remote_skill_md_frontmatter(&text, &expected_fm).map_err(|err| {
        Failure::new(
            4,
            "skill_integrity",
            format!("Remote SKILL.md frontmatter verification failed: {err}"),
        )
    })?;
    Ok((text, lease))
}

pub async fn skills_show(
    conn: &McpConnection,
    server: &str,
    selector: &str,
    budget: Duration,
) -> std::result::Result<(Value, ByteLease), Failure> {
    check_skills_capability(conn.peer.peer_info().as_deref(), false)?;
    let deadline = Instant::now() + budget;
    let (mut skill, from_list) = resolve_remote_skill(conn, server, selector, deadline).await?;
    let (text, mut lease) = match fetch_and_verify_skill_md(conn, server, &skill, deadline).await {
        Ok(pair) => pair,
        Err(err)
            if from_list
                && err.kind == "skill_integrity"
                && validate_resource_uri(&skill.uri).is_ok() =>
        {
            skill = get_skill_once(conn, server, &skill.uri, deadline).await?;
            fetch_and_verify_skill_md(conn, server, &skill, deadline).await?
        }
        Err(err) => return Err(err),
    };
    let is_dynamic = matches!(skill.resources, SkillResources::Dynamic);
    let (frontmatter, frontmatter_lease) =
        frontmatter_map(&skill, &conn.limits.budget)?.into_parts();
    if !lease.try_grow(payload_bytes(&server)?.saturating_add(128)) {
        return Err(Failure::new(
            1,
            "memory_limit_exceeded",
            "Remote skill display exceeds the active memory limit",
        ));
    }
    let (skill, skill_lease) = skill.into_parts();
    lease.merge(skill_lease);
    lease.merge(frontmatter_lease);
    let mut out = Map::new();
    out.insert("server".into(), Value::String(server.to_owned()));
    out.insert("uri".into(), Value::String(skill.uri));
    out.insert("name".into(), Value::String(skill.frontmatter.name));
    out.insert("frontmatter".into(), Value::Object(frontmatter));
    out.insert("verified".into(), Value::Bool(!is_dynamic));
    out.insert("dynamic".into(), Value::Bool(is_dynamic));
    out.insert("content".into(), Value::String(text));
    Ok((Value::Object(out), lease))
}

fn project_static_files(
    skill: Leased<Skill>,
    server: &str,
) -> std::result::Result<(Value, ByteLease), Failure> {
    let (skill, mut lease) = skill.into_parts();
    let root = skill_root(&skill.uri)?;
    let SkillResources::Files(files) = skill.resources else {
        return Err(Failure::new(
            4,
            "mcp_protocol",
            "Skill has no static manifest",
        ));
    };
    let mut extra = payload_bytes(&(server, root))?.saturating_add(64);
    for entry in files.iter().filter(|entry| entry.uri != skill.uri) {
        let path = entry
            .uri
            .strip_prefix(root)
            .and_then(|path| path.strip_prefix('/'))
            .ok_or_else(|| {
                Failure::new(
                    4,
                    "skill_integrity",
                    "Manifest entry is outside its skill root",
                )
            })?;
        extra = extra.saturating_add(payload_bytes(&path)?.saturating_add(8));
    }
    if !lease.try_grow(extra) {
        return Err(Failure::new(
            1,
            "memory_limit_exceeded",
            "Remote skill file list exceeds the active memory limit",
        ));
    }
    let projected = files
        .into_iter()
        .filter(|entry| entry.uri != skill.uri)
        .map(|entry| {
            let path = entry.uri[root.len() + 1..].to_owned();
            let mut obj = Map::new();
            obj.insert("path".into(), Value::String(path));
            obj.insert("uri".into(), Value::String(entry.uri));
            obj.insert("size".into(), Value::Number(entry.size.into()));
            obj.insert("digest".into(), Value::String(entry.digest));
            Value::Object(obj)
        })
        .collect();
    let mut out = Map::new();
    out.insert("server".into(), Value::String(server.to_owned()));
    out.insert("uri".into(), Value::String(root.to_owned()));
    out.insert("resources".into(), Value::Array(projected));
    Ok((Value::Object(out), lease))
}

pub async fn skills_files(
    conn: &McpConnection,
    server: &str,
    selector: &str,
    dir: Option<&str>,
    budget: Duration,
) -> std::result::Result<(Value, ByteLease), Failure> {
    check_skills_capability(conn.peer.peer_info().as_deref(), dir.is_some())?;
    let deadline = Instant::now() + budget;
    let (skill, _from_list) = resolve_remote_skill(conn, server, selector, deadline).await?;
    if dir.is_none() {
        match &skill.resources {
            SkillResources::Files(_) => return project_static_files(skill, server),
            SkillResources::Dynamic => {
                check_skills_capability(conn.peer.peer_info().as_deref(), true)?;
            }
            _ => {
                return Err(Failure::new(
                    4,
                    "mcp_protocol",
                    "Unsupported skill resources format",
                ));
            }
        }
    }
    let root = skill_root(&skill.uri)?;
    let rel_dir = dir.unwrap_or("");
    if !rel_dir.is_empty() && rel_dir != "." {
        crate::skills::validate_clean_skill_rel_path(rel_dir).map_err(|err| {
            Failure::new(
                2,
                "invalid_skill_path",
                format!("Invalid remote skill directory {rel_dir:?}: {err}"),
            )
        })?;
    }
    let directory_lease = conn
        .limits
        .budget
        .try_acquire(payload_bytes(&(server, root, rel_dir))?.saturating_add(64))
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Remote skill directory exceeds the active memory limit",
            )
        })?;
    let dir_uri = if rel_dir.is_empty() || rel_dir == "." {
        root.to_owned()
    } else {
        format!("{root}/{rel_dir}")
    };
    validate_resource_uri(&dir_uri).map_err(|err| {
        Failure::new(
            4,
            "skill_integrity",
            format!(
                "Remote skill directory URI failed validation: {}",
                err.message
            ),
        )
    })?;
    let (resources, mut lease) = walk_directory(conn, server, &dir_uri, deadline).await?;
    lease.merge(directory_lease);
    let mut out = Map::new();
    out.insert("server".into(), Value::String(server.to_owned()));
    out.insert("uri".into(), Value::String(dir_uri));
    out.insert("resources".into(), Value::Array(resources));
    Ok((Value::Object(out), lease))
}

enum VerifiedResource {
    Text {
        text: String,
        mime_type: String,
        lease: ByteLease,
    },
    Blob {
        blob: String,
        decoded: Vec<u8>,
        decoded_lease: ByteLease,
        mime_type: String,
        wire_lease: ByteLease,
    },
}

fn find_manifest_entry<'a>(
    skill: &'a Skill,
    file_uri: &str,
) -> std::result::Result<Option<&'a SkillResource>, Failure> {
    let SkillResources::Files(files) = &skill.resources else {
        return Ok(None);
    };
    files
        .iter()
        .find(|entry| entry.uri == file_uri)
        .map(Some)
        .ok_or_else(|| {
            Failure::new(
                4,
                "skill_integrity",
                format!("Resource {file_uri:?} is not listed in skill manifest"),
            )
        })
}

async fn fetch_and_verify_resource(
    conn: &McpConnection,
    server: &str,
    skill: &Skill,
    file_uri: &str,
    deadline: Instant,
) -> std::result::Result<VerifiedResource, Failure> {
    let entry = find_manifest_entry(skill, file_uri)?;
    let (item, lease) = read_resource_single(conn, server, file_uri, deadline).await?;
    verify_resource_item(skill, entry, file_uri, item, lease, &conn.limits.budget)
}

fn verify_resource_item(
    skill: &Skill,
    entry: Option<&SkillResource>,
    file_uri: &str,
    mut item: Value,
    lease: ByteLease,
    budget: &std::sync::Arc<crate::budget::ByteBudget>,
) -> std::result::Result<VerifiedResource, Failure> {
    let mime_type = match item
        .as_object_mut()
        .and_then(|object| object.remove("mimeType"))
    {
        Some(Value::String(mime_type)) => mime_type,
        _ => "application/octet-stream".to_owned(),
    };

    if let Some(Value::String(text)) = item.as_object_mut().and_then(|o| o.remove("text")) {
        if text.len() > MAX_SKILL_CONTENT_BYTES {
            return Err(Failure::new(
                4,
                "skill_integrity",
                format!(
                    "Remote skill resource {file_uri:?} exceeds the {} content limit",
                    format_bytes(MAX_SKILL_CONTENT_BYTES)
                ),
            ));
        }
        if let Some(entry) = entry {
            entry.verify(text.as_bytes()).map_err(|err| {
                Failure::new(
                    4,
                    "skill_integrity",
                    format!("Remote skill resource integrity check failed: {err}"),
                )
            })?;
        }
        if file_uri == skill.uri {
            let expected_fm = frontmatter_map(skill, budget)?;
            crate::skills::verify_remote_skill_md_frontmatter(&text, &expected_fm).map_err(
                |err| {
                    Failure::new(
                        4,
                        "skill_integrity",
                        format!("Remote SKILL.md frontmatter verification failed: {err}"),
                    )
                },
            )?;
        }
        return Ok(VerifiedResource::Text {
            text,
            mime_type,
            lease,
        });
    }

    if file_uri == skill.uri {
        return Err(Failure::new(
            4,
            "skill_integrity",
            format!("Remote SKILL.md {file_uri:?} did not return UTF-8 text content"),
        ));
    }

    if let Some(Value::String(blob)) = item.as_object_mut().and_then(|o| o.remove("blob")) {
        let (decoded, decoded_lease) =
            decode_base64_leased(&blob, budget).map_err(|err| match err {
                DecodeError::InvalidBase64 => Failure::new(
                    4,
                    "mcp_protocol",
                    format!("Remote skill resource {file_uri:?} contains invalid base64"),
                ),
                DecodeError::MemoryLimitExceeded => Failure::new(
                    1,
                    "memory_limit_exceeded",
                    "Decoding remote skill resource exceeded the active memory limit",
                ),
            })?;
        if decoded.len() > MAX_SKILL_CONTENT_BYTES {
            return Err(Failure::new(
                4,
                "skill_integrity",
                format!(
                    "Remote skill resource {file_uri:?} exceeds the {} content limit",
                    format_bytes(MAX_SKILL_CONTENT_BYTES)
                ),
            ));
        }
        if let Some(entry) = entry {
            entry.verify(&decoded).map_err(|err| {
                Failure::new(
                    4,
                    "skill_integrity",
                    format!("Remote skill resource integrity check failed: {err}"),
                )
            })?;
        }
        return Ok(VerifiedResource::Blob {
            blob,
            decoded,
            decoded_lease,
            mime_type,
            wire_lease: lease,
        });
    }

    Err(Failure::new(
        4,
        "mcp_protocol",
        format!("Remote skill resource {file_uri:?} returned neither text nor blob"),
    ))
}

pub async fn skills_read(
    conn: &McpConnection,
    server: &str,
    selector: &str,
    rel_path: &str,
    inline_media: bool,
    media: &MediaStore,
    budget: Duration,
) -> std::result::Result<(Value, ByteLease, Option<InflightBatch>), Failure> {
    check_skills_capability(conn.peer.peer_info().as_deref(), false)?;
    let deadline = Instant::now() + budget;
    let (mut skill, from_list) = resolve_remote_skill(conn, server, selector, deadline).await?;
    let mut output_lease = conn
        .limits
        .budget
        .try_acquire(payload_bytes(&(server, &skill.uri, rel_path, rel_path))?.saturating_add(128))
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Remote skill resource metadata exceeds the active memory limit",
            )
        })?;
    let file_uri =
        crate::skills::resolve_skill_relative_uri(&skill.uri, rel_path).map_err(|err| {
            Failure::new(
                2,
                "invalid_skill_path",
                format!("Invalid remote skill path {rel_path:?}: {err}"),
            )
        })?;

    let verified = match fetch_and_verify_resource(conn, server, &skill, &file_uri, deadline).await
    {
        Ok(res) => res,
        Err(err)
            if from_list
                && err.kind == "skill_integrity"
                && validate_resource_uri(&skill.uri).is_ok() =>
        {
            skill = get_skill_once(conn, server, &skill.uri, deadline).await?;
            fetch_and_verify_resource(conn, server, &skill, &file_uri, deadline).await?
        }
        Err(err) => return Err(err),
    };

    let is_dynamic = matches!(skill.resources, SkillResources::Dynamic);
    drop(skill);
    let mut out = Map::new();
    out.insert("server".into(), Value::String(server.to_owned()));
    out.insert("uri".into(), Value::String(file_uri));
    out.insert("path".into(), Value::String(rel_path.to_owned()));
    out.insert("verified".into(), Value::Bool(!is_dynamic));
    out.insert("dynamic".into(), Value::Bool(is_dynamic));

    match verified {
        VerifiedResource::Text {
            text,
            mime_type,
            mut lease,
        } => {
            lease.merge(output_lease);
            out.insert("mimeType".into(), Value::String(mime_type));
            out.insert("content".into(), Value::String(text));
            Ok((Value::Object(out), lease, None))
        }
        VerifiedResource::Blob {
            blob,
            decoded,
            decoded_lease,
            mime_type,
            mut wire_lease,
        } => {
            if inline_media {
                wire_lease.merge(output_lease);
                out.insert("mimeType".into(), Value::String(mime_type));
                drop(decoded);
                drop(decoded_lease);
                out.insert("blob".into(), Value::String(blob));
                Ok((Value::Object(out), wire_lease, None))
            } else {
                drop(blob);
                wire_lease.shrink_to(payload_bytes(&mime_type)?);
                output_lease.merge(wire_lease);
                let (saved_record, mut record_lease, inflight) = media
                    .extract_resource_blob(&decoded, &mime_type, &conn.limits.budget)
                    .await
                    .map_err(|err| Failure {
                        code: err.code,
                        kind: err.kind,
                        message: err.message,
                        outcome_unknown: err.outcome_unknown,
                        rpc_error: err.rpc_error,
                        auth: None,
                        stderr_tail: None,
                        data: err.data.map(Box::new),
                        lease: err.lease,
                    })?;
                drop(decoded);
                drop(decoded_lease);
                record_lease.merge(output_lease);
                out.insert("mimeType".into(), Value::String(mime_type));
                out.insert("savedMedia".into(), Value::Array(vec![saved_record]));
                Ok((Value::Object(out), record_lease, Some(inflight)))
            }
        }
    }
}

impl McpConnection {
    pub fn supports_skills(&self) -> bool {
        check_skills_capability(self.peer.peer_info().as_deref(), false).is_ok()
    }

    pub fn check_skills_support(&self, require_dir: bool) -> std::result::Result<(), Failure> {
        check_skills_capability(self.peer.peer_info().as_deref(), require_dir)
    }

    pub async fn skills_list(
        &self,
        server: &str,
        budget: Duration,
    ) -> std::result::Result<(Value, ByteLease), Failure> {
        skills_list(self, server, budget).await
    }

    pub async fn skills_show(
        &self,
        server: &str,
        selector: &str,
        budget: Duration,
    ) -> std::result::Result<(Value, ByteLease), Failure> {
        skills_show(self, server, selector, budget).await
    }

    pub async fn skills_files(
        &self,
        server: &str,
        selector: &str,
        dir: Option<&str>,
        budget: Duration,
    ) -> std::result::Result<(Value, ByteLease), Failure> {
        skills_files(self, server, selector, dir, budget).await
    }

    pub async fn skills_read(
        &self,
        server: &str,
        selector: &str,
        rel_path: &str,
        inline_media: bool,
        media: &MediaStore,
        budget: Duration,
    ) -> std::result::Result<(Value, ByteLease, Option<InflightBatch>), Failure> {
        skills_read(
            self,
            server,
            selector,
            rel_path,
            inline_media,
            media,
            budget,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::{Implementation, InitializeResult, ServerCapabilities, SkillFrontmatter};

    fn peer_info(
        version: ProtocolVersion,
        resources: bool,
        skills: bool,
        directory_read: bool,
    ) -> ServerPeerInfo {
        let mut caps = ServerCapabilities::default();
        if resources {
            caps.resources = Some(Default::default());
        }
        if skills {
            let mut exts = rmcp::model::ExtensionCapabilities::new();
            let mut settings = Map::new();
            if directory_read {
                settings.insert("directoryRead".into(), Value::Bool(true));
            }
            exts.insert(rmcp::model::SKILLS_EXTENSION_ID.to_owned(), settings);
            caps.extensions = Some(exts);
        }
        let mut init = InitializeResult::new(caps);
        init.protocol_version = version;
        init.server_info = Implementation::new("srv", "1.0");
        init.into()
    }

    fn normal_manifest() -> Skill {
        let description = "Normal documentation catalog. "
            .repeat(24)
            .trim_end()
            .to_owned();
        let mut resources = vec![SkillResource::from_bytes(
            "skill://demo/SKILL.md",
            format!("---\nname: demo\ndescription: {description}\n---\n# Demo\n").as_bytes(),
        )];
        resources.extend((0..48).map(|index| {
            SkillResource::from_bytes(
                format!("skill://demo/references/guide-{index:02}.md"),
                b"# Guide\n",
            )
        }));
        Skill::new(
            "skill://demo/SKILL.md",
            SkillFrontmatter::new("demo", description),
            SkillResources::Files(resources),
        )
    }

    fn test_connection(
        budget: std::sync::Arc<crate::budget::ByteBudget>,
    ) -> (McpConnection, tokio::io::BufReader<tokio::io::DuplexStream>) {
        use super::super::{
            connection::Handler,
            events::{EventNotificationTransport, EventRouter, EventSchemaCache},
            ingress::Ingress,
            stdio::ChildTransport,
            types::{CleanupState, McpLimits, TransportTermination},
        };
        use std::sync::{Arc, atomic::AtomicBool};
        let ingress = Ingress::default();
        let termination = Arc::new(TransportTermination::default());
        let router = EventRouter::new(budget.clone());
        let tools_changed = Arc::new(AtomicBool::new(false));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(client);
        let service = rmcp::service::serve_directly(
            Handler {
                tools_changed: tools_changed.clone(),
                tool_cache: Default::default(),
            },
            EventNotificationTransport::new(
                ChildTransport::from_parts(
                    read,
                    write,
                    ingress.clone(),
                    termination.clone(),
                    64 * 1024,
                    budget.clone(),
                ),
                router.clone(),
                termination.clone(),
            ),
            Some(peer_info(ProtocolVersion::V_2026_07_28, true, true, true)),
        );
        let connection = McpConnection {
            peer: service.peer().clone(),
            service: Some(service),
            ingress,
            event_router: router,
            event_schemas: EventSchemaCache::default(),
            termination,
            stderr_capture: None,
            limits: McpLimits {
                budget: budget.clone(),
                ..McpLimits::default()
            },
            server: crate::budget::Leased::new(Vec::new(), budget.empty_lease()),
            closing: None,
            cleanup: CleanupState::default(),
            tools_changed,
            tool_cache: Default::default(),
            http: false,
        };
        (connection, tokio::io::BufReader::new(server))
    }

    async fn request(server: &mut tokio::io::BufReader<tokio::io::DuplexStream>) -> Value {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        assert!(server.read_line(&mut line).await.unwrap() > 0);
        serde_json::from_str(&line).unwrap()
    }

    async fn reply(server: &mut tokio::io::BufReader<tokio::io::DuplexStream>, message: Value) {
        use tokio::io::AsyncWriteExt;
        let mut bytes = serde_json::to_vec(&message).unwrap();
        bytes.push(b'\n');
        server.get_mut().write_all(&bytes).await.unwrap();
    }

    #[tokio::test]
    async fn lookup_and_list_fallback_retain_manifest_budget_until_drop() {
        for fallback in [false, true] {
            let budget = crate::budget::ByteBudget::new(1 << 20);
            let (mut conn, mut server) = test_connection(budget.clone());
            let manifest = normal_manifest();
            let minimum = crate::json::serialized_len(&manifest).unwrap();
            let selector = if fallback {
                "demo"
            } else {
                "skill://demo/SKILL.md"
            };
            let mut lookup = Box::pin(resolve_remote_skill(
                &conn,
                "srv",
                selector,
                Instant::now() + Duration::from_secs(5),
            ));
            let get = tokio::select! {
                result = &mut lookup => panic!("lookup returned before response: {result:?}"),
                request = request(&mut server) => request,
            };
            assert_eq!(get["method"], "skills/get");
            if fallback {
                reply(
                    &mut server,
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": get["id"],
                        "error": {"code": -32602, "message": "Use the published skill URI"}
                    }),
                )
                .await;
                let list = tokio::select! {
                    result = &mut lookup => panic!("fallback returned before list: {result:?}"),
                    request = request(&mut server) => request,
                };
                assert_eq!(list["method"], "skills/list");
                reply(
                    &mut server,
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": list["id"], "result": {"skills": [manifest]}
                    }),
                )
                .await;
            } else {
                reply(
                    &mut server,
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": get["id"], "result": {"skill": manifest}
                    }),
                )
                .await;
            }
            let (skill, from_list) = lookup.await.unwrap();
            assert_eq!(from_list, fallback);
            assert!(
                budget.used() >= minimum,
                "manifest lease ended before its owner"
            );
            tokio::task::yield_now().await;
            assert!(
                budget.used() >= minimum,
                "manifest lease ended across await"
            );
            drop(skill);
            drop(server);
            conn.close().await.unwrap();
            drop(conn);
            assert_eq!(budget.used(), 0);
        }
    }

    #[tokio::test]
    async fn listed_raw_and_typed_manifests_have_separate_budget() {
        let budget = crate::budget::ByteBudget::new(1 << 20);
        let (mut conn, mut server) = test_connection(budget.clone());
        let manifest = normal_manifest();
        let mut listing = Box::pin(walk_skills(
            &conn,
            "srv",
            Instant::now() + Duration::from_secs(5),
        ));
        let list = tokio::select! {
            result = &mut listing => panic!("listing returned before response: {result:?}"),
            request = request(&mut server) => request,
        };
        reply(
            &mut server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": list["id"], "result": {"skills": [manifest]}
            }),
        )
        .await;
        let (typed, raw, lease) = listing.await.unwrap();
        assert_eq!(typed.len(), 1);
        assert_eq!(raw.len(), 1);
        assert!(lease.bytes() >= payload_bytes(&typed).unwrap() + payload_bytes(&raw).unwrap());
        drop(typed);
        drop(raw);
        drop(lease);
        drop(server);
        conn.close().await.unwrap();
        drop(conn);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn static_projection_and_frontmatter_preflight_their_copies() {
        let manifest = normal_manifest();
        let bytes = payload_bytes(&manifest).unwrap();
        let budget = crate::budget::ByteBudget::new(bytes);
        let skill = Leased::new(manifest, budget.try_acquire(bytes).unwrap());
        let error = project_static_files(skill, "srv").unwrap_err();
        assert_eq!(error.kind, "memory_limit_exceeded");
        assert_eq!(budget.used(), 0);

        let manifest = normal_manifest();
        let frontmatter_bytes = payload_bytes(&manifest.frontmatter).unwrap();
        let limited = crate::budget::ByteBudget::new(frontmatter_bytes - 1);
        let error = frontmatter_map(&manifest, &limited).unwrap_err();
        assert_eq!(error.kind, "memory_limit_exceeded");
        assert_eq!(limited.used(), 0);

        let ample = crate::budget::ByteBudget::new(1 << 20);
        let frontmatter = frontmatter_map(&manifest, &ample).unwrap();
        assert_eq!(ample.used(), frontmatter_bytes);
        drop(frontmatter);
        assert_eq!(ample.used(), 0);
        let skill = Leased::new(manifest, ample.try_acquire(bytes).unwrap());
        let (files, lease) = project_static_files(skill, "srv").unwrap();
        assert_eq!(files["resources"].as_array().unwrap().len(), 48);
        assert_eq!(files["resources"][0]["path"], "references/guide-00.md");
        assert!(lease.bytes() >= payload_bytes(&files).unwrap());
        drop(files);
        drop(lease);
        assert_eq!(ample.used(), 0);
    }

    #[tokio::test]
    async fn show_retains_manifest_during_resource_read_and_leases_its_output() {
        let budget = crate::budget::ByteBudget::new(1 << 20);
        let (mut conn, mut server) = test_connection(budget.clone());
        let manifest = normal_manifest();
        let minimum = payload_bytes(&manifest).unwrap();
        let description = manifest.frontmatter.description.clone();
        let markdown = format!("---\nname: demo\ndescription: {description}\n---\n# Demo\n");
        let mut show = Box::pin(skills_show(
            &conn,
            "srv",
            "skill://demo/SKILL.md",
            Duration::from_secs(5),
        ));
        let get = tokio::select! {
            result = &mut show => panic!("show returned before lookup: {result:?}"),
            request = request(&mut server) => request,
        };
        assert_eq!(get["method"], "skills/get");
        reply(
            &mut server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": get["id"], "result": {"skill": manifest}
            }),
        )
        .await;
        let read = tokio::select! {
            result = &mut show => panic!("show returned before resource read: {result:?}"),
            request = request(&mut server) => request,
        };
        assert_eq!(read["method"], "resources/read");
        assert!(
            budget.used() >= minimum,
            "manifest must stay leased during the resource RPC"
        );
        reply(
            &mut server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": read["id"],
                "result": {"contents": [{
                    "uri": "skill://demo/SKILL.md", "text": markdown, "mimeType": "text/markdown"
                }]}
            }),
        )
        .await;
        let (output, lease) = show.await.unwrap();
        assert_eq!(output["frontmatter"]["description"], description);
        assert_eq!(output["content"], markdown);
        assert_eq!(output["verified"], true);
        assert!(lease.bytes() >= payload_bytes(&output).unwrap());
        drop(output);
        drop(lease);
        drop(server);
        conn.close().await.unwrap();
        drop(conn);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn capability_gate_enforces_version_resources_skills_and_directory_read() {
        assert!(check_skills_capability(None, false).is_err());

        let legacy = peer_info(ProtocolVersion::V_2025_11_25, true, true, true);
        let err = check_skills_capability(Some(&legacy), false).unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");
        assert!(!err.outcome_unknown);

        let no_res = peer_info(ProtocolVersion::V_2026_07_28, false, true, true);
        assert_eq!(
            check_skills_capability(Some(&no_res), false)
                .unwrap_err()
                .code,
            4
        );

        let no_skills = peer_info(ProtocolVersion::V_2026_07_28, true, false, false);
        assert_eq!(
            check_skills_capability(Some(&no_skills), false)
                .unwrap_err()
                .code,
            4
        );

        let basic = peer_info(ProtocolVersion::V_2026_07_28, true, true, false);
        assert!(check_skills_capability(Some(&basic), false).is_ok());
        assert_eq!(
            check_skills_capability(Some(&basic), true)
                .unwrap_err()
                .code,
            4
        );

        let full = peer_info(ProtocolVersion::V_2026_07_28, true, true, true);
        assert!(check_skills_capability(Some(&full), true).is_ok());
    }

    #[test]
    fn selector_validation_distinguishes_uris_names_and_rejects_invalid_inputs() {
        assert!(validate_selector("skill://demo/SKILL.md").unwrap());
        assert!(validate_selector("https://example.com/a/demo/SKILL.md").unwrap());
        assert!(!validate_selector("demo").unwrap());
        assert!(!validate_selector("team/demo").unwrap());

        for bad in [
            "",
            "skill://demo/other.md",
            "skill://demo/SKILL.md?x=1",
            "skill://demo/SKILL.md#frag",
            "../demo",
            "a//b",
            r"a\b",
            "demo\nname",
            "demo?q=1",
        ] {
            let err = validate_selector(bad).unwrap_err();
            assert_eq!(err.code, 2, "{bad:?}");
            assert_eq!(err.kind, "invalid_skill_uri", "{bad:?}");
        }
    }

    #[test]
    fn static_manifest_validation_rejects_encoded_traversal_and_queries() {
        let ok_skill = Skill::new(
            "skill://demo/SKILL.md",
            SkillFrontmatter::new("demo", "desc"),
            SkillResources::Files(vec![
                SkillResource::from_bytes("skill://demo/SKILL.md", b"---\nname: demo\n---\n"),
                SkillResource::from_bytes("skill://demo/refs/guide.md", b"hi"),
            ]),
        );
        validate_static_manifest(&ok_skill).unwrap();

        for bad_uri in [
            "skill://demo/%2e%2E/secret.md",
            "skill://demo/refs/guide.md?raw=1",
            "skill://demo/../other/guide.md",
            "skill://other/guide.md",
        ] {
            let bad_skill = Skill::new(
                "skill://demo/SKILL.md",
                SkillFrontmatter::new("demo", "desc"),
                SkillResources::Files(vec![SkillResource::from_bytes(bad_uri, b"x")]),
            );
            let err = validate_static_manifest(&bad_skill).unwrap_err();
            assert_eq!(err.code, 4, "{bad_uri:?}");
            assert_eq!(err.kind, "skill_integrity", "{bad_uri:?}");
        }
    }

    #[test]
    fn manifest_membership_precheck_blocks_unlisted_uri() {
        let skill = Skill::new(
            "skill://demo/SKILL.md",
            SkillFrontmatter::new("demo", "desc"),
            SkillResources::Files(vec![SkillResource::from_bytes(
                "skill://demo/SKILL.md",
                b"ok",
            )]),
        );
        assert!(
            find_manifest_entry(&skill, "skill://demo/SKILL.md")
                .unwrap()
                .is_some()
        );
        let err = find_manifest_entry(&skill, "skill://demo/secret.txt").unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "skill_integrity");
    }

    #[test]
    fn skills_read_rejects_skill_md_returned_as_blob_with_skill_integrity() {
        let raw_md = b"---\nname: demo\ndescription: desc\n---\nBody\n";
        let entry = SkillResource::from_bytes("skill://demo/SKILL.md", raw_md);
        let skill = Skill::new(
            "skill://demo/SKILL.md",
            SkillFrontmatter::new("demo", "desc"),
            SkillResources::Files(vec![entry.clone()]),
        );
        let budget = crate::budget::ByteBudget::new(64 * 1024);
        // Valid base64 of the exact SKILL.md bytes: must still be rejected because SKILL.md
        // cannot bypass frontmatter verification via the binary blob branch.
        let blob_item = serde_json::json!({
            "uri": "skill://demo/SKILL.md",
            "mimeType": "text/markdown",
            "blob": "LS0tCm5hbWU6IGRlbW8KZGVzY3JpcHRpb246IGRlc2MKLS0tCkJvZHkK"
        });
        let err = verify_resource_item(
            &skill,
            Some(&entry),
            "skill://demo/SKILL.md",
            blob_item,
            budget.empty_lease(),
            &budget,
        )
        .err()
        .expect("SKILL.md blob must be rejected");
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "skill_integrity");
        assert_eq!(budget.used(), 0);
    }

    // Long published URIs are resolved by listing after the short-name probe misses.
    async fn list_demo(server: &mut tokio::io::BufReader<tokio::io::DuplexStream>, skill: &Skill) {
        let get = request(server).await;
        assert_eq!(get["method"], "skills/get");
        assert_eq!(get["params"]["uri"], "skill://demo/SKILL.md");
        reply(
            server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": get["id"],
                "error": {"code": -32602, "message": "use published URI"}
            }),
        )
        .await;
        let list = request(server).await;
        assert_eq!(list["method"], "skills/list");
        reply(
            server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": list["id"],
                "result": {"skills": [skill]}
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn malformed_remote_skill_uri_maps_to_exit_4_instead_of_arguments() {
        let budget = crate::budget::ByteBudget::new(1 << 20);
        let (mut conn, mut server) = test_connection(budget.clone());
        let media_tmp = tempfile::tempdir().unwrap();
        let media = MediaStore::with_options(
            media_tmp.path().join("media"),
            4096,
            60_000,
            Duration::from_secs(1),
            std::sync::Arc::new(|| Ok(1_000)),
        );

        let oversized_uri = format!(
            "skill://host/{}/demo/SKILL.md",
            "a".repeat(super::super::resources::MAX_RESOURCE_URI_BYTES)
        );
        let c1_uri = "skill://host/\u{0085}/demo/SKILL.md".to_owned();

        for bad_uri in [oversized_uri, c1_uri] {
            let remote_skill = Skill::new(
                bad_uri,
                SkillFrontmatter::new("demo", "desc"),
                SkillResources::Dynamic,
            );
            let mut show_fut = Box::pin(skills_show(&conn, "srv", "demo", Duration::from_secs(5)));
            tokio::select! {
                res = &mut show_fut => panic!("early finish: {res:?}"),
                () = list_demo(&mut server, &remote_skill) => {}
            }
            let err = show_fut.await.unwrap_err();
            assert_eq!(err.code, 4);
            assert_eq!(err.kind, "skill_integrity");
        }

        // Near-limit remote skill.uri (< 8 KiB) + valid local rel_path exceeding 8 KiB
        // after concatenation must also return exit 4, never exit 2 ("arguments").
        let near_limit_uri = format!(
            "skill://host/{}/demo/SKILL.md",
            "b".repeat(super::super::resources::MAX_RESOURCE_URI_BYTES - 32)
        );
        assert!(validate_resource_uri(&near_limit_uri).is_ok());
        let near_skill = Skill::new(
            near_limit_uri.clone(),
            SkillFrontmatter::new("demo", "desc"),
            SkillResources::Dynamic,
        );
        let mut read_fut = Box::pin(skills_read(
            &conn,
            "srv",
            "demo",
            "references/extra-long-guide-filename.md",
            true,
            &media,
            Duration::from_secs(5),
        ));
        tokio::select! {
            _ = &mut read_fut => panic!("early finish"),
            () = list_demo(&mut server, &near_skill) => {}
        }
        let refresh = tokio::select! {
            _ = &mut read_fut => panic!("early finish"),
            req = request(&mut server) => req,
        };
        assert_eq!(refresh["method"], "skills/get");
        assert_eq!(refresh["params"]["uri"], near_limit_uri);
        reply(
            &mut server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": refresh["id"],
                "result": {"skill": near_skill}
            }),
        )
        .await;
        let Err(err) = read_fut.await else {
            panic!("expected error for oversized skill resource URI");
        };
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "skill_integrity");

        // Near-limit remote skill.uri (< 8 KiB) + valid local rel_dir exceeding 8 KiB
        // after concatenation must reject locally before calling resources/directory/read.
        let mut files_fut = Box::pin(skills_files(
            &conn,
            "srv",
            "demo",
            Some("references/extra-long-guide-dir"),
            Duration::from_secs(5),
        ));
        tokio::select! {
            _ = &mut files_fut => panic!("early finish"),
            () = list_demo(&mut server, &near_skill) => {}
        }
        let Err(err) = files_fut.await else {
            panic!("expected error for oversized skill directory URI");
        };
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "skill_integrity");

        drop(server);
        conn.close().await.unwrap();
        drop(conn);
        assert_eq!(budget.used(), 0);
    }
}
