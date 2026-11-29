//! Generic MCP Resources primitives: URI validation, capability gating,
//! bounded paginated listing, and lossless `resources/read`.
use std::{collections::HashSet, time::Duration};

use rmcp::model::{PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse};
use serde_json::Value;
use tokio::time::{Instant, timeout};

use super::{
    connection::McpConnection,
    ingress::{busy_capture, observed_result, service_failure},
    types::{McpOpError as Failure, routing_header_payload_bound},
};
use crate::budget::{ByteLease, Leased, format_bytes};

pub const MAX_RESOURCE_URI_BYTES: usize = 8 * 1024;
pub const MAX_RESOURCE_CONTENTS: usize = 256;
const MAX_RESOURCE_PAGES: usize = 256;
const MAX_RESOURCES: usize = 10_000;

pub fn validate_resource_uri(uri: &str) -> Result<(), Failure> {
    if uri.is_empty() || uri.len() > MAX_RESOURCE_URI_BYTES || uri.chars().any(char::is_control) {
        return Err(Failure::new(
            2,
            "arguments",
            format!(
                "Resource URI must be 1..={MAX_RESOURCE_URI_BYTES} UTF-8 bytes without control characters"
            ),
        ));
    }
    Ok(())
}

fn remaining_budget(deadline: Instant, context: &str) -> Result<Duration, Failure> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Failure::new(5, "timeout", format!("{context} timed out")));
    }
    Ok(remaining)
}

#[derive(Clone, Copy)]
enum ListKind {
    Resources,
    Templates,
}

impl ListKind {
    fn method(self) -> &'static str {
        match self {
            Self::Resources => "resources/list",
            Self::Templates => "resources/templates/list",
        }
    }

    fn items_key(self) -> &'static str {
        match self {
            Self::Resources => "resources",
            Self::Templates => "resourceTemplates",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Resources => "Resources listing",
            Self::Templates => "Resource templates listing",
        }
    }
}

async fn walk_resource_pages(
    conn: &McpConnection,
    kind: ListKind,
    deadline: Instant,
) -> Result<Leased<Vec<Value>>, Failure> {
    conn.check_resources_support()?;
    let budget = remaining_budget(deadline, kind.label())?;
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
        let mut pages_lease = conn.limits.budget.empty_lease();
        let mut cursors_lease = conn.limits.budget.empty_lease();
        let mut cursor_owner = conn.limits.budget.empty_lease();
        let mut pages = Vec::new();
        let mut cursors = HashSet::new();
        let mut cursor: Option<String> = None;
        let mut count = 0usize;
        let mut bytes = 0usize;

        for _ in 0..MAX_RESOURCE_PAGES {
            let mut params = PaginatedRequestParams::default();
            params.cursor = cursor;
            let next_cursor = match kind {
                ListKind::Resources => {
                    let fut = conn.peer.list_resources(Some(params));
                    let mut page = tokio::select! {
                        biased;
                        () = conn.termination.cancelled() => {
                            conn.abort_service();
                            return Err(conn.termination.failure(false));
                        }
                        res = fut => res.map_err(|e| {
                            service_failure(e, false, &conn.ingress, &conn.termination)
                        })?,
                    };
                    page.next_cursor.take()
                }
                ListKind::Templates => {
                    let fut = conn.peer.list_resource_templates(Some(params));
                    let mut page = tokio::select! {
                        biased;
                        () = conn.termination.cancelled() => {
                            conn.abort_service();
                            return Err(conn.termination.failure(false));
                        }
                        res = fut => res.map_err(|e| {
                            service_failure(e, false, &conn.ingress, &conn.termination)
                        })?,
                    };
                    page.next_cursor.take()
                }
            };

            let (_, raw_page, page_lease) =
                observed_result(conn.ingress.take(), Some(kind.method()), false)?;
            pages_lease.merge(page_lease);

            let items = raw_page
                .get(kind.items_key())
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    Failure::new(
                        4,
                        "mcp_protocol",
                        format!(
                            "{} response missing '{}' array",
                            kind.method(),
                            kind.items_key()
                        ),
                    )
                })?;
            count = count.saturating_add(items.len());
            if count > MAX_RESOURCES {
                return Err(Failure::new(
                    4,
                    "mcp_protocol",
                    format!("{} exceeds the {MAX_RESOURCES} item limit", kind.label()),
                )
                .into());
            }

            let page_bytes = crate::json::serialized_len(&raw_page).map_err(|e| {
                Failure::new(
                    4,
                    "mcp_protocol",
                    format!("Invalid {} page: {e}", kind.method()),
                )
            })?;
            bytes = bytes.saturating_add(page_bytes);
            if bytes > conn.limits.max_tool_catalog_bytes {
                return Err(Failure::new(
                    4,
                    "mcp_protocol",
                    format!(
                        "{} exceeds the {} size limit",
                        kind.label(),
                        format_bytes(conn.limits.max_tool_catalog_bytes)
                    ),
                )
                .into());
            }
            pages.push(raw_page);

            let cursor_bytes = next_cursor.as_ref().map_or(0, String::capacity);
            if !cursor_owner.try_grow(cursor_bytes.saturating_sub(cursor_owner.bytes())) {
                return Err(Failure::new(
                    1,
                    "memory_limit_exceeded",
                    format!("{} cursors exceed the active memory limit", kind.label()),
                )
                .into());
            }
            cursor_owner.shrink_to(cursor_bytes);
            cursor = next_cursor;
            if let Some(c) = &cursor {
                if !cursors_lease.try_grow(c.len()) {
                    return Err(Failure::new(
                        1,
                        "memory_limit_exceeded",
                        format!("{} cursors exceed the active memory limit", kind.label()),
                    )
                    .into());
                }
                if !cursors.insert(c.clone()) {
                    return Err(Failure::new(
                        4,
                        "mcp_protocol",
                        format!("{} repeated a pagination cursor", kind.label()),
                    )
                    .into());
                }
            } else {
                return Ok(Leased::new(pages, pages_lease));
            }
        }
        Err(Failure::new(
            4,
            "mcp_protocol",
            format!(
                "{} exceeds the {MAX_RESOURCE_PAGES}-page pagination limit",
                kind.label()
            ),
        )
        .into())
    };

    match timeout(budget, listing).await {
        Ok(Ok(pages)) => Ok(pages),
        Ok(Err(err)) => Err(Failure::from_error(
            conn.attach_stderr_tail(err).await,
            false,
        )),
        Err(_) => Err(Failure::new(
            5,
            "timeout",
            format!("{} timed out", kind.label()),
        )),
    }
}

pub async fn list_resources(
    conn: &McpConnection,
    deadline: Instant,
) -> Result<Leased<Vec<Value>>, Failure> {
    walk_resource_pages(conn, ListKind::Resources, deadline).await
}

pub async fn list_resource_templates(
    conn: &McpConnection,
    deadline: Instant,
) -> Result<Leased<Vec<Value>>, Failure> {
    walk_resource_pages(conn, ListKind::Templates, deadline).await
}

pub async fn read_resource_raw(
    conn: &McpConnection,
    uri: &str,
    deadline: Instant,
) -> Result<(Value, ByteLease), Failure> {
    validate_resource_uri(uri)?;
    conn.check_resources_support()?;
    let budget = remaining_budget(deadline, "Resource read")?;
    let copies = if conn.http { 2 } else { 1 };
    let header_bytes = if conn.http {
        routing_header_payload_bound(uri)
    } else {
        0
    };
    let _param_lease = conn
        .limits
        .budget
        .try_acquire(
            uri.len()
                .saturating_mul(copies)
                .saturating_add(header_bytes.saturating_mul(5)),
        )
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Resource URI and routing headers exceed the active memory limit",
            )
        })?;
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

    let read = async {
        let fut = conn
            .peer
            .read_resource_once(ReadResourceRequestParams::new(uri.to_owned()));
        let res = tokio::select! {
            biased;
            () = conn.termination.cancelled() => {
                conn.abort_service();
                return Err(conn.termination.failure(false));
            }
            res = fut => res.map_err(|e| {
                service_failure(e, false, &conn.ingress, &conn.termination)
            })?,
        };
        if !matches!(res, ReadResourceResponse::Complete(_)) {
            return Err(Failure::new(
                4,
                "mcp_protocol",
                "Resource requires unsupported interactive input",
            )
            .into());
        }
        let (_, raw, lease) = observed_result(conn.ingress.take(), Some("resources/read"), false)?;
        let Some(contents) = raw.get("contents").and_then(Value::as_array) else {
            return Err(Failure::new(
                4,
                "mcp_protocol",
                "resources/read response is missing 'contents' array",
            )
            .into());
        };
        if contents.len() > MAX_RESOURCE_CONTENTS {
            return Err(Failure::new(
                4,
                "mcp_protocol",
                format!(
                    "resources/read response exceeds the {MAX_RESOURCE_CONTENTS} content item limit"
                ),
            )
            .into());
        }
        Ok((raw, lease))
    };

    match timeout(budget, read).await {
        Ok(Ok(res)) => Ok(res),
        Ok(Err(err)) => Err(Failure::from_error(
            conn.attach_stderr_tail(err).await,
            false,
        )),
        Err(_) => Err(Failure::new(5, "timeout", "Resource read timed out")),
    }
}

impl McpConnection {
    pub fn check_resources_support(&self) -> Result<(), Failure> {
        let Some(info) = self.peer.peer_info() else {
            return Err(Failure::new(
                4,
                "mcp_protocol",
                "MCP server info is missing",
            ));
        };
        if info.capabilities.resources.is_none() {
            return Err(Failure::new(
                4,
                "mcp_protocol",
                "MCP server does not advertise the resources capability",
            ));
        }
        Ok(())
    }

    pub async fn list_resources(&self, deadline: Instant) -> Result<Leased<Vec<Value>>, Failure> {
        list_resources(self, deadline).await
    }

    pub async fn list_resource_templates(
        &self,
        deadline: Instant,
    ) -> Result<Leased<Vec<Value>>, Failure> {
        list_resource_templates(self, deadline).await
    }

    pub async fn read_resource_raw(
        &self,
        uri: &str,
        deadline: Instant,
    ) -> Result<(Value, ByteLease), Failure> {
        read_resource_raw(self, uri, deadline).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::{Implementation, InitializeResult, ProtocolVersion, ServerCapabilities};
    use serde_json::json;

    fn test_connection(
        budget: std::sync::Arc<crate::budget::ByteBudget>,
        max_response_bytes: usize,
        has_resources: bool,
    ) -> (McpConnection, tokio::io::BufReader<tokio::io::DuplexStream>) {
        use super::super::{
            catalog::ToolCatalogCache,
            connection::Handler,
            events::{EventNotificationTransport, EventRouter, EventSchemaCache},
            ingress::Ingress,
            stdio::ChildTransport,
            types::{CleanupState, McpLimits, TransportTermination},
        };
        use std::sync::{Arc, atomic::AtomicBool};

        let mut caps = ServerCapabilities::default();
        if has_resources {
            caps.resources = Some(Default::default());
        }
        let mut init = InitializeResult::new(caps);
        init.protocol_version = ProtocolVersion::V_2026_07_28;
        init.server_info = Implementation::new("srv", "1.0");

        let ingress = Ingress::default();
        let termination = Arc::new(TransportTermination::default());
        let router = EventRouter::new(budget.clone());
        let tools_changed = Arc::new(AtomicBool::new(false));
        let tool_cache = Arc::new(ToolCatalogCache::new());
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(client);
        let service = rmcp::service::serve_directly(
            Handler {
                tools_changed: tools_changed.clone(),
                tool_cache: tool_cache.clone(),
            },
            EventNotificationTransport::new(
                ChildTransport::from_parts(
                    read,
                    write,
                    ingress.clone(),
                    termination.clone(),
                    max_response_bytes,
                    budget.clone(),
                ),
                router.clone(),
                termination.clone(),
            ),
            Some(init.into()),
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
                max_response_bytes,
                budget: budget.clone(),
                ..McpLimits::default()
            },
            server: Leased::new(Vec::new(), budget.empty_lease()),
            closing: None,
            cleanup: CleanupState::default(),
            tools_changed,
            tool_cache,
            http: false,
        };
        (connection, tokio::io::BufReader::new(server))
    }

    async fn read_req(server: &mut tokio::io::BufReader<tokio::io::DuplexStream>) -> Value {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        assert!(server.read_line(&mut line).await.unwrap() > 0);
        serde_json::from_str(&line).unwrap()
    }

    async fn write_resp(
        server: &mut tokio::io::BufReader<tokio::io::DuplexStream>,
        message: Value,
    ) {
        use tokio::io::AsyncWriteExt;
        let mut bytes = serde_json::to_vec(&message).unwrap();
        bytes.push(b'\n');
        server.get_mut().write_all(&bytes).await.unwrap();
    }

    #[test]
    fn validate_resource_uri_enforces_bounds_and_control_chars() {
        assert!(validate_resource_uri("file:///a.txt").is_ok());
        assert!(validate_resource_uri(&"a".repeat(MAX_RESOURCE_URI_BYTES)).is_ok());

        for bad in [
            "",
            &"a".repeat(MAX_RESOURCE_URI_BYTES + 1),
            "file:///a\0b",
            "file:///a\nb",
            "file:///a\x7fb",
            "file:///a\u{0085}b",
        ] {
            let err = validate_resource_uri(bad).unwrap_err();
            assert_eq!(err.code, 2, "{bad:?}");
            assert_eq!(err.kind, "arguments", "{bad:?}");
        }
    }

    #[tokio::test]
    async fn missing_resources_capability_fails_locally_without_network() {
        let budget = crate::budget::ByteBudget::new(1 << 20);
        let (mut conn, mut server) = test_connection(budget.clone(), 64 * 1024, false);
        let deadline = Instant::now() + Duration::from_secs(5);

        let err = conn.check_resources_support().unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");

        let err = list_resources(&conn, deadline).await.unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");

        let err = list_resource_templates(&conn, deadline).await.unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");

        let err = read_resource_raw(&conn, "file:///x", deadline)
            .await
            .unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");

        // Confirm nothing was sent over the wire.
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        assert!(
            timeout(Duration::from_millis(50), server.read_line(&mut line))
                .await
                .is_err()
        );

        drop(server);
        conn.close().await.unwrap();
        drop(conn);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn list_resources_and_templates_paginate_and_reject_duplicate_cursor() {
        let budget = crate::budget::ByteBudget::new(1 << 20);
        let (mut conn, mut server) = test_connection(budget.clone(), 64 * 1024, true);
        let deadline = Instant::now() + Duration::from_secs(5);

        // Multi-page resources/list
        let mut list_fut = Box::pin(list_resources(&conn, deadline));
        let req1 = tokio::select! {
            res = &mut list_fut => panic!("unexpected early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        assert_eq!(req1["method"], "resources/list");
        write_resp(
            &mut server,
            json!({
                "jsonrpc": "2.0",
                "id": req1["id"],
                "result": {
                    "resources": [{"uri": "file:///1.txt", "name": "one"}],
                    "nextCursor": "p2"
                }
            }),
        )
        .await;
        let req2 = tokio::select! {
            res = &mut list_fut => panic!("unexpected early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        assert_eq!(req2["method"], "resources/list");
        assert_eq!(req2["params"]["cursor"], "p2");
        write_resp(
            &mut server,
            json!({
                "jsonrpc": "2.0",
                "id": req2["id"],
                "result": {
                    "resources": [{"uri": "file:///2.txt", "name": "two"}]
                }
            }),
        )
        .await;
        let pages = list_fut.await.unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0]["resources"][0]["uri"], "file:///1.txt");
        assert_eq!(pages[1]["resources"][0]["uri"], "file:///2.txt");
        drop(pages);

        // Multi-page resources/templates/list
        let mut tmpl_fut = Box::pin(list_resource_templates(&conn, deadline));
        let req1 = tokio::select! {
            res = &mut tmpl_fut => panic!("unexpected early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        assert_eq!(req1["method"], "resources/templates/list");
        write_resp(
            &mut server,
            json!({
                "jsonrpc": "2.0",
                "id": req1["id"],
                "result": {
                    "resourceTemplates": [{"uriTemplate": "file:///{a}", "name": "a"}],
                    "nextCursor": "tp2"
                }
            }),
        )
        .await;
        let req2 = tokio::select! {
            res = &mut tmpl_fut => panic!("unexpected early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        assert_eq!(req2["method"], "resources/templates/list");
        assert_eq!(req2["params"]["cursor"], "tp2");
        write_resp(
            &mut server,
            json!({
                "jsonrpc": "2.0",
                "id": req2["id"],
                "result": {
                    "resourceTemplates": [{"uriTemplate": "file:///{b}", "name": "b"}]
                }
            }),
        )
        .await;
        let tpages = tmpl_fut.await.unwrap();
        assert_eq!(tpages.len(), 2);
        assert_eq!(
            tpages[0]["resourceTemplates"][0]["uriTemplate"],
            "file:///{a}"
        );
        assert_eq!(
            tpages[1]["resourceTemplates"][0]["uriTemplate"],
            "file:///{b}"
        );
        drop(tpages);

        // Duplicate cursor rejected
        let mut dup_fut = Box::pin(list_resources(&conn, deadline));
        let req1 = tokio::select! {
            res = &mut dup_fut => panic!("unexpected early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        write_resp(
            &mut server,
            json!({
                "jsonrpc": "2.0",
                "id": req1["id"],
                "result": { "resources": [], "nextCursor": "loop" }
            }),
        )
        .await;
        let req2 = tokio::select! {
            res = &mut dup_fut => panic!("unexpected early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        write_resp(
            &mut server,
            json!({
                "jsonrpc": "2.0",
                "id": req2["id"],
                "result": { "resources": [], "nextCursor": "loop" }
            }),
        )
        .await;
        let err = dup_fut.await.unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");

        drop(server);
        conn.close().await.unwrap();
        drop(conn);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn read_resource_raw_supports_zero_one_and_many_items() {
        let budget = crate::budget::ByteBudget::new(1 << 20);
        let (mut conn, mut server) = test_connection(budget.clone(), 64 * 1024, true);
        let deadline = Instant::now() + Duration::from_secs(5);

        for contents in [
            json!([]),
            json!([{"uri": "file:///other.txt", "text": "single"}]),
            json!([
                {"uri": "file:///part1.txt", "text": "one"},
                {"uri": "file:///part2.bin", "mimeType": "image/png", "blob": "AQID"}
            ]),
        ] {
            let expected_len = contents.as_array().unwrap().len();
            let mut fut = Box::pin(read_resource_raw(&conn, "file:///req.txt", deadline));
            let req = tokio::select! {
                res = &mut fut => panic!("unexpected early finish: {res:?}"),
                req = read_req(&mut server) => req,
            };
            assert_eq!(req["method"], "resources/read");
            assert_eq!(req["params"]["uri"], "file:///req.txt");
            write_resp(
                &mut server,
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": { "contents": contents }
                }),
            )
            .await;
            let (raw, lease) = fut.await.unwrap();
            assert_eq!(raw["contents"].as_array().unwrap().len(), expected_len);
            drop(raw);
            drop(lease);
        }

        drop(server);
        conn.close().await.unwrap();
        drop(conn);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn read_resource_raw_enforces_256_item_cap_and_list_rejects_oversized_cursor() {
        let budget = crate::budget::ByteBudget::new(4 << 20);
        let (mut conn, mut server) = test_connection(budget.clone(), 1 << 20, true);
        let deadline = Instant::now() + Duration::from_secs(5);

        let exact_items: Vec<Value> = (0..MAX_RESOURCE_CONTENTS)
            .map(|i| json!({"uri": format!("file:///{i}.txt"), "text": "x"}))
            .collect();
        let mut ok_fut = Box::pin(read_resource_raw(&conn, "file:///batch", deadline));
        let req = tokio::select! {
            res = &mut ok_fut => panic!("early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        write_resp(
            &mut server,
            json!({"jsonrpc": "2.0", "id": req["id"], "result": {"contents": exact_items}}),
        )
        .await;
        let (raw, lease) = ok_fut.await.unwrap();
        assert_eq!(
            raw["contents"].as_array().unwrap().len(),
            MAX_RESOURCE_CONTENTS
        );
        drop(raw);
        drop(lease);

        let over_items: Vec<Value> = (0..=MAX_RESOURCE_CONTENTS)
            .map(|i| json!({"uri": format!("file:///{i}.txt"), "text": "x"}))
            .collect();
        let mut err_fut = Box::pin(read_resource_raw(&conn, "file:///batch", deadline));
        let req = tokio::select! {
            res = &mut err_fut => panic!("early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        write_resp(
            &mut server,
            json!({"jsonrpc": "2.0", "id": req["id"], "result": {"contents": over_items}}),
        )
        .await;
        let err = err_fut.await.unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");

        // Oversized nextCursor (> 64 KiB) in resources/list becomes exit 4 mcp_protocol.
        let huge_cursor = "x".repeat(super::super::ingress::MAX_CURSOR_BYTES + 1);
        let mut list_fut = Box::pin(list_resources(&conn, deadline));
        let req = tokio::select! {
            res = &mut list_fut => panic!("early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        write_resp(
            &mut server,
            json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"resources": [], "nextCursor": huge_cursor}
            }),
        )
        .await;
        let err = list_fut.await.unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");

        drop(server);
        conn.close().await.unwrap();
        drop(conn);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn overlapping_catalog_refresh_preserves_inflight_list_changed() {
        use std::sync::atomic::Ordering;

        for consume_notification in [false, true] {
            let budget = crate::budget::ByteBudget::new(1 << 20);
            let (mut conn, mut server) = test_connection(budget.clone(), 64 * 1024, true);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut first = Box::pin(conn.cached_tool_catalog(false, deadline));
            let request = tokio::select! {
                result = &mut first => panic!("catalog completed before its reply: {result:?}"),
                request = read_req(&mut server) => request,
            };
            assert_eq!(request["method"], "tools/list");
            write_resp(
                &mut server,
                json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
            )
            .await;
            timeout(Duration::from_secs(5), async {
                while !conn.tools_changed.load(Ordering::Acquire) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            if consume_notification {
                assert!(conn.take_tools_changed());
            }
            let overlapping = conn.cached_tool_catalog(true, deadline).await.unwrap_err();
            assert!(
                overlapping
                    .to_string()
                    .contains("already has an operation in progress")
            );
            assert_eq!(
                conn.tools_changed.load(Ordering::Acquire),
                !consume_notification
            );
            write_resp(
                &mut server,
                json!({
                    "jsonrpc": "2.0", "id": request["id"],
                    "result": {"tools": [{"name": "before", "inputSchema": {"type": "object"}}]}
                }),
            )
            .await;
            let stale = first.await.unwrap();
            assert!(stale.names().contains("before"));
            assert!(conn.fresh_tool_catalog().is_none());
            drop(stale);

            let mut next = Box::pin(conn.cached_tool_catalog(false, deadline));
            let request = tokio::select! {
                result = &mut next => panic!("catalog reused the invalidated snapshot: {result:?}"),
                request = read_req(&mut server) => request,
            };
            write_resp(
                &mut server,
                json!({
                    "jsonrpc": "2.0", "id": request["id"],
                    "result": {"tools": [{"name": "after", "inputSchema": {"type": "object"}}]}
                }),
            )
            .await;
            let fresh = next.await.unwrap();
            assert!(fresh.names().contains("after"));
            assert!(std::sync::Arc::ptr_eq(
                &fresh,
                &conn.cached_tool_catalog(false, deadline).await.unwrap()
            ));
            drop(fresh);
            drop(server);
            conn.close().await.unwrap();
            drop(conn);
            assert_eq!(budget.used(), 0);
        }
    }

    #[tokio::test]
    async fn dropping_connection_without_close_immediately_releases_tool_cache_lease() {
        let budget = crate::budget::ByteBudget::new(1 << 20);
        let (conn, mut server) = test_connection(budget.clone(), 64 * 1024, true);
        // Retain a clone of the shared cache handle (simulating an in-flight service Handler)
        // to prove McpConnection::drop explicitly clears the cached lease synchronously.
        let shared_cache = conn.tool_cache.clone();

        let mut list_fut = Box::pin(conn.list_tools(Duration::from_secs(5)));
        let req = tokio::select! {
            res = &mut list_fut => panic!("early finish: {res:?}"),
            req = read_req(&mut server) => req,
        };
        assert_eq!(req["method"], "tools/list");
        write_resp(
            &mut server,
            json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "tools": [{
                        "name": "echo",
                        "description": "d".repeat(2048),
                        "inputSchema": {"type": "object"}
                    }]
                }
            }),
        )
        .await;
        let tools = list_fut.await.unwrap();
        assert_eq!(tools.len(), 1);
        drop(tools);
        assert!(shared_cache.get_fresh(Instant::now()).is_some());
        assert!(budget.used() > 2048);

        drop(conn);
        assert!(shared_cache.get_fresh(Instant::now()).is_none());
        drop(server);
        drop(shared_cache);
        assert_eq!(budget.used(), 0);
    }
}
