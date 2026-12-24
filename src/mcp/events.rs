//! MCP Events (SEP-3415) capability checks, notification routing, and HTTP routing headers.
use std::{
    collections::{HashMap, HashSet},
    fmt,
    hash::{Hash, Hasher},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::Result;
use http::{HeaderName, HeaderValue};
use rmcp::{
    RoleClient,
    model::{
        ClientJsonRpcMessage, ClientNotification, ClientRequest, CustomNotification, GetMeta,
        ProtocolVersion, RequestId, ServerJsonRpcMessage, ServerNotification, ServerPeerInfo,
    },
    service::RequestHandle,
    transport::Transport,
};
use serde_json::{Map, Value};
use tokio::sync::mpsc;

pub use super::types::EVENTS_EXTENSION_ID;
use super::{
    ingress::Ingress,
    types::{FailureKind, TransportTermination, failure},
};
use crate::budget::{ByteBudget, Leased, format_bytes};
use crate::discovery::{diagnostic_preview, safe_text};

pub const MAX_EVENT_NOTIFICATION_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EVENT_PAGES: usize = 100;
const EVENT_CHANNEL_CAPACITY: usize = 128;
const CANCEL_TIMEOUT: Duration = Duration::from_secs(2);

const BASE64_HEADER_PREFIX: &str = "=?base64?";
const BASE64_HEADER_SUFFIX: &str = "?=";
const HEADER_MCP_NAME: &str = "Mcp-Name";
const HEADER_MCP_PARAM_PREFIX: &str = "Mcp-Param-";

pub(super) type EventSchemaCache = Arc<RwLock<Option<Leased<HashMap<String, Map<String, Value>>>>>>;

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PollEventsParams {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_events: Option<u64>,
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamEventsParams {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_ms: Option<u64>,
}

#[derive(Debug)]
pub struct EventNotification {
    pub method: String,
    pub params: Option<Value>,
    pub subscription_id: RequestId,
}

type SharedRequestHandle = Arc<Mutex<Option<RequestHandle<RoleClient>>>>;

struct SubscriptionSlot {
    sender: Option<mpsc::Sender<Leased<EventNotification>>>,
    pending_receiver: Option<mpsc::Receiver<Leased<EventNotification>>>,
    request_handle: Option<SharedRequestHandle>,
    cancel_on_attach: bool,
}

impl SubscriptionSlot {
    fn complete(&mut self) {
        self.cancel_on_attach = false;
        self.sender.take();
        if let Some(handle) = self.request_handle.take() {
            handle.lock().unwrap_or_else(|p| p.into_inner()).take();
        }
    }
}

#[derive(Clone)]
pub(super) struct EventRouter {
    slots: Arc<Mutex<HashMap<RequestId, SubscriptionSlot>>>,
    budget: Arc<ByteBudget>,
    max_notification_bytes: usize,
    channel_capacity: usize,
}

impl EventRouter {
    pub(super) fn new(budget: Arc<ByteBudget>) -> Self {
        Self::with_limits(budget, MAX_EVENT_NOTIFICATION_BYTES, EVENT_CHANNEL_CAPACITY)
    }

    fn with_limits(
        budget: Arc<ByteBudget>,
        max_notification_bytes: usize,
        channel_capacity: usize,
    ) -> Self {
        Self {
            slots: Arc::new(Mutex::new(HashMap::new())),
            budget,
            max_notification_bytes,
            channel_capacity,
        }
    }

    /// Pre-register before writing `events/stream` on the wire so early
    /// `notifications/events/active` frames are never dropped.
    pub(super) fn pre_register(&self, id: RequestId) {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        slots.entry(id).or_insert_with(|| {
            let (sender, receiver) = mpsc::channel(self.channel_capacity);
            SubscriptionSlot {
                sender: Some(sender),
                pending_receiver: Some(receiver),
                request_handle: None,
                cancel_on_attach: false,
            }
        });
    }

    pub(super) fn take_receiver(
        &self,
        id: &RequestId,
    ) -> mpsc::Receiver<Leased<EventNotification>> {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(slot) = slots.get_mut(id)
            && let Some(receiver) = slot.pending_receiver.take()
        {
            return receiver;
        }
        let (sender, receiver) = mpsc::channel(self.channel_capacity);
        slots.insert(
            id.clone(),
            SubscriptionSlot {
                sender: Some(sender),
                pending_receiver: None,
                request_handle: None,
                cancel_on_attach: false,
            },
        );
        receiver
    }

    pub(super) fn attach_handle(&self, id: &RequestId, handle: SharedRequestHandle) {
        let cancel_now = {
            let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = slots.get_mut(id) {
                if slot.cancel_on_attach {
                    true
                } else if slot.sender.is_none() {
                    handle.lock().unwrap_or_else(|p| p.into_inner()).take();
                    false
                } else {
                    slot.request_handle = Some(handle.clone());
                    false
                }
            } else {
                false
            }
        };
        if cancel_now {
            spawn_cancel_handle(handle, Some("stream terminated".into()));
        }
    }

    fn complete(&self, id: &RequestId) {
        if let Some(slot) = self
            .slots
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(id)
        {
            slot.complete();
        }
    }

    fn complete_all(&self) {
        for slot in self
            .slots
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values_mut()
        {
            slot.complete();
        }
    }

    pub(super) fn unregister(&self, id: &RequestId) {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        slots.remove(id);
    }

    pub(super) fn route(
        &self,
        notification: CustomNotification,
        termination: &TransportTermination,
    ) {
        let Some(subscription_id) = notification.get_meta().subscription_id() else {
            return;
        };
        let params_bytes = match notification.params.as_ref() {
            Some(params) => match crate::json::serialized_len(params) {
                Ok(len) => len,
                Err(_) => return,
            },
            None => 0,
        };
        let payload_bytes = notification.method.len().saturating_add(params_bytes);
        if payload_bytes > self.max_notification_bytes {
            termination.terminate(
                FailureKind::Transport,
                format!(
                    "MCP event notification exceeds the {} limit",
                    format_bytes(self.max_notification_bytes)
                ),
            );
            return;
        }
        let Some(lease) = self.budget.try_acquire(payload_bytes) else {
            termination.terminate(
                FailureKind::Transport,
                format!(
                    "MCP event notification exceeded the {} active memory limit",
                    format_bytes(self.budget.limit())
                ),
            );
            return;
        };
        let is_terminated = notification.method == "notifications/events/terminated";
        let leased = Leased::new(
            EventNotification {
                method: notification.method,
                params: notification.params,
                subscription_id: subscription_id.clone(),
            },
            lease,
        );
        let (permit, handle_to_cancel) = {
            let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
            let Some(slot) = slots.get_mut(&subscription_id) else {
                return;
            };
            let Some(sender) = slot.sender.clone() else {
                return;
            };
            let permit = sender.try_reserve_owned().ok();
            if permit.is_none() {
                // Preserve queued frames for a late receiver, then signal EOF at the gap.
                slot.sender.take();
            }
            let handle = if permit.is_none() || is_terminated {
                slot.cancel_on_attach = true;
                slot.request_handle.take()
            } else {
                None
            };
            (permit, handle)
        };
        if let Some(permit) = permit {
            permit.send(leased);
        }
        if let Some(handle) = handle_to_cancel {
            spawn_cancel_handle(handle, Some("stream terminated".into()));
        }
    }
}

async fn cancel_handle(handle: RequestHandle<RoleClient>, reason: Option<String>) {
    let _ = tokio::time::timeout(CANCEL_TIMEOUT, handle.cancel(reason)).await;
}

fn spawn_cancel_handle(handle: SharedRequestHandle, reason: Option<String>) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let taken = handle.lock().unwrap_or_else(|p| p.into_inner()).take();
            if let Some(request_handle) = taken {
                cancel_handle(request_handle, reason).await;
            }
        });
    }
}

pub struct EventStreamHandle {
    id: RequestId,
    handle: SharedRequestHandle,
    router: EventRouter,
    ingress: Ingress,
}

impl EventStreamHandle {
    pub(super) fn new(
        handle: RequestHandle<RoleClient>,
        router: EventRouter,
        ingress: Ingress,
    ) -> Self {
        let id = handle.id.clone();
        router.pre_register(id.clone());
        let shared = Arc::new(Mutex::new(Some(handle)));
        router.attach_handle(&id, shared.clone());
        Self {
            id,
            handle: shared,
            router,
            ingress,
        }
    }

    pub fn id(&self) -> &RequestId {
        &self.id
    }

    pub async fn is_cancelled(&self) -> bool {
        self.handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_none()
    }

    pub async fn cancel(&self) -> Result<()> {
        self.router.unregister(&self.id);
        self.ingress.untrack(&self.id);
        let taken = self.handle.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(handle) = taken {
            cancel_handle(handle, Some("client cancelled".into())).await;
        }
        Ok(())
    }
}

impl Drop for EventStreamHandle {
    fn drop(&mut self) {
        self.router.unregister(&self.id);
        self.ingress.untrack(&self.id);
        spawn_cancel_handle(self.handle.clone(), None);
    }
}

pub struct EventStreamReceiver {
    buffered: Option<Leased<EventNotification>>,
    rx: mpsc::Receiver<Leased<EventNotification>>,
}

impl EventStreamReceiver {
    pub(super) fn new(
        buffered: Option<Leased<EventNotification>>,
        rx: mpsc::Receiver<Leased<EventNotification>>,
    ) -> Self {
        Self { buffered, rx }
    }

    pub async fn recv(&mut self) -> Option<Leased<EventNotification>> {
        if let Some(first) = self.buffered.take() {
            return Some(first);
        }
        self.rx.recv().await
    }

    pub fn try_recv(
        &mut self,
    ) -> std::result::Result<Leased<EventNotification>, mpsc::error::TryRecvError> {
        if let Some(first) = self.buffered.take() {
            return Ok(first);
        }
        self.rx.try_recv()
    }
}

/// Wraps an underlying MCP client transport to strip legacy `events` extensions
/// on `<= 2025-11-25` `initialize` requests and route `notifications/events/*`
/// to per-subscription bounded channels.
pub(super) struct EventNotificationTransport<T> {
    inner: T,
    router: EventRouter,
    termination: Arc<TransportTermination>,
}

impl<T> EventNotificationTransport<T> {
    pub(super) fn new(
        inner: T,
        router: EventRouter,
        termination: Arc<TransportTermination>,
    ) -> Self {
        Self {
            inner,
            router,
            termination,
        }
    }
}

impl<T> Transport<RoleClient> for EventNotificationTransport<T>
where
    T: Transport<RoleClient> + Send,
{
    type Error = T::Error;

    fn send(
        &mut self,
        mut item: ClientJsonRpcMessage,
    ) -> impl Future<Output = std::result::Result<(), Self::Error>> + Send + 'static {
        struct UnregisterGuard {
            router: EventRouter,
            id: Option<RequestId>,
        }
        impl Drop for UnregisterGuard {
            fn drop(&mut self) {
                if let Some(id) = self.id.take() {
                    self.router.unregister(&id);
                }
            }
        }
        strip_legacy_events_extension(&mut item);
        if let ClientJsonRpcMessage::Notification(notification) = &item
            && let ClientNotification::CancelledNotification(cancelled) = &notification.notification
            && let Some(id) = &cancelled.params.request_id
        {
            self.router.unregister(id);
        }
        let mut guard = match &item {
            ClientJsonRpcMessage::Request(request)
                if request.request.method() == "events/stream" =>
            {
                let id = request.id.clone();
                self.router.pre_register(id.clone());
                Some(UnregisterGuard {
                    router: self.router.clone(),
                    id: Some(id),
                })
            }
            _ => None,
        };
        let fut = self.inner.send(item);
        async move {
            let result = fut.await;
            if result.is_ok()
                && let Some(guard) = guard.as_mut()
            {
                guard.id = None;
            }
            result
        }
    }

    async fn receive(&mut self) -> Option<ServerJsonRpcMessage> {
        loop {
            let received = tokio::select! {
                biased;
                () = self.termination.cancelled() => None,
                message = self.inner.receive() => message,
            };
            let Some(message) = received else {
                self.termination.mark_closed();
                self.router.complete_all();
                return None;
            };
            match &message {
                ServerJsonRpcMessage::Response(response) => self.router.complete(&response.id),
                ServerJsonRpcMessage::Error(error) => {
                    if let Some(id) = &error.id {
                        self.router.complete(id);
                    }
                }
                _ => {}
            }
            if let ServerJsonRpcMessage::Notification(mut notif) = message {
                if let ServerNotification::CustomNotification(custom) = notif.notification {
                    if custom.method.starts_with("notifications/events/") {
                        self.router.route(custom, &self.termination);
                        continue;
                    }
                    notif.notification = ServerNotification::CustomNotification(custom);
                }
                return Some(ServerJsonRpcMessage::Notification(notif));
            }
            return Some(message);
        }
    }

    async fn close(&mut self) -> std::result::Result<(), Self::Error> {
        self.termination.mark_closed();
        self.router.complete_all();
        self.inner.close().await
    }
}

pub(super) fn strip_legacy_events_extension(message: &mut ClientJsonRpcMessage) {
    if let ClientJsonRpcMessage::Request(request) = message
        && let ClientRequest::InitializeRequest(init) = &mut request.request
        && init.params.protocol_version <= ProtocolVersion::V_2025_11_25
        && let Some(extensions) = init.params.capabilities.extensions.as_mut()
    {
        extensions.remove(EVENTS_EXTENSION_ID);
        if extensions.is_empty() {
            init.params.capabilities.extensions = None;
        }
    }
}

pub(super) fn check_events_capability(info: Option<&ServerPeerInfo>) -> Result<()> {
    let Some(info) = info else {
        return Err(failure(FailureKind::Protocol, "MCP server info is missing"));
    };
    if info.protocol_version < ProtocolVersion::V_2026_07_28 {
        return Err(failure(
            FailureKind::Protocol,
            format!(
                "MCP server protocol version {} does not support events (requires >= 2026-07-28)",
                info.protocol_version
            ),
        ));
    }
    let Some(settings) = info
        .capabilities
        .extensions
        .as_ref()
        .and_then(|ext| ext.get(EVENTS_EXTENSION_ID))
    else {
        return Err(failure(
            FailureKind::Protocol,
            "MCP server does not advertise the io.modelcontextprotocol/events extension",
        ));
    };
    if let Some(revision) = settings.get("revision") {
        let revision = diagnostic_preview(|out| write!(out, "{revision}"));
        return Err(failure(
            FailureKind::Protocol,
            format!("MCP server advertises unsupported events extension revision: {revision}"),
        ));
    }
    Ok(())
}

// --- SEP-2243 HTTP routing headers (`Mcp-Name`, `Mcp-Param-*`) ---

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn requires_base64(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let bytes = value.as_bytes();
    if matches!(bytes.first(), Some(b' ' | b'\t')) || matches!(bytes.last(), Some(b' ' | b'\t')) {
        return true;
    }
    if value
        .chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) > 0x7E)
    {
        return true;
    }
    value.starts_with(BASE64_HEADER_PREFIX)
}

pub(super) fn encode_header_value(value: &str) -> String {
    if requires_base64(value) {
        format!(
            "{BASE64_HEADER_PREFIX}{}{BASE64_HEADER_SUFFIX}",
            base64_encode(value.as_bytes())
        )
    } else {
        value.to_owned()
    }
}

pub(super) fn routing_header_payload_bound(
    name: &str,
    arguments: Option<&Map<String, Value>>,
    schema: Option<&Map<String, Value>>,
) -> usize {
    fn encoded_len(bytes: usize) -> usize {
        bytes.div_ceil(3).saturating_mul(4).saturating_add(10)
    }
    fn properties(schema: &Map<String, Value>, arguments: &Map<String, Value>) -> usize {
        let Some(fields) = schema.get("properties").and_then(Value::as_object) else {
            return 0;
        };
        let mut total = 0usize;
        for (key, field) in fields {
            let Some(value) = arguments.get(key) else {
                continue;
            };
            if let Some(header) = field.get("x-mcp-header").and_then(Value::as_str) {
                let bytes = match value {
                    Value::String(value) => Some(value.len()),
                    Value::Number(_) => {
                        Some(crate::json::serialized_len(value).unwrap_or(usize::MAX))
                    }
                    Value::Bool(value) => Some(if *value { 4 } else { 5 }),
                    _ => None,
                };
                if let Some(bytes) = bytes {
                    total = total
                        .saturating_add(encoded_len(bytes))
                        .saturating_add("Mcp-Param-".len())
                        .saturating_add(header.len());
                }
            }
            if let Some(arguments) = value.as_object()
                && let Some(schema) = field.as_object()
            {
                total = total.saturating_add(properties(schema, arguments));
            }
        }
        total
    }
    encoded_len(name.len())
        .saturating_add("Mcp-Name".len())
        .saturating_add(
            schema
                .zip(arguments)
                .map_or(0, |(schema, arguments)| properties(schema, arguments)),
        )
}

fn is_tchar(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '.'
                | '^'
                | '_'
                | '`'
                | '|'
                | '~'
        )
}

struct PropertyAnnotation<'a> {
    path: Vec<&'a str>,
    schema: &'a Value,
    header: &'a Value,
}

fn collect_property_annotations<'a>(
    properties: Option<&'a Value>,
    path: &mut Vec<&'a str>,
    out: &mut Vec<PropertyAnnotation<'a>>,
) {
    let Some(Value::Object(properties)) = properties else {
        return;
    };
    for (name, schema) in properties {
        path.push(name);
        if let Some(header) = schema.get("x-mcp-header") {
            out.push(PropertyAnnotation {
                path: path.clone(),
                schema,
                header,
            });
        }
        collect_property_annotations(schema.get("properties"), path, out);
        path.pop();
    }
}

fn property_annotations(input_schema: &Map<String, Value>) -> Vec<PropertyAnnotation<'_>> {
    let mut out = Vec::new();
    collect_property_annotations(input_schema.get("properties"), &mut Vec::new(), &mut out);
    out
}

fn has_off_chain_annotation(schema: &Map<String, Value>, on_chain: bool) -> bool {
    schema.iter().any(|(key, value)| match key.as_str() {
        "x-mcp-header" => !on_chain,
        "properties" => schema_map_has_off_chain_annotation(value, on_chain),
        "$defs" | "definitions" | "dependentSchemas" | "patternProperties" => {
            schema_map_has_off_chain_annotation(value, false)
        }
        "default" | "const" | "enum" | "examples" => false,
        _ => subschema_has_off_chain_annotation(value, false),
    })
}

fn schema_map_has_off_chain_annotation(map: &Value, on_chain: bool) -> bool {
    map.as_object().is_some_and(|map| {
        map.values()
            .any(|schema| subschema_has_off_chain_annotation(schema, on_chain))
    })
}

fn subschema_has_off_chain_annotation(value: &Value, on_chain: bool) -> bool {
    match value {
        Value::Object(schema) => has_off_chain_annotation(schema, on_chain),
        Value::Array(items) => items
            .iter()
            .any(|item| subschema_has_off_chain_annotation(item, false)),
        _ => false,
    }
}

// Compare complete header suffixes without allocating lowercase copies.
#[derive(Eq)]
struct HeaderSuffix<'a>(&'a str);

impl PartialEq for HeaderSuffix<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Hash for HeaderSuffix<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.len().hash(state);
        for byte in self.0.bytes() {
            state.write_u8(byte.to_ascii_lowercase());
        }
    }
}

pub(super) fn invalid_header_warning(name: &str, reason: &str) -> String {
    let name = diagnostic_preview(|out| out.write_str(name));
    format!(
        "mcpcli: ignoring HTTP event {:?} with invalid x-mcp-header annotation: {}",
        safe_text(&name),
        safe_text(reason)
    )
}

/// Validates SEP-2243 `x-mcp-header` annotations in an event `inputSchema`.
pub(super) fn validate_param_header_annotations(
    input_schema: &Map<String, Value>,
) -> Result<(), String> {
    if input_schema.contains_key("x-mcp-header") {
        return Err("x-mcp-header must annotate a property, not the schema root".into());
    }
    if has_off_chain_annotation(input_schema, true) {
        return Err("x-mcp-header must sit on a `properties`-only path from the root".into());
    }
    let mut seen = HashSet::new();
    for annotation in property_annotations(input_schema) {
        let invalid = |reason: fmt::Arguments<'_>| {
            diagnostic_preview(|out| {
                out.write_str("property `")?;
                for (i, name) in annotation.path.iter().enumerate() {
                    if i != 0 {
                        out.write_str(".")?;
                    }
                    out.write_str(name)?;
                }
                write!(out, "`: {reason}")
            })
        };
        let Value::String(header) = annotation.header else {
            return Err(invalid(format_args!("x-mcp-header must be a string")));
        };
        if header.is_empty() {
            return Err(invalid(format_args!("x-mcp-header must not be empty")));
        }
        if !header.chars().all(is_tchar) {
            return Err(invalid(format_args!(
                "x-mcp-header `{header}` is not a valid HTTP token"
            )));
        }
        if !seen.insert(HeaderSuffix(header)) {
            return Err(invalid(format_args!("duplicate x-mcp-header `{header}`")));
        }
        match annotation.schema.get("type").and_then(Value::as_str) {
            Some("string" | "integer" | "boolean") => {}
            other => {
                return Err(invalid(format_args!(
                    "x-mcp-header requires primitive type, got {other:?}"
                )));
            }
        }
    }
    Ok(())
}

fn value_at<'a>(arguments: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(arguments, |value, key| value.get(key))
}

fn primitive_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Builds `Mcp-Name` and `Mcp-Param-*` headers for `events/poll` and `events/stream`.
pub(super) fn event_request_headers(
    method: &str,
    params: Option<&Value>,
    schemas: &EventSchemaCache,
    budget: &Arc<ByteBudget>,
) -> Option<Leased<Vec<(HeaderName, HeaderValue)>>> {
    let empty = || Some(Leased::new(Vec::new(), budget.empty_lease()));
    if !matches!(method, "events/poll" | "events/stream") {
        return empty();
    }
    let Some(params) = params else {
        return empty();
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return empty();
    };
    let guard = schemas.read().ok();
    let schema = guard
        .as_ref()
        .and_then(|guard| guard.as_ref())
        .and_then(|schemas| schemas.get(name));
    let header_bytes = routing_header_payload_bound(
        name,
        params.get("arguments").and_then(Value::as_object),
        schema,
    );
    // Cover primitive copies, base64 temporaries, and retained request headers.
    let lease = budget.try_acquire(header_bytes.saturating_mul(5))?;
    let mut out = Vec::new();
    let mut push = |header_name: &str, value: &str| {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(header_name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            out.push((k, v));
        }
    };
    push(HEADER_MCP_NAME, &encode_header_value(name));

    if let Some(arguments) = params.get("arguments")
        && let Some(schema) = schema
    {
        for annotation in property_annotations(schema) {
            let Value::String(header) = annotation.header else {
                continue;
            };
            if header.is_empty() {
                continue;
            }
            let Some(arg) = value_at(arguments, &annotation.path) else {
                continue;
            };
            if arg.is_null() {
                continue;
            }
            let Some(encoded) = primitive_to_string(arg).map(|s| encode_header_value(&s)) else {
                continue;
            };
            push(&format!("{HEADER_MCP_PARAM_PREFIX}{header}"), &encoded);
        }
    }
    Some(Leased::new(out, lease))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::{
        ClientCapabilities, ExtensionCapabilities, Implementation, InitializeRequestParams,
        ServerCapabilities,
    };
    use serde_json::json;
    use std::collections::VecDeque;

    struct MockTransport {
        sent: Arc<Mutex<Vec<ClientJsonRpcMessage>>>,
        incoming: VecDeque<ServerJsonRpcMessage>,
    }

    impl Transport<RoleClient> for MockTransport {
        type Error = std::io::Error;

        fn send(
            &mut self,
            item: ClientJsonRpcMessage,
        ) -> impl Future<Output = std::io::Result<()>> + Send + 'static {
            let sent = self.sent.clone();
            async move {
                sent.lock().unwrap().push(item);
                Ok(())
            }
        }

        async fn receive(&mut self) -> Option<ServerJsonRpcMessage> {
            self.incoming.pop_front()
        }

        async fn close(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn event_cancellation_is_bounded_and_releases_local_tracking() {
        struct SlowCancellation {
            sent: mpsc::Sender<ClientJsonRpcMessage>,
            release: Arc<tokio::sync::Notify>,
            ingress: Ingress,
        }

        impl Transport<RoleClient> for SlowCancellation {
            type Error = std::io::Error;

            fn send(
                &mut self,
                message: ClientJsonRpcMessage,
            ) -> impl Future<Output = std::io::Result<()>> + Send + 'static {
                self.ingress.track(&message);
                let cancelled = matches!(
                    &message,
                    ClientJsonRpcMessage::Notification(notification)
                        if matches!(
                            notification.notification,
                            ClientNotification::CancelledNotification(_)
                        )
                );
                let sent = self.sent.clone();
                let release = self.release.clone();
                async move {
                    sent.send(message).await.map_err(std::io::Error::other)?;
                    if cancelled {
                        release.notified().await;
                    }
                    Ok(())
                }
            }

            async fn receive(&mut self) -> Option<ServerJsonRpcMessage> {
                std::future::pending().await
            }

            async fn close(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        for explicit in [true, false] {
            let budget = ByteBudget::new(4096);
            let router = EventRouter::new(budget.clone());
            let ingress = Ingress::default();
            let release = Arc::new(tokio::sync::Notify::new());
            let (sent_tx, mut sent) = mpsc::channel(4);
            let mut service = rmcp::service::serve_directly(
                (),
                SlowCancellation {
                    sent: sent_tx,
                    release: release.clone(),
                    ingress: ingress.clone(),
                },
                None,
            );
            let request = serde_json::from_value(json!({
                "method": "events/stream", "params": {"name": "sample.changed"}
            }))
            .unwrap();
            let request_handle = service
                .peer()
                .send_request_with_option(request, rmcp::service::PeerRequestOptions::default())
                .await
                .unwrap();
            let stream = EventStreamHandle::new(request_handle, router.clone(), ingress.clone());
            let id = stream.id().clone();
            let mut receiver = router.take_receiver(&id);
            let handle_owner = Arc::downgrade(&stream.handle);
            let request = tokio::time::timeout(Duration::from_secs(1), sent.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::to_value(request).unwrap()["method"],
                "events/stream"
            );

            let cleanup = tokio::spawn(async move {
                if explicit {
                    stream.cancel().await.unwrap();
                }
                drop(stream);
            });
            let cancelled = tokio::time::timeout(Duration::from_secs(1), sent.recv())
                .await
                .unwrap()
                .unwrap();
            let cancelled = serde_json::to_value(cancelled).unwrap();
            assert_eq!(cancelled["method"], "notifications/cancelled");
            assert_eq!(
                cancelled["params"]["requestId"],
                serde_json::to_value(&id).unwrap()
            );
            assert!(router.slots.lock().unwrap().is_empty());
            assert!(
                tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                    .await
                    .unwrap()
                    .is_none()
            );
            let response =
                serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":{}})).unwrap();
            assert!(matches!(
                ingress
                    .observe_bytes(&response, 4096, &budget, false)
                    .unwrap(),
                super::super::ingress::ObserveOutcome::NotMatched
            ));
            assert_eq!(budget.used(), 0);

            // The peer has received cancellation but has not acknowledged it yet.
            tokio::time::timeout(CANCEL_TIMEOUT + Duration::from_secs(1), async {
                cleanup.await.unwrap();
                while handle_owner.strong_count() != 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("cancellation retained the local stream while waiting for the peer");
            release.notify_one();
            service.close().await.unwrap();
        }
    }

    #[test]
    fn capability_check_enforces_version_extension_and_no_unknown_revision() {
        let mut ok_ext = ExtensionCapabilities::new();
        ok_ext.insert(EVENTS_EXTENSION_ID.into(), Map::new());
        let mut ok_caps = ServerCapabilities::default();
        ok_caps.extensions = Some(ok_ext);
        let mut ok_info = ServerPeerInfo::from(rmcp::model::InitializeResult::new(ok_caps));
        ok_info.protocol_version = ProtocolVersion::V_2026_07_28;
        assert!(check_events_capability(Some(&ok_info)).is_ok());

        // Old protocol version rejected
        let mut old_info = ok_info.clone();
        old_info.protocol_version = ProtocolVersion::V_2025_11_25;
        assert!(check_events_capability(Some(&old_info)).is_err());

        // Missing extension rejected
        let mut no_ext_info = ok_info.clone();
        no_ext_info.capabilities.extensions = None;
        assert!(check_events_capability(Some(&no_ext_info)).is_err());

        // Unknown revision rejected
        let mut rev_ext = ExtensionCapabilities::new();
        let mut rev_settings = Map::new();
        rev_settings.insert("revision".into(), json!("2027-01-01"));
        rev_ext.insert(EVENTS_EXTENSION_ID.into(), rev_settings);
        let mut rev_info = ok_info;
        rev_info.capabilities.extensions = Some(rev_ext);
        assert_eq!(
            check_events_capability(Some(&rev_info))
                .unwrap_err()
                .to_string(),
            r#"MCP server advertises unsupported events extension revision: "2027-01-01""#
        );
        let settings = rev_info
            .capabilities
            .extensions
            .as_mut()
            .unwrap()
            .get_mut(EVENTS_EXTENSION_ID)
            .unwrap();
        settings.insert(
            "revision".into(),
            json!({"version": "界".repeat(128 << 10)}),
        );
        let error = check_events_capability(Some(&rev_info)).unwrap_err();
        let failure = error.downcast_ref::<crate::mcp::McpFailure>().unwrap();
        assert_eq!(failure.kind, FailureKind::Protocol);
        assert!(failure.message.contains(r#"{"version":"界"#));
        assert!(failure.message.ends_with('…'));
        assert!(failure.message.len() < 1100);
    }

    #[test]
    fn strip_legacy_events_extension_only_for_legacy_initialize() {
        let make_init = |version: ProtocolVersion| {
            let mut ext = ExtensionCapabilities::new();
            ext.insert(EVENTS_EXTENSION_ID.into(), Map::new());
            let mut caps = ClientCapabilities::default();
            caps.extensions = Some(ext);
            let params = InitializeRequestParams::new(caps, Implementation::new("mcpcli", "0.4.0"))
                .with_protocol_version(version);
            ClientJsonRpcMessage::request(
                ClientRequest::InitializeRequest(rmcp::model::InitializeRequest::new(params)),
                RequestId::Number(1),
            )
        };

        let mut legacy = make_init(ProtocolVersion::V_2025_11_25);
        strip_legacy_events_extension(&mut legacy);
        let ClientJsonRpcMessage::Request(req) = legacy else {
            panic!("expected request");
        };
        let ClientRequest::InitializeRequest(init) = req.request else {
            panic!("expected initialize");
        };
        assert!(init.params.capabilities.extensions.is_none());

        let mut modern = make_init(ProtocolVersion::V_2026_07_28);
        strip_legacy_events_extension(&mut modern);
        let ClientJsonRpcMessage::Request(req) = modern else {
            panic!("expected request");
        };
        let ClientRequest::InitializeRequest(init) = req.request else {
            panic!("expected initialize");
        };
        assert!(
            init.params
                .capabilities
                .extensions
                .as_ref()
                .is_some_and(|e| e.contains_key(EVENTS_EXTENSION_ID))
        );
    }

    #[test]
    fn catalog_warnings_bound_remote_text_and_compare_full_header_names() {
        let invalid = |name: &str, ty: &str, header: &str| {
            let schema = json!({"properties":{"nested":{"properties":{
                (name): {"type":ty, "x-mcp-header":header}
            }}}});
            validate_param_header_annotations(schema.as_object().unwrap()).unwrap_err()
        };
        let reason = invalid("ratio", "number", "Ratio");
        assert_eq!(
            invalid_header_warning("bad.event", &reason),
            r#"mcpcli: ignoring HTTP event "bad.event" with invalid x-mcp-header annotation: property `nested.ratio`: x-mcp-header requires primitive type, got Some("number")"#
        );

        let long = "界".repeat(128 << 10);
        let warning = invalid_header_warning(&format!("bad\x1b{long}"), &reason);
        assert!(!warning.contains('\x1b'));
        assert!(warning.contains("界…"));
        assert!(warning.len() < 1280);
        for reason in [
            invalid(&long, "number", "Ratio"),
            invalid("ratio", &long, "Ratio"),
            invalid("ratio", "string", &long),
        ] {
            assert!(reason.starts_with("property `nested."));
            assert!(reason.ends_with('…'));
            assert!(reason.len() <= 1024 + '…'.len_utf8());
        }

        let prefix = "X".repeat(4096);
        let mut schema = json!({"properties":{
            "a":{"type":"string","x-mcp-header":format!("{prefix}A")},
            "b":{"type":"string","x-mcp-header":format!("{prefix}B")}
        }});
        assert!(validate_param_header_annotations(schema.as_object().unwrap()).is_ok());
        schema["properties"]["b"]["x-mcp-header"] = json!(format!("{prefix}a"));
        let duplicate = validate_param_header_annotations(schema.as_object().unwrap()).unwrap_err();
        assert!(duplicate.contains("duplicate x-mcp-header"));
        assert!(duplicate.ends_with('…'));
    }

    #[test]
    fn mcp_name_and_param_header_encoding_and_validation() {
        assert_eq!(encode_header_value("task.exited"), "task.exited");
        assert_eq!(encode_header_value(" leading"), "=?base64?IGxlYWRpbmc=?=");
        assert_eq!(encode_header_value("事件"), "=?base64?5LqL5Lu2?=");
        assert_eq!(
            encode_header_value("=?base64?abc?="),
            "=?base64?PT9iYXNlNjQ/YWJjPz0=?="
        );
        assert_eq!(
            encode_header_value("=?base64?foo"),
            "=?base64?PT9iYXNlNjQ/Zm9v?="
        );

        let valid_schema: Map<String, Value> = serde_json::from_value(json!({
            "type": "object",
            "properties": {
                "repo": { "type": "string", "x-mcp-header": "Repo" },
                "nested": {
                    "type": "object",
                    "properties": {
                        "count": { "type": "integer", "x-mcp-header": "Count" },
                        "active": { "type": "boolean", "x-mcp-header": "Active" }
                    }
                }
            }
        }))
        .unwrap();
        assert!(validate_param_header_annotations(&valid_schema).is_ok());

        // Invalid annotations: root, duplicate (case-insensitive), non-primitive, bad token, off-chain
        for bad in [
            json!({ "type": "object", "x-mcp-header": "Root" }),
            json!({ "type": "object", "properties": { "ratio": { "type": "number", "x-mcp-header": "Ratio" } } }),
            json!({ "type": "object", "properties": { "a": { "type": "string", "x-mcp-header": "" } } }),
            json!({ "type": "object", "properties": { "a": { "type": "string", "x-mcp-header": "Bad Header" } } }),
            json!({ "type": "object", "properties": { "a": { "type": "object", "x-mcp-header": "Obj" } } }),
            json!({ "type": "object", "properties": {
                "a": { "type": "string", "x-mcp-header": "Dup" },
                "b": { "type": "string", "x-mcp-header": "dup" }
            }}),
            json!({ "type": "object", "properties": {
                "arr": { "type": "array", "items": { "type": "string", "x-mcp-header": "Item" } }
            }}),
        ] {
            let map = bad.as_object().unwrap().clone();
            assert!(
                validate_param_header_annotations(&map).is_err(),
                "expected invalid: {bad}"
            );
        }

        let schemas = HashMap::from([("pr.merged".to_owned(), valid_schema)]);
        let cache: EventSchemaCache = Arc::new(RwLock::new(Some(Leased::new(
            schemas,
            ByteBudget::new(4096).empty_lease(),
        ))));
        let params = json!({
            "name": "pr.merged",
            "arguments": {
                "repo": "org/app",
                "nested": { "count": 42, "active": true }
            }
        });
        let budget = ByteBudget::new(4096);
        let headers =
            event_request_headers("events/stream", Some(&params), &cache, &budget).unwrap();
        assert!(budget.used() > 0);
        let observed: HashMap<String, String> = headers
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
            .collect();
        drop(headers);
        assert_eq!(budget.used(), 0);
        assert_eq!(
            observed.get("mcp-name").map(String::as_str),
            Some("pr.merged")
        );
        assert_eq!(
            observed.get("mcp-param-repo").map(String::as_str),
            Some("org/app")
        );
        assert_eq!(
            observed.get("mcp-param-count").map(String::as_str),
            Some("42")
        );
        assert_eq!(
            observed.get("mcp-param-active").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn event_headers_reserve_budget_and_release_encoded_values() {
        let schema = serde_json::from_value(json!({
            "type": "object",
            "properties": {
                "repo": { "type": "string", "x-mcp-header": "Repo" }
            }
        }))
        .unwrap();
        let cache = Arc::new(RwLock::new(Some(Leased::new(
            HashMap::from([("事件".into(), schema)]),
            ByteBudget::new(0).empty_lease(),
        ))));
        let params = json!({"name": "事件", "arguments": {"repo": " leading"}});
        let small = ByteBudget::new(1);
        assert!(event_request_headers("events/poll", Some(&params), &cache, &small).is_none());
        assert_eq!(small.used(), 0);

        let budget = ByteBudget::new(4096);
        let prior = budget.try_acquire(8).unwrap();
        let headers = event_request_headers("events/poll", Some(&params), &cache, &budget).unwrap();
        assert!(budget.used() > prior.bytes());
        assert_eq!(headers[0].1, "=?base64?5LqL5Lu2?=");
        assert_eq!(headers[1].0, "mcp-param-repo");
        assert_eq!(headers[1].1, "=?base64?IGxlYWRpbmc=?=");
        drop(headers);
        assert_eq!(budget.used(), prior.bytes());
        drop(prior);
        assert_eq!(budget.used(), 0);

        let no_schema = EventSchemaCache::default();
        let headers =
            event_request_headers("events/stream", Some(&params), &no_schema, &budget).unwrap();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].1, "=?base64?5LqL5Lu2?=");
        drop(headers);
        assert_eq!(budget.used(), 0);
        for (method, params) in [("events/list", Some(&params)), ("events/poll", None)] {
            let headers = event_request_headers(method, params, &cache, &small).unwrap();
            assert!(headers.is_empty());
            assert_eq!(small.used(), 0);
        }
    }

    #[tokio::test]
    async fn event_notification_transport_routes_by_typed_subscription_id_and_enforces_budget() {
        let budget = ByteBudget::new(64 * 1024);
        let router = EventRouter::with_limits(budget.clone(), 512, 8);
        let termination = Arc::new(TransportTermination::default());

        let num_id = RequestId::Number(1);
        let str_id = RequestId::String("1".into());
        let mut rx_num = router.take_receiver(&num_id);
        let mut rx_str = router.take_receiver(&str_id);

        let notif_num: ServerJsonRpcMessage = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "method": "notifications/events/event",
            "params": {
                "eventId": "e1",
                "name": "task.exited",
                "data": {"ok": true},
                "_meta": { "io.modelcontextprotocol/subscriptionId": 1 }
            }
        }))
        .unwrap();
        let notif_str: ServerJsonRpcMessage = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "method": "notifications/events/event",
            "params": {
                "eventId": "e2",
                "name": "task.exited",
                "data": {"ok": false},
                "_meta": { "io.modelcontextprotocol/subscriptionId": "1" }
            }
        }))
        .unwrap();
        let normal_resp: ServerJsonRpcMessage = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": {}
        }))
        .unwrap();

        let mock = MockTransport {
            sent: Arc::new(Mutex::new(Vec::new())),
            incoming: VecDeque::from([notif_num, notif_str, normal_resp]),
        };
        let mut transport =
            EventNotificationTransport::new(mock, router.clone(), termination.clone());

        // receive() consumes both event notifications and returns the non-event response.
        let received = transport.receive().await.unwrap();
        assert!(matches!(received, ServerJsonRpcMessage::Response(_)));
        assert!(budget.used() > 0);

        let ev_num = rx_num.recv().await.unwrap();
        assert_eq!(ev_num.subscription_id, num_id);
        assert_eq!(ev_num.params.as_ref().unwrap()["eventId"], "e1");
        let ev_str = rx_str.recv().await.unwrap();
        assert_eq!(ev_str.subscription_id, str_id);
        assert_eq!(ev_str.params.as_ref().unwrap()["eventId"], "e2");

        drop(ev_num);
        drop(ev_str);
        assert_eq!(budget.used(), 0);
        assert!(!termination.is_terminated());

        // Oversized notification (> max_notification_bytes) terminates transport cleanly.
        let big: CustomNotification = serde_json::from_value(json!({
            "method": "notifications/events/event",
            "params": {
                "data": "x".repeat(600),
                "_meta": { "io.modelcontextprotocol/subscriptionId": 1 }
            }
        }))
        .unwrap();
        router.route(big, &termination);
        assert!(termination.is_terminated());
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn transport_close_is_visible_when_subscribers_are_woken() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Wake, Waker};

        struct ObserveClose {
            termination: Arc<TransportTermination>,
            woke: AtomicBool,
        }

        impl Wake for ObserveClose {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                assert!(self.termination.is_closed());
                assert!(!self.termination.is_terminated());
                self.woke.store(true, Ordering::Release);
            }
        }

        for explicit in [false, true] {
            let router = EventRouter::new(ByteBudget::new(4096));
            let mut receiver = router.take_receiver(&RequestId::Number(1));
            let termination = Arc::new(TransportTermination::default());
            let observer = Arc::new(ObserveClose {
                termination: termination.clone(),
                woke: AtomicBool::new(false),
            });
            let waker = Waker::from(observer.clone());
            let mut waiting = Box::pin(receiver.recv());
            assert!(
                waiting
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let mut transport = EventNotificationTransport::new(
                MockTransport {
                    sent: Arc::new(Mutex::new(Vec::new())),
                    incoming: VecDeque::new(),
                },
                router,
                termination,
            );
            if explicit {
                transport.close().await.unwrap();
            } else {
                assert!(transport.receive().await.is_none());
            }
            assert!(observer.woke.load(Ordering::Acquire));
            assert!(waiting.await.is_none());
        }
    }

    #[tokio::test]
    async fn event_budget_exhaustion_wakes_subscribers_and_stops_receiving() {
        let budget = ByteBudget::new(4096);
        let router = EventRouter::new(budget.clone());
        let termination = Arc::new(TransportTermination::default());
        let mut active = router.take_receiver(&RequestId::Number(1));
        let mut idle = router.take_receiver(&RequestId::Number(2));
        let event = |id: &str| {
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "method": "notifications/events/event",
                "params": {
                    "eventId": id,
                    "name": "task.exited",
                    "data": {"ok": true},
                    "_meta": { "io.modelcontextprotocol/subscriptionId": 1 }
                }
            }))
            .unwrap()
        };
        let next =
            serde_json::from_value(json!({"jsonrpc": "2.0", "id": 3, "result": {}})).unwrap();
        let mock = MockTransport {
            sent: Arc::default(),
            incoming: VecDeque::from([event("one"), event("two"), next]),
        };
        let mut transport = EventNotificationTransport::new(mock, router, termination.clone());
        // Leave room for just one queued notification.
        let reserved = budget.try_acquire(budget.limit() - 160).unwrap();
        let (waiting, received) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(biased; idle.recv(), transport.receive())
        })
        .await
        .unwrap();
        assert!(waiting.is_none());
        assert!(received.is_none());
        assert_eq!(transport.inner.incoming.len(), 1);
        assert!(termination.is_terminated());
        assert!(
            termination
                .failure(false)
                .to_string()
                .contains("active memory limit")
        );
        drop(reserved);
        assert!(budget.used() > 0);
        let queued = active.recv().await.unwrap();
        assert_eq!(queued.params.as_ref().unwrap()["eventId"], "one");
        drop(queued);
        assert!(active.recv().await.is_none());
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn early_replay_overflow_preserves_active_and_cancels_only_unfinished_requests() {
        use tokio::io::AsyncBufReadExt;

        for completed in [false, true] {
            let budget = ByteBudget::new(4096);
            let router = EventRouter::with_limits(budget.clone(), 512, 1);
            let termination = Arc::new(TransportTermination::default());
            let ingress = Ingress::default();
            let (client, server) = tokio::io::duplex(4096);
            let mut sent = tokio::io::BufReader::new(server).lines();
            let (read, write) = tokio::io::split(client);
            let inner = super::super::stdio::ChildTransport::from_parts(
                read,
                write,
                ingress.clone(),
                termination.clone(),
                4096,
                budget.clone(),
            );
            let mut service = rmcp::service::serve_directly(
                (),
                EventNotificationTransport::new(inner, router.clone(), termination.clone()),
                None,
            );
            let request = serde_json::from_value(json!({
                "method": "events/stream", "params": {"name": "task.exited"}
            }))
            .unwrap();
            let handle = service
                .peer()
                .send_request_with_option(request, Default::default())
                .await
                .unwrap();
            let id = handle.id.clone();
            let request = sent.next_line().await.unwrap().unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&request).unwrap()["method"],
                "events/stream"
            );
            let route = |method: &str, cursor: &str| {
                router.route(serde_json::from_value(json!({
                    "method": format!("notifications/events/{method}"),
                    "params": {"cursor":cursor,"_meta":{"io.modelcontextprotocol/subscriptionId":id}}
                })).unwrap(), &termination);
            };
            route("active", "c:1");
            route("event", "c:2");
            if completed {
                router.complete(&id);
            }
            let mut receiver = router.take_receiver(&id);
            let active = receiver
                .try_recv()
                .expect("early active was discarded on overflow");
            assert_eq!(active.method, "notifications/events/active");
            drop(active);
            route("event", "c:3");
            assert!(matches!(
                receiver.try_recv(),
                Err(mpsc::error::TryRecvError::Disconnected)
            ));
            assert_eq!(budget.used(), 0);
            let stream = EventStreamHandle::new(handle, router.clone(), ingress);
            if !completed {
                let line = tokio::time::timeout(Duration::from_secs(1), sent.next_line())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let cancelled: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(cancelled["method"], "notifications/cancelled");
                assert_eq!(cancelled["params"]["requestId"], json!(id));
            }
            assert!(stream.is_cancelled().await);
            drop(stream);
            assert!(router.slots.lock().unwrap().is_empty());
            service.close().await.unwrap();
            assert!(sent.next_line().await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn completed_streams_keep_pending_notifications_until_receiver_drains() {
        for ending in ["result", "error", "eof"] {
            let budget = ByteBudget::new(4096);
            let router = EventRouter::new(budget.clone());
            let id = RequestId::Number(3);
            router.pre_register(id.clone());
            let active = serde_json::from_value(json!({
                "jsonrpc":"2.0", "method":"notifications/events/active",
                "params":{"cursor":null,"_meta":{"io.modelcontextprotocol/subscriptionId":3}}
            }))
            .unwrap();
            let event = serde_json::from_value(json!({
                "jsonrpc":"2.0", "method":"notifications/events/event",
                "params":{"eventId":"one","data":{"value":1},"_meta":{"io.modelcontextprotocol/subscriptionId":3}}
            })).unwrap();
            let mut incoming = VecDeque::from([active, event]);
            if ending != "eof" {
                let final_message = if ending == "result" {
                    json!({"jsonrpc":"2.0","id":3,"result":{"resultType":"complete"}})
                } else {
                    json!({"jsonrpc":"2.0","id":3,"error":{"code":-32026,"message":"unsupported"}})
                };
                incoming.push_back(serde_json::from_value(final_message).unwrap());
            }
            let termination = Arc::new(TransportTermination::default());
            let mut transport = EventNotificationTransport::new(
                MockTransport {
                    sent: Arc::new(Mutex::new(Vec::new())),
                    incoming,
                },
                router.clone(),
                termination.clone(),
            );
            assert_eq!(transport.receive().await.is_some(), ending != "eof");
            assert_eq!(termination.is_closed(), ending == "eof");
            assert!(!termination.is_terminated());
            let mut receiver = router.take_receiver(&id);
            for method in ["active", "event"] {
                let notification = receiver.recv().await.unwrap();
                assert_eq!(
                    notification.method,
                    format!("notifications/events/{method}")
                );
            }
            assert!(
                tokio::time::timeout(std::time::Duration::from_secs(1), receiver.recv())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(budget.used(), 0);
        }
    }
}
