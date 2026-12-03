use super::callback::{accept_loopback_callback, read_stdin_callback};
use super::challenge::{
    BearerChallenge, canonical_resource_url, credential_storage_key, now_unix_secs, split_scopes,
    validate_mcp_server_url,
};
use super::discovery::{
    TokenEndpointResponse, apply_client_auth, build_oauth_http_client, canonical_origin,
    discover_as_metadata, encode_form, ensure_resolved_host_allowed, exchange_token_request,
    read_bounded_json, register_public_client, select_token_endpoint_auth_method,
    validate_bearer_token_string,
};
use super::store::{
    CredentialsStoreFile, StoredCredential, credential_lock, csprng_fill, mutate_store,
    oauth_policy_digest, read_store_readonly, resolve_store_location_readonly,
};
use crate::{
    config::{
        OAuthConfig, OAuthGrantType, ServerConfig, validate_client_metadata_url,
        validate_client_name,
    },
    discovery::safe_text,
    ipc::Failure,
    oauth_url::{is_loopback_literal_host, validate_callback_path, validate_oauth_endpoint_url},
};
use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt,
    io::Write,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    time::{Instant, timeout, timeout_at},
};

const PROACTIVE_REFRESH_WINDOW_SECS: u64 = 30;

#[derive(Debug)]
pub(super) enum RenewalError {
    Invalidated,
    Other(anyhow::Error),
}

impl fmt::Display for RenewalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalidated => f.write_str("OAuth credential invalidated"),
            Self::Other(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl From<anyhow::Error> for RenewalError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err)
    }
}

enum RenewalMode<'a> {
    ClientCredentials { secret: &'a str },
    RefreshToken { token: &'a str },
}

fn arg_err(msg: impl Into<String>) -> anyhow::Error {
    Failure::new(2, "arguments", msg).into()
}

fn parse_nonempty_opt<'a>(raw: Option<&'a str>, flag: &str) -> Result<Option<&'a str>> {
    match raw {
        Some(v) if !v.trim().is_empty() => Ok(Some(v.trim())),
        Some(_) => Err(arg_err(format!("{flag} must not be empty"))),
        None => Ok(None),
    }
}

fn parse_cli_client_id(raw: Option<&str>) -> Result<Option<&str>> {
    match raw {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() || value.contains('\0') {
                return Err(arg_err("--client-id must be nonempty without NUL"));
            }
            Ok(Some(trimmed))
        }
        None => Ok(None),
    }
}

fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64url_nopad(&digest)
}

pub struct HttpAuthManager {
    canonical_resource: String,
    storage_key: String,
    allow_loopback: bool,
    oauth_policy: Option<OAuthConfig>,
    oauth_client: Option<reqwest::Client>,
}

impl HttpAuthManager {
    pub fn for_server(url: &str, oauth: Option<&OAuthConfig>) -> Result<Arc<Self>> {
        let parsed =
            reqwest::Url::parse(url).map_err(|_| anyhow::anyhow!("invalid resource URL"))?;
        let allow_loopback = is_loopback_literal_host(parsed.host_str());
        let canonical_resource = canonical_resource_url(url)?;
        let storage_key = credential_storage_key(
            &canonical_resource,
            oauth.and_then(|o| o.account.as_deref()),
        );
        let oauth_client = if allow_loopback {
            None
        } else {
            Some(build_oauth_http_client(
                url,
                false,
                Duration::from_secs(10),
            )?)
        };
        Ok(Arc::new(Self {
            canonical_resource,
            storage_key,
            allow_loopback,
            oauth_policy: oauth.cloned(),
            oauth_client,
        }))
    }

    fn effective_allow_loopback(&self, cred: &StoredCredential) -> bool {
        self.allow_loopback
            && reqwest::Url::parse(&cred.resource)
                .ok()
                .is_some_and(|u| is_loopback_literal_host(u.host_str()))
    }

    fn allows_session(&self, cred: &StoredCredential) -> bool {
        cred.allows_session(
            self.oauth_policy.as_ref(),
            &self.canonical_resource,
            self.effective_allow_loopback(cred),
        )
    }

    fn can_renew_client_credentials(&self, cred: &StoredCredential) -> bool {
        self.allows_session(cred)
            && cred.parsed_grant_type() == Some(OAuthGrantType::ClientCredentials)
            && cred
                .resolvable_client_secret(
                    self.oauth_policy.as_ref(),
                    &self.canonical_resource,
                    self.effective_allow_loopback(cred),
                )
                .is_some()
            && self
                .oauth_policy
                .as_ref()
                .is_none_or(|o| cred.m2m_scopes_match(&o.scopes))
    }

    fn can_renew_refresh_token(&self, cred: &StoredCredential) -> bool {
        if cred.parsed_grant_type() != Some(OAuthGrantType::AuthorizationCode)
            || cred.refresh_token.is_none()
            || !self.allows_session(cred)
        {
            return false;
        }
        match cred.token_endpoint_auth_method.as_deref().unwrap_or("none") {
            "none" => true,
            "client_secret_basic" | "client_secret_post" => cred
                .resolvable_client_secret(
                    self.oauth_policy.as_ref(),
                    &self.canonical_resource,
                    self.effective_allow_loopback(cred),
                )
                .is_some(),
            _ => false,
        }
    }

    fn can_auto_renew(&self, cred: &StoredCredential) -> bool {
        match cred.parsed_grant_type() {
            Some(OAuthGrantType::ClientCredentials) => self.can_renew_client_credentials(cred),
            Some(OAuthGrantType::AuthorizationCode) => self.can_renew_refresh_token(cred),
            None => false,
        }
    }

    pub async fn prepare_token(&self, client: &reqwest::Client) -> (Option<String>, bool) {
        let Ok(store) = read_store_readonly() else {
            return (None, false);
        };
        let Some(cred) = store.resources.get(&self.storage_key) else {
            return (None, false);
        };
        if !self.allows_session(cred) || validate_bearer_token_string(&cred.access_token).is_err() {
            return (None, false);
        }
        let now = now_unix_secs();
        if !self.can_auto_renew(cred) {
            if cred.expires_at.is_some_and(|exp| exp <= now) {
                return (None, false);
            }
            return (Some(cred.access_token.clone()), false);
        }
        let needs_proactive = cred
            .expires_at
            .is_some_and(|exp| exp <= now.saturating_add(PROACTIVE_REFRESH_WINDOW_SECS));
        if !needs_proactive {
            return (Some(cred.access_token.clone()), false);
        }
        let Ok(_guard) = credential_lock(&self.storage_key).await else {
            return (
                cred.expires_at
                    .is_none_or(|exp| exp > now_unix_secs())
                    .then(|| cred.access_token.clone()),
                true,
            );
        };
        let Ok(reloaded_store) = read_store_readonly() else {
            if cred.expires_at.is_some_and(|exp| exp <= now_unix_secs()) {
                return (None, true);
            }
            return (Some(cred.access_token.clone()), true);
        };
        let Some(reloaded) = reloaded_store.resources.get(&self.storage_key) else {
            return (None, true);
        };
        if !self.allows_session(reloaded)
            || validate_bearer_token_string(&reloaded.access_token).is_err()
        {
            return (None, true);
        }
        let now_locked = now_unix_secs();
        if !self.can_auto_renew(reloaded) {
            if reloaded.expires_at.is_some_and(|exp| exp <= now_locked) {
                return (None, true);
            }
            return (Some(reloaded.access_token.clone()), true);
        }
        let still_expiring = reloaded
            .expires_at
            .is_some_and(|exp| exp <= now_locked.saturating_add(PROACTIVE_REFRESH_WINDOW_SECS));
        if !still_expiring {
            return (Some(reloaded.access_token.clone()), true);
        }
        let renewal = match reloaded.parsed_grant_type() {
            Some(OAuthGrantType::ClientCredentials) => {
                self.exchange_client_credentials_token(client, reloaded)
                    .await
            }
            Some(OAuthGrantType::AuthorizationCode) => {
                self.exchange_refresh_token(client, reloaded).await
            }
            None => return (None, true),
        };
        match renewal {
            Ok(fresh) => return (Some(fresh), true),
            Err(RenewalError::Invalidated) => return (None, true),
            Err(RenewalError::Other(_)) => {}
        }
        if reloaded
            .expires_at
            .is_some_and(|exp| exp <= now_unix_secs())
        {
            (None, true)
        } else {
            (Some(reloaded.access_token.clone()), true)
        }
    }

    pub async fn refresh_after_401(
        &self,
        client: &reqwest::Client,
        rejected_token: Option<&str>,
    ) -> Option<String> {
        if !read_store_readonly()
            .ok()?
            .resources
            .contains_key(&self.storage_key)
        {
            return None;
        }
        let _guard = credential_lock(&self.storage_key).await.ok()?;
        let store = read_store_readonly().ok()?;
        let cred = store.resources.get(&self.storage_key)?;
        if !self.allows_session(cred) || validate_bearer_token_string(&cred.access_token).is_err() {
            return None;
        }
        if let Some(old) = rejected_token
            && old != cred.access_token
            && cred.expires_at.is_none_or(|exp| exp > now_unix_secs())
        {
            return Some(cred.access_token.clone());
        }
        match cred.parsed_grant_type()? {
            OAuthGrantType::ClientCredentials => {
                if !self.can_renew_client_credentials(cred) {
                    return None;
                }
                self.exchange_client_credentials_token(client, cred)
                    .await
                    .ok()
            }
            OAuthGrantType::AuthorizationCode => {
                if !self.can_renew_refresh_token(cred) {
                    return None;
                }
                self.exchange_refresh_token(client, cred).await.ok()
            }
        }
    }

    async fn renew_stored_token(
        &self,
        fallback_client: &reqwest::Client,
        cred: &StoredCredential,
        mode: RenewalMode<'_>,
    ) -> std::result::Result<String, RenewalError> {
        let allow_loopback = self.effective_allow_loopback(cred);
        if !cred.allows_session(
            self.oauth_policy.as_ref(),
            &self.canonical_resource,
            allow_loopback,
        ) {
            return Err(anyhow::anyhow!(
                "stored credential does not match configured OAuth policy"
            )
            .into());
        }
        let scope_str = cred.scopes.join(" ");
        let (mut form_pairs, client_secret, auth_method, op_label) = match mode {
            RenewalMode::ClientCredentials { secret } => {
                if !cred.matches_oauth_policy(
                    self.oauth_policy.as_ref(),
                    &self.canonical_resource,
                    allow_loopback,
                ) {
                    return Err(anyhow::anyhow!(
                        "stored M2M credential does not match configured OAuth policy"
                    )
                    .into());
                }
                let mut pairs = vec![
                    ("grant_type", "client_credentials"),
                    ("resource", cred.resource.as_str()),
                ];
                if !scope_str.is_empty() {
                    pairs.push(("scope", scope_str.as_str()));
                }
                let method = cred
                    .token_endpoint_auth_method
                    .as_deref()
                    .unwrap_or("client_secret_basic");
                (
                    pairs,
                    Some(secret),
                    Some(method),
                    "OAuth client_credentials renewal",
                )
            }
            RenewalMode::RefreshToken { token } => {
                if cred.parsed_grant_type() != Some(OAuthGrantType::AuthorizationCode) {
                    return Err(anyhow::anyhow!(
                        "refresh_token renewal requires authorization_code grant_type"
                    )
                    .into());
                }
                let method = cred.token_endpoint_auth_method.as_deref().unwrap_or("none");
                let secret = if method == "none" {
                    None
                } else {
                    Some(
                        cred.resolvable_client_secret(
                            self.oauth_policy.as_ref(),
                            &self.canonical_resource,
                            allow_loopback,
                        )
                        .context(
                            "stored confidential credential does not match configured OAuth policy",
                        )?,
                    )
                };
                (
                    vec![
                        ("grant_type", "refresh_token"),
                        ("refresh_token", token),
                        ("resource", cred.resource.as_str()),
                    ],
                    secret,
                    Some(method),
                    "OAuth token refresh",
                )
            }
        };
        let endpoint =
            validate_oauth_endpoint_url(&cred.token_endpoint, "token_endpoint", allow_loopback)?;
        let owned_client;
        let http_client = if allow_loopback {
            fallback_client
        } else if let Some(ref guarded) = self.oauth_client {
            guarded
        } else {
            owned_client =
                build_oauth_http_client(&cred.token_endpoint, false, Duration::from_secs(10))?;
            &owned_client
        };
        let request = apply_client_auth(
            http_client
                .post(endpoint)
                .header(
                    http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .header(http::header::ACCEPT, "application/json"),
            &mut form_pairs,
            &cred.client_id,
            client_secret,
            auth_method,
        )?;
        let response = request
            .body(encode_form(&form_pairs))
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("{op_label} failed: {}", e.without_url()))?;
        let status = response.status();
        if !status.is_success() {
            if let Ok(err_json) = read_bounded_json(response).await
                && let Some(err_code) = err_json.get("error").and_then(Value::as_str)
            {
                let m2m_inv = matches!(mode, RenewalMode::ClientCredentials { .. })
                    && matches!(err_code, "invalid_client" | "unauthorized_client");
                let rt_inv = matches!(mode, RenewalMode::RefreshToken { .. })
                    && matches!(
                        err_code,
                        "invalid_grant" | "invalid_client" | "unauthorized_client"
                    );
                if m2m_inv || rt_inv {
                    let key = self.storage_key.clone();
                    let expected_tok = cred.access_token.clone();
                    let expected_cid = cred.client_id.clone();
                    let _ = mutate_store(|store| {
                        if let Some(entry) = store.resources.get_mut(&key) {
                            match mode {
                                RenewalMode::ClientCredentials { .. }
                                    if entry.access_token == expected_tok
                                        && entry.client_id == expected_cid =>
                                {
                                    entry.refresh_token = None;
                                    entry.expires_at = Some(0);
                                }
                                RenewalMode::RefreshToken { token }
                                    if entry.refresh_token.as_deref() == Some(token) =>
                                {
                                    entry.refresh_token = None;
                                    entry.expires_at = Some(0);
                                }
                                _ => {}
                            }
                        }
                        Ok(())
                    })
                    .await;
                    return Err(RenewalError::Invalidated);
                }
            }
            return Err(
                anyhow::anyhow!("{op_label} rejected with HTTP {}", status.as_u16()).into(),
            );
        }
        let body = read_bounded_json(response).await?;
        let parsed: TokenEndpointResponse =
            serde_json::from_value(body).with_context(|| format!("invalid {op_label} response"))?;
        if let Some(ref tt) = parsed.token_type
            && !tt.eq_ignore_ascii_case("bearer")
        {
            return Err(anyhow::anyhow!("unsupported OAuth token_type").into());
        }
        validate_bearer_token_string(&parsed.access_token)?;
        let is_m2m = matches!(mode, RenewalMode::ClientCredentials { .. });
        let mut updated = cred.clone();
        updated.access_token = parsed.access_token.clone();
        updated.expires_at = parsed
            .expires_in
            .map(|secs| now_unix_secs().saturating_add(secs));
        if let Some(scope) = parsed.scope.as_deref() {
            updated.scopes = split_scopes(scope);
        }
        updated.oauth_policy_digest = Some(oauth_policy_digest(self.oauth_policy.as_ref()));
        if is_m2m {
            updated.grant_type = Some("client_credentials".into());
            updated.refresh_token = None;
        } else if parsed.refresh_token.is_some() {
            updated.refresh_token = parsed.refresh_token;
        }
        let key = self.storage_key.clone();
        mutate_store(|store| {
            store.resources.insert(key, updated);
            Ok(())
        })
        .await?;
        Ok(parsed.access_token)
    }

    pub(super) async fn exchange_client_credentials_token(
        &self,
        fallback_client: &reqwest::Client,
        cred: &StoredCredential,
    ) -> std::result::Result<String, RenewalError> {
        if !self.can_renew_client_credentials(cred) {
            return Err(anyhow::anyhow!(
                "stored M2M credential does not match configured OAuth policy"
            )
            .into());
        }
        let secret = cred
            .resolvable_client_secret(
                self.oauth_policy.as_ref(),
                &self.canonical_resource,
                self.effective_allow_loopback(cred),
            )
            .context("stored M2M credential does not match configured OAuth policy")?;
        timeout(
            Duration::from_secs(15),
            self.renew_stored_token(
                fallback_client,
                cred,
                RenewalMode::ClientCredentials { secret },
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("OAuth client_credentials renewal timed out"))?
    }

    pub(super) async fn exchange_refresh_token(
        &self,
        fallback_client: &reqwest::Client,
        cred: &StoredCredential,
    ) -> std::result::Result<String, RenewalError> {
        let token = cred
            .refresh_token
            .as_deref()
            .context("no refresh_token available")?;
        timeout(
            Duration::from_secs(15),
            self.renew_stored_token(fallback_client, cred, RenewalMode::RefreshToken { token }),
        )
        .await
        .map_err(|_| anyhow::anyhow!("OAuth token refresh timed out"))?
    }
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "android")]
    {
        let mut cmd = Command::new("termux-open-url");
        cmd.arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        match cmd.spawn() {
            Ok(mut child) => {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return,
        }
    }
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("rundll32.exe");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Ok(mut child) = cmd.spawn() {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

pub struct LoginOptions<'a> {
    pub server_name: &'a str,
    pub server_url: &'a str,
    pub configured_oauth: Option<&'a OAuthConfig>,
    pub scopes: &'a [String],
    pub grant_type: Option<OAuthGrantType>,
    pub client_id: Option<&'a str>,
    pub cli_client_secret: Option<&'a str>,
    pub client_metadata_url: Option<&'a str>,
    pub client_name: Option<&'a str>,
    pub callback_port: Option<u16>,
    pub callback_path: Option<&'a str>,
    pub token_endpoint: Option<&'a str>,
    pub no_browser: bool,
    pub budget: Duration,
}

impl Default for LoginOptions<'_> {
    fn default() -> Self {
        Self {
            server_name: "",
            server_url: "",
            configured_oauth: None,
            scopes: &[],
            grant_type: None,
            client_id: None,
            cli_client_secret: None,
            client_metadata_url: None,
            client_name: None,
            callback_port: None,
            callback_path: None,
            token_endpoint: None,
            no_browser: false,
            budget: Duration::from_secs(60),
        }
    }
}

fn merge_scopes(
    configured: &[String],
    cli: &[String],
    challenge_scope: Option<&str>,
) -> Vec<String> {
    if !configured.is_empty() || !cli.is_empty() {
        let mut out = Vec::new();
        for item in configured.iter().chain(cli.iter()) {
            for token in item.split_whitespace() {
                if !token.is_empty() && !out.iter().any(|s| s == token) {
                    out.push(token.to_owned());
                }
            }
        }
        out
    } else {
        challenge_scope.map(split_scopes).unwrap_or_default()
    }
}

async fn commit_login_credential(
    server_name: &str,
    canonical_server_resource: &str,
    account: Option<&str>,
    stored: StoredCredential,
) -> Result<(Value, String)> {
    let canonical_issuer = stored.issuer.clone();
    let expires_at = stored.expires_at;
    let granted_scopes = stored.scopes.clone();
    let storage_key = credential_storage_key(canonical_server_resource, account);
    let _guard = credential_lock(&storage_key)
        .await
        .map_err(|e| Failure::new(1, "runtime", format!("{e:#}")))?;
    mutate_store(|store| {
        store.resources.insert(storage_key, stored);
        Ok(())
    })
    .await
    .map_err(|e| Failure::new(1, "runtime", format!("{e:#}")))?;

    let mut summary_map = Map::new();
    summary_map.insert("server".into(), json!(server_name));
    if let Some(acct) = account {
        summary_map.insert("account".into(), json!(acct));
    }
    summary_map.insert("authenticated".into(), json!(true));
    summary_map.insert("issuer".into(), json!(canonical_issuer));
    summary_map.insert("expiresAt".into(), json!(expires_at));
    summary_map.insert("scopes".into(), json!(granted_scopes));
    let summary_json = Value::Object(summary_map);
    let summary_text = match account {
        Some(acct) => format!(
            "authenticated {} (account: {}, issuer: {})",
            server_name, acct, canonical_issuer
        ),
        None => format!(
            "authenticated {} (issuer: {})",
            server_name, canonical_issuer
        ),
    };
    Ok((summary_json, summary_text))
}

pub async fn login(opts: LoginOptions<'_>) -> Result<(Value, String)> {
    timeout(opts.budget, login_inner(opts))
        .await
        .map_err(|_| Failure::new(5, "timeout", "OAuth login timed out"))?
}

async fn login_inner(opts: LoginOptions<'_>) -> Result<(Value, String)> {
    let deadline = Instant::now() + opts.budget;
    let (server_url, allow_loopback) = validate_mcp_server_url(opts.server_url)
        .map_err(|e| Failure::new(2, "configuration", e.to_string()))?;
    let canonical_server_resource = canonical_resource_url(opts.server_url)
        .map_err(|e| Failure::new(2, "configuration", e.to_string()))?;
    let configured_grant_type = opts.configured_oauth.and_then(|o| o.grant_type);
    let effective_grant = opts
        .grant_type
        .or(configured_grant_type)
        .unwrap_or_default();

    match effective_grant {
        OAuthGrantType::AuthorizationCode => {
            login_authorization_code(
                opts,
                server_url,
                canonical_server_resource,
                allow_loopback,
                deadline,
            )
            .await
        }
        OAuthGrantType::ClientCredentials => {
            login_client_credentials(
                opts,
                server_url,
                canonical_server_resource,
                allow_loopback,
                deadline,
            )
            .await
        }
    }
}

async fn login_authorization_code(
    opts: LoginOptions<'_>,
    server_url: reqwest::Url,
    canonical_server_resource: String,
    allow_loopback: bool,
    deadline: Instant,
) -> Result<(Value, String)> {
    let cfg = opts.configured_oauth;
    if opts.token_endpoint.is_some() {
        return Err(arg_err(
            "--token-endpoint is only supported for client_credentials grant",
        ));
    }
    if opts.cli_client_secret.is_some() {
        return Err(arg_err(
            "--client-secret-stdin is only supported for client_credentials grant",
        ));
    }
    if opts.grant_type.is_none() && cfg.and_then(|o| o.token_endpoint.as_deref()).is_some() {
        return Err(Failure::new(
            2,
            "configuration",
            "oauth.token_endpoint is only allowed for client_credentials grant",
        )
        .into());
    }

    let cli_client_id = parse_cli_client_id(opts.client_id)?;
    let cfg_client_id = cfg
        .and_then(|o| o.client_id.as_deref())
        .filter(|s| !s.trim().is_empty());
    let cfg_secret = cfg
        .and_then(|o| o.client_secret.as_deref())
        .filter(|s| !s.is_empty());
    let cli_cimd = parse_nonempty_opt(opts.client_metadata_url, "--client-metadata-url")?;
    let cfg_cimd = cfg
        .and_then(|o| o.client_metadata_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let cli_identity_count = usize::from(cli_client_id.is_some())
        + usize::from(cli_cimd.is_some())
        + usize::from(opts.client_name.is_some());
    if cli_identity_count > 1 {
        return Err(arg_err(
            "--client-id, --client-metadata-url, and --client-name are mutually exclusive",
        ));
    }
    if let Some(cli_name) = opts.client_name {
        validate_client_name(cli_name).map_err(|e| arg_err(e.to_string()))?;
        if cfg_client_id.is_some() || cfg_cimd.is_some() {
            return Err(arg_err(
                "--client-name cannot be used when client_id or client_metadata_url is set",
            ));
        }
    }

    enum AuthCodeClient<'a> {
        PreRegistered(&'a str),
        Cimd(String),
        Dcr,
    }
    let (client_mode, effective_client_secret) = if let Some(cid) = cli_client_id {
        let secret = if cli_client_id != cfg_client_id {
            None
        } else {
            cfg_secret
        };
        (AuthCodeClient::PreRegistered(cid), secret)
    } else if let Some(cimd_raw) = cli_cimd {
        let validated = validate_client_metadata_url(cimd_raw, allow_loopback)
            .map_err(|e| Failure::new(2, "arguments", e.to_string()))?;
        (AuthCodeClient::Cimd(validated.to_string()), None)
    } else if let Some(cid) = cfg_client_id {
        (AuthCodeClient::PreRegistered(cid), cfg_secret)
    } else if let Some(cimd_raw) = cfg_cimd {
        let validated = validate_client_metadata_url(cimd_raw, allow_loopback)
            .map_err(|e| Failure::new(2, "configuration", e.to_string()))?;
        (AuthCodeClient::Cimd(validated.to_string()), None)
    } else {
        if cfg_secret.is_some() {
            return Err(
                Failure::new(2, "configuration", "oauth.client_secret requires client_id").into(),
            );
        }
        (AuthCodeClient::Dcr, None)
    };

    let effective_client_name = opts
        .client_name
        .or_else(|| cfg.and_then(|o| o.client_name.as_deref()))
        .unwrap_or("mcpcli");
    validate_client_name(effective_client_name)
        .map_err(|e| Failure::new(2, "arguments", e.to_string()))?;
    let effective_callback_port = opts
        .callback_port
        .or_else(|| cfg.and_then(|o| o.callback_port));
    if let Some(0) = effective_callback_port {
        return Err(Failure::new(2, "arguments", "callback_port must be 1..=65535").into());
    }
    let callback_path = opts
        .callback_path
        .or_else(|| cfg.and_then(|o| o.callback_path.as_deref()))
        .unwrap_or("/callback");
    validate_callback_path(callback_path)
        .map_err(|e| Failure::new(2, "arguments", e.to_string()))?;

    let connect_cap = opts.budget.min(Duration::from_secs(15));
    let oauth_client = build_oauth_http_client(opts.server_url, allow_loopback, connect_cap)
        .map_err(|e| Failure::new(4, "mcp_transport", e.to_string()))?;
    let (asm, canonical_issuer, resource, challenge) = discover_as_metadata(
        &oauth_client,
        &server_url,
        &canonical_server_resource,
        cfg.and_then(|o| o.auth_server_metadata_url.as_deref()),
        allow_loopback,
        OAuthGrantType::AuthorizationCode,
        deadline,
    )
    .await?;

    let token_auth_method = select_token_endpoint_auth_method(
        effective_client_secret.is_some(),
        asm.token_endpoint_auth_methods_supported.as_deref(),
    )?;

    let bind_port = effective_callback_port.unwrap_or(0);
    let listener = TcpListener::bind(("127.0.0.1", bind_port))
        .await
        .map_err(|e| Failure::new(1, "runtime", format!("cannot bind loopback port: {e}")))?;
    let callback_port = listener
        .local_addr()
        .map_err(|e| Failure::new(1, "runtime", format!("cannot inspect loopback port: {e}")))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{callback_port}{callback_path}");

    let client_id = match client_mode {
        AuthCodeClient::PreRegistered(explicit) => explicit.to_owned(),
        AuthCodeClient::Cimd(cimd_url) => {
            if !asm.client_id_metadata_document_supported {
                return Err(Failure::new(
                    4,
                    "mcp_protocol",
                    "authorization server does not support client_id_metadata_document",
                )
                .into());
            }
            cimd_url
        }
        AuthCodeClient::Dcr => {
            if let Some(ref reg_endpoint) = asm.registration_endpoint {
                register_public_client(
                    &oauth_client,
                    reg_endpoint,
                    &redirect_uri,
                    effective_client_name,
                    allow_loopback,
                    deadline,
                )
                .await?
            } else {
                return Err(Failure::new(
                    2,
                    "client_id_required",
                    "authorization server has no registration_endpoint; pass --client-id <CLIENT_ID>",
                )
                .into());
            }
        }
    };

    let mut verifier_bytes = [0u8; 32];
    csprng_fill(&mut verifier_bytes)
        .map_err(|e| Failure::new(1, "runtime", format!("CSPRNG failure: {e}")))?;
    let code_verifier = base64url_nopad(&verifier_bytes);
    let code_challenge = pkce_s256_challenge(&code_verifier);

    let mut state_bytes = [0u8; 16];
    csprng_fill(&mut state_bytes)
        .map_err(|e| Failure::new(1, "runtime", format!("CSPRNG failure: {e}")))?;
    let state = base64url_nopad(&state_bytes);

    let configured_scopes = cfg.map_or(&[][..], |o| o.scopes.as_slice());
    let requested_scopes = merge_scopes(configured_scopes, opts.scopes, challenge.scope.as_deref());

    let auth_ep = asm.authorization_endpoint.as_deref().ok_or_else(|| {
        Failure::new(
            4,
            "mcp_protocol",
            "authorization server metadata document is missing authorization_endpoint",
        )
    })?;
    let mut auth_url =
        validate_oauth_endpoint_url(auth_ep, "authorization_endpoint", allow_loopback)
            .map_err(|e| Failure::new(4, "mcp_protocol", e.to_string()))?;
    ensure_resolved_host_allowed(&auth_url, "authorization_endpoint", allow_loopback)
        .await
        .map_err(|e| Failure::new(4, "mcp_protocol", e.to_string()))?;
    {
        let mut qp = auth_url.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", &client_id);
        qp.append_pair("redirect_uri", &redirect_uri);
        qp.append_pair("code_challenge", &code_challenge);
        qp.append_pair("code_challenge_method", "S256");
        qp.append_pair("state", &state);
        qp.append_pair("resource", &resource);
        if !requested_scopes.is_empty() {
            qp.append_pair("scope", &requested_scopes.join(" "));
        }
    }

    {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "Authorize {} by visiting:\n{}",
            safe_text(opts.server_name),
            safe_text(auth_url.as_str())
        );
        let _ = stderr.flush();
    }
    if !opts.no_browser {
        try_open_browser(auth_url.as_str());
    }

    let wait_rem = deadline.saturating_duration_since(Instant::now());
    if wait_rem.is_zero() {
        return Err(Failure::new(5, "timeout", "OAuth authorization timed out").into());
    }
    let code = timeout(wait_rem, async {
        if opts.no_browser {
            tokio::select! {
                res = accept_loopback_callback(&listener, callback_path, &state, &canonical_issuer, deadline) => res,
                res = read_stdin_callback(&state, &canonical_issuer) => res,
            }
        } else {
            accept_loopback_callback(&listener, callback_path, &state, &canonical_issuer, deadline).await
        }
    })
    .await
    .map_err(|_| Failure::new(5, "timeout", "timed out waiting for OAuth callback"))??;
    drop(listener);

    let token_url =
        validate_oauth_endpoint_url(&asm.token_endpoint, "token_endpoint", allow_loopback)
            .map_err(|e| Failure::new(4, "mcp_protocol", e.to_string()))?;
    let parsed_tok = exchange_token_request(
        &oauth_client,
        token_url,
        vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", code_verifier.as_str()),
            ("resource", resource.as_str()),
        ],
        &client_id,
        effective_client_secret,
        token_auth_method,
        deadline,
    )
    .await?;

    let expires_at = parsed_tok
        .expires_in
        .map(|secs| now_unix_secs().saturating_add(secs));
    let granted_scopes = parsed_tok
        .scope
        .as_deref()
        .map(split_scopes)
        .unwrap_or(requested_scopes);
    let stored = StoredCredential {
        resource,
        issuer: canonical_issuer,
        token_endpoint: asm.token_endpoint,
        revocation_endpoint: asm.revocation_endpoint,
        client_id,
        token_endpoint_auth_method: Some(token_auth_method.to_owned()),
        grant_type: None,
        oauth_policy_digest: Some(oauth_policy_digest(cfg)),
        access_token: parsed_tok.access_token,
        refresh_token: parsed_tok.refresh_token,
        expires_at,
        scopes: granted_scopes,
    };
    commit_login_credential(
        opts.server_name,
        &canonical_server_resource,
        cfg.and_then(|o| o.account.as_deref()),
        stored,
    )
    .await
}

async fn login_client_credentials(
    opts: LoginOptions<'_>,
    server_url: reqwest::Url,
    canonical_server_resource: String,
    allow_loopback: bool,
    deadline: Instant,
) -> Result<(Value, String)> {
    let cfg = opts.configured_oauth;
    for (present, msg) in [
        (
            opts.no_browser,
            "--no-browser is not supported for client_credentials grant",
        ),
        (
            opts.callback_port.is_some(),
            "--callback-port is not supported for client_credentials grant",
        ),
        (
            opts.callback_path.is_some(),
            "--callback-path is not supported for client_credentials grant",
        ),
        (
            opts.client_name.is_some(),
            "--client-name is not supported for client_credentials grant",
        ),
        (
            opts.client_metadata_url.is_some(),
            "--client-metadata-url is not supported for client_credentials grant",
        ),
    ] {
        if present {
            return Err(arg_err(msg));
        }
    }
    if opts.grant_type.is_none()
        && cfg.is_some_and(|o| {
            o.callback_port.is_some()
                || o.callback_path.is_some()
                || o.client_name.is_some()
                || o.client_metadata_url.is_some()
        })
    {
        return Err(Failure::new(
            2,
            "configuration",
            "oauth.callback_port, oauth.callback_path, oauth.client_name, and oauth.client_metadata_url are not allowed for client_credentials grant",
        )
        .into());
    }

    let cli_client_id = parse_cli_client_id(opts.client_id)?;
    let cfg_client_id = cfg
        .and_then(|o| o.client_id.as_deref())
        .filter(|s| !s.trim().is_empty());
    let effective_client_id = cli_client_id.or(cfg_client_id).ok_or_else(|| {
        arg_err("client_credentials grant requires client_id (via oauth.client_id or --client-id)")
    })?;
    let effective_client_secret = if let Some(raw_cli_secret) = opts.cli_client_secret {
        if raw_cli_secret.is_empty() || raw_cli_secret.contains('\0') {
            return Err(arg_err("client_secret must be nonempty without NUL"));
        }
        raw_cli_secret
    } else if cli_client_id.is_some() && cli_client_id != cfg_client_id {
        return Err(arg_err(
            "client_credentials grant requires --client-secret-stdin when overriding oauth.client_id",
        ));
    } else {
        cfg.and_then(|o| o.client_secret.as_deref())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                arg_err("client_credentials grant requires client_secret (via oauth.client_secret or --client-secret-stdin)")
            })?
    };

    let cli_token_endpoint = parse_nonempty_opt(opts.token_endpoint, "--token-endpoint")?;
    let cfg_token_endpoint = cfg
        .and_then(|o| o.token_endpoint.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let connect_cap = opts.budget.min(Duration::from_secs(15));
    let oauth_client = build_oauth_http_client(opts.server_url, allow_loopback, connect_cap)
        .map_err(|e| Failure::new(4, "mcp_transport", e.to_string()))?;

    let (
        token_endpoint_str,
        token_url,
        canonical_issuer,
        resource,
        revocation_endpoint,
        token_auth_method,
        challenge,
    ) = if let Some(direct_raw) = cli_token_endpoint.or(cfg_token_endpoint) {
        let err_kind = if cli_token_endpoint.is_some() {
            "arguments"
        } else {
            "configuration"
        };
        let te_url = validate_oauth_endpoint_url(direct_raw, "token_endpoint", allow_loopback)
            .map_err(|e| Failure::new(2, err_kind, e.to_string()))?;
        let origin =
            canonical_origin(&te_url).map_err(|e| Failure::new(2, err_kind, e.to_string()))?;
        (
            direct_raw.to_owned(),
            te_url,
            origin,
            canonical_server_resource.clone(),
            None,
            "client_secret_basic",
            BearerChallenge::default(),
        )
    } else {
        let (asm, canonical_issuer, resource, challenge) = discover_as_metadata(
            &oauth_client,
            &server_url,
            &canonical_server_resource,
            cfg.and_then(|o| o.auth_server_metadata_url.as_deref()),
            allow_loopback,
            OAuthGrantType::ClientCredentials,
            deadline,
        )
        .await?;
        let method = select_token_endpoint_auth_method(
            true,
            asm.token_endpoint_auth_methods_supported.as_deref(),
        )?;
        let te_url =
            validate_oauth_endpoint_url(&asm.token_endpoint, "token_endpoint", allow_loopback)
                .map_err(|e| Failure::new(4, "mcp_protocol", e.to_string()))?;
        (
            asm.token_endpoint,
            te_url,
            canonical_issuer,
            resource,
            asm.revocation_endpoint,
            method,
            challenge,
        )
    };

    let configured_scopes = cfg.map_or(&[][..], |o| o.scopes.as_slice());
    let requested_scopes = merge_scopes(configured_scopes, opts.scopes, challenge.scope.as_deref());
    let scope_joined = requested_scopes.join(" ");
    let mut form_pairs = vec![
        ("grant_type", "client_credentials"),
        ("resource", resource.as_str()),
    ];
    if !scope_joined.is_empty() {
        form_pairs.push(("scope", scope_joined.as_str()));
    }
    let parsed_tok = exchange_token_request(
        &oauth_client,
        token_url,
        form_pairs,
        effective_client_id,
        Some(effective_client_secret),
        token_auth_method,
        deadline,
    )
    .await?;

    let expires_at = parsed_tok
        .expires_in
        .map(|secs| now_unix_secs().saturating_add(secs));
    let granted_scopes = parsed_tok
        .scope
        .as_deref()
        .map(split_scopes)
        .unwrap_or(requested_scopes);
    let stored = StoredCredential {
        resource,
        issuer: canonical_issuer,
        token_endpoint: token_endpoint_str,
        revocation_endpoint,
        client_id: effective_client_id.to_owned(),
        token_endpoint_auth_method: Some(token_auth_method.to_owned()),
        grant_type: Some("client_credentials".into()),
        oauth_policy_digest: Some(oauth_policy_digest(cfg)),
        access_token: parsed_tok.access_token,
        refresh_token: None,
        expires_at,
        scopes: granted_scopes,
    };
    commit_login_credential(
        opts.server_name,
        &canonical_server_resource,
        cfg.and_then(|o| o.account.as_deref()),
        stored,
    )
    .await
}

fn server_status_entry(
    name: &str,
    url: &str,
    oauth: Option<&OAuthConfig>,
    enabled: bool,
    store: &CredentialsStoreFile,
    now: u64,
) -> Result<(Value, String)> {
    let account = oauth.and_then(|o| o.account.as_deref());
    let canonical = canonical_resource_url(url)?;
    let storage_key = credential_storage_key(&canonical, account);
    let mut entry = Map::new();
    entry.insert("server".into(), json!(name));
    if let Some(acct) = account {
        entry.insert("account".into(), json!(acct));
    }
    if let Some(cred) = store.resources.get(&storage_key) {
        let server_loopback = reqwest::Url::parse(url)
            .ok()
            .is_some_and(|u| is_loopback_literal_host(u.host_str()));
        let resource_loopback = reqwest::Url::parse(&cred.resource)
            .ok()
            .is_some_and(|u| is_loopback_literal_host(u.host_str()));
        let allow_loopback = server_loopback && resource_loopback;
        let session_ok = cred.allows_session(oauth, &canonical, allow_loopback)
            && validate_bearer_token_string(&cred.access_token).is_ok();
        let secret_ok = enabled
            && cred.matches_oauth_policy(oauth, &canonical, allow_loopback)
            && cred
                .resolvable_client_secret(oauth, &canonical, allow_loopback)
                .is_some();
        let can_renew = session_ok
            && match cred.parsed_grant_type() {
                Some(OAuthGrantType::ClientCredentials) => {
                    secret_ok && oauth.is_none_or(|o| cred.m2m_scopes_match(&o.scopes))
                }
                Some(OAuthGrantType::AuthorizationCode) => {
                    let auth_method = cred.token_endpoint_auth_method.as_deref().unwrap_or("none");
                    cred.refresh_token.is_some()
                        && (auth_method == "none"
                            || (matches!(
                                auth_method,
                                "client_secret_basic" | "client_secret_post"
                            ) && secret_ok))
                }
                None => false,
            };
        let valid = session_ok && (cred.expires_at.is_none_or(|exp| exp > now) || can_renew);
        let grant_type = cred.grant_type.as_deref().unwrap_or("authorization_code");
        entry.insert("authenticated".into(), json!(valid));
        entry.insert("grantType".into(), json!(grant_type));
        entry.insert("expiresAt".into(), json!(cred.expires_at));
        entry.insert("scopes".into(), json!(cred.scopes));
        entry.insert("issuer".into(), json!(cred.issuer));
        let exp_text = cred
            .expires_at
            .map_or_else(|| "none".to_owned(), |v| v.to_string());
        let scopes_text = if cred.scopes.is_empty() {
            "none".to_owned()
        } else {
            cred.scopes.join(",")
        };
        let state_label = if valid { "authenticated" } else { "expired" };
        let acct_col = account.map_or_else(String::new, |a| format!("\taccount={a}"));
        let line = format!(
            "{name}\t{state_label}{acct_col}\tissuer={}\texpiresAt={exp_text}\tscopes={scopes_text}",
            cred.issuer
        );
        Ok((Value::Object(entry), line))
    } else {
        entry.insert("authenticated".into(), json!(false));
        entry.insert("grantType".into(), Value::Null);
        entry.insert("expiresAt".into(), Value::Null);
        entry.insert("scopes".into(), json!(Vec::<String>::new()));
        entry.insert("issuer".into(), Value::Null);
        let acct_col = account.map_or_else(String::new, |a| format!("\taccount={a}"));
        Ok((
            Value::Object(entry),
            format!("{name}\tunauthenticated{acct_col}"),
        ))
    }
}

pub fn status(
    servers: &BTreeMap<String, ServerConfig>,
    target: Option<&str>,
) -> Result<(Value, String)> {
    let store = read_store_readonly().map_err(|e| Failure::new(1, "runtime", format!("{e:#}")))?;
    let now = now_unix_secs();
    if let Some(name) = target {
        let cfg = servers
            .get(name)
            .ok_or_else(|| Failure::new(2, "unknown_server", format!("unknown server {name:?}")))?;
        let ServerConfig::Http {
            url,
            oauth,
            enabled,
            ..
        } = cfg
        else {
            return Err(Failure::new(
                2,
                "invalid_transport",
                format!("server {name:?} uses stdio transport; OAuth applies only to http servers"),
            )
            .into());
        };
        return server_status_entry(name, url, oauth.as_ref(), *enabled, &store, now)
            .map_err(|e| Failure::new(2, "configuration", format!("{e:#}")).into());
    }
    let mut entries = Vec::new();
    let mut lines = Vec::new();
    for (name, cfg) in servers {
        if let ServerConfig::Http {
            url,
            oauth,
            enabled,
            ..
        } = cfg
        {
            let (entry, line) =
                server_status_entry(name, url, oauth.as_ref(), *enabled, &store, now)
                    .map_err(|e| Failure::new(2, "configuration", format!("{e:#}")))?;
            entries.push(entry);
            lines.push(line);
        }
    }
    Ok((json!({ "servers": entries }), lines.join("\n")))
}

pub async fn logout(
    server_name: &str,
    server_url: &str,
    oauth: Option<&OAuthConfig>,
    server_enabled: bool,
    budget: Duration,
) -> Result<(Value, String)> {
    let deadline = Instant::now() + budget;
    let parsed_server = reqwest::Url::parse(server_url)
        .map_err(|_| Failure::new(2, "configuration", "invalid MCP server URL"))?;
    let server_loopback = is_loopback_literal_host(parsed_server.host_str());
    let canonical = canonical_resource_url(server_url)
        .map_err(|e| Failure::new(2, "configuration", e.to_string()))?;
    let storage_key = credential_storage_key(&canonical, oauth.and_then(|o| o.account.as_deref()));
    let (_guard, existing) = timeout_at(deadline, async {
        if resolve_store_location_readonly()?.is_none() {
            return Ok::<_, anyhow::Error>((None, None));
        }
        let guard = credential_lock(&storage_key).await?;
        let existing = read_store_readonly()?.resources.get(&storage_key).cloned();
        if existing.is_some() {
            mutate_store(|store| {
                store.resources.remove(&storage_key);
                Ok(())
            })
            .await?;
        }
        Ok((Some(guard), existing))
    })
    .await
    .map_err(|_| Failure::new(5, "timeout", "OAuth logout deadline exceeded"))?
    .map_err(|e| Failure::new(1, "runtime", format!("{e:#}")))?;

    // Local deletion is committed before best-effort remote revocation.
    let _ = timeout_at(deadline, async {
        if let Some(ref cred) = existing
            && let Some(ref rev_raw) = cred.revocation_endpoint
        {
            let resource_loopback = reqwest::Url::parse(&cred.resource)
                .ok()
                .is_some_and(|u| is_loopback_literal_host(u.host_str()));
            let allow_loopback = server_loopback && resource_loopback;
            if !cred.allows_session(oauth, &canonical, allow_loopback)
                || !cred.matches_oauth_policy(oauth, &canonical, allow_loopback)
            {
                return;
            }
            let auth_method = cred.token_endpoint_auth_method.as_deref().unwrap_or("none");
            let client_secret = if auth_method == "none" {
                if cred.parsed_grant_type() == Some(OAuthGrantType::ClientCredentials) {
                    return;
                }
                None
            } else {
                if !server_enabled {
                    return;
                }
                let Some(secret) = cred.resolvable_client_secret(oauth, &canonical, allow_loopback)
                else {
                    return;
                };
                Some(secret)
            };
            if let Ok(rev_url) =
                validate_oauth_endpoint_url(rev_raw, "revocation_endpoint", allow_loopback)
                && let Ok(client) =
                    build_oauth_http_client(rev_raw, allow_loopback, Duration::from_secs(5))
            {
                for (token, hint) in [
                    (cred.refresh_token.as_deref(), "refresh_token"),
                    (Some(cred.access_token.as_str()), "access_token"),
                ] {
                    let Some(token) = token else { continue };
                    let mut form_pairs = vec![("token", token), ("token_type_hint", hint)];
                    let Ok(req) = apply_client_auth(
                        client.post(rev_url.clone()).header(
                            http::header::CONTENT_TYPE,
                            "application/x-www-form-urlencoded",
                        ),
                        &mut form_pairs,
                        &cred.client_id,
                        client_secret,
                        Some(auth_method),
                    ) else {
                        return;
                    };
                    let form = encode_form(&form_pairs);
                    let _ = timeout(Duration::from_secs(5), req.body(form).send()).await;
                }
            }
        }
    })
    .await;

    let out_json = json!({
        "server": server_name,
        "authenticated": false,
        "loggedOut": true,
    });
    let out_text = format!("logged out {server_name}");
    Ok((out_json, out_text))
}
