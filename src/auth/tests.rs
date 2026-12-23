use super::callback::{accept_loopback_callback, parse_pasted_callback};
use super::challenge::{
    AuthChallengeInfo, canonical_resource_url, credential_storage_key, now_unix_secs,
    parse_www_authenticate,
};
use super::discovery::{
    authorization_server_metadata_urls, base64_standard, build_oauth_http_client,
    form_urlencode_component, protected_resource_metadata_urls, register_public_client,
    select_token_endpoint_auth_method,
};
use super::manager::{HttpAuthManager, LoginOptions, login, logout, status};
use super::store::{
    CredentialsStoreFile, StoredCredential, credential_lock, mutate_store, read_store_at,
};
#[cfg(unix)]
use super::store::{read_store_readonly, resolve_store_location_readonly};
use crate::{
    config::{OAuthConfig, ServerConfig},
    ipc::Failure,
    oauth_url::validate_oauth_endpoint_url,
    platform,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    process::Stdio,
    sync::{Arc, OnceLock, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Instant, timeout},
};

#[test]
fn canonical_resource_preserves_distinct_paths_and_queries() {
    assert_eq!(
        canonical_resource_url("HTTPS://Example.COM:443/mcp/#frag").unwrap(),
        "https://example.com/mcp/"
    );
    assert_eq!(
        canonical_resource_url("https://example.com/").unwrap(),
        "https://example.com"
    );
    assert_eq!(
        canonical_resource_url("http://127.0.0.1:8080/v1/mcp///").unwrap(),
        "http://127.0.0.1:8080/v1/mcp///"
    );
    let resources = [
        "https://example.com/mcp",
        "https://example.com/mcp/",
        "https://example.com/mcp//",
        "https://example.com/mcp?tenant=a",
        "https://example.com/mcp?tenant=b",
    ];
    let keys: std::collections::HashSet<_> = resources
        .iter()
        .map(|url| canonical_resource_url(url).unwrap())
        .collect();
    assert_eq!(keys.len(), resources.len());
    assert!(canonical_resource_url("https://user:pass@example.com/mcp").is_err());
    assert!(canonical_resource_url("ftp://example.com/mcp").is_err());
}

fn test_env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[test]
fn oauth_endpoint_requires_https_or_literal_loopback() {
    for ok in [
        "https://auth.example.com/oauth/token",
        "http://127.0.0.1:9000/token",
        "http://127.0.0.99:9000/token",
        "http://[::1]:9000/token",
        "http://[::ffff:127.0.0.1]:9000/token",
        "http://localhost:9000/token",
        "http://sub.localhost:9000/token",
    ] {
        assert!(
            validate_oauth_endpoint_url(ok, "test", true).is_ok(),
            "{ok}"
        );
    }
    for bad in [
        "http://auth.example.com/token",
        "http://192.168.1.10:9000/token",
        "https://user:secret@auth.example.com/token",
        "https://auth.example.com/token#frag",
    ] {
        assert!(
            validate_oauth_endpoint_url(bad, "test", true).is_err(),
            "{bad}"
        );
    }

    assert!(
        validate_oauth_endpoint_url("https://auth.example.com/oauth/token", "test", false).is_ok()
    );
    for ssrf in [
        "http://auth.example.com/oauth/token",
        "http://127.0.0.1:9000/token",
        "https://127.0.0.1:9000/token",
        "https://127.255.255.254:9000/token",
        "http://[::1]:9000/token",
        "https://[::1]:9000/token",
        "https://[::ffff:127.0.0.1]:9000/token",
        "http://localhost:9000/token",
        "https://localhost:9000/token",
        "https://api.localhost/token",
        "https://10.0.0.1/token",
        "https://172.16.0.1/token",
        "https://192.168.1.1/token",
        "https://169.254.169.254/latest/meta-data",
        "https://100.100.100.200/latest/meta-data",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://[fe80::1]/token",
        "https://metadata.google.internal/computeMetadata/v1",
    ] {
        assert!(
            validate_oauth_endpoint_url(ssrf, "test", false).is_err(),
            "expected SSRF block for {ssrf}"
        );
    }

    let remote_srv = reqwest::Url::parse("https://remote.example/mcp").unwrap();
    assert!(
        protected_resource_metadata_urls(
            &remote_srv,
            Some("http://127.0.0.1:9000/.well-known/oauth-protected-resource"),
        )
        .is_err()
    );
    assert!(
        protected_resource_metadata_urls(
            &remote_srv,
            Some("https://127.0.0.1:9000/.well-known/oauth-protected-resource"),
        )
        .is_err()
    );
}

#[test]
fn www_authenticate_parser_extracts_bearer_params_and_ignores_realm() {
    let mut headers = http::HeaderMap::new();
    headers.append(
        http::header::WWW_AUTHENTICATE,
        http::HeaderValue::from_static(
            r#"Basic realm="secret-realm", Bearer realm="also-secret", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", scope="mcp:tools mcp:events", error="insufficient_scope", error_description="Need \"mcp:events\"""#,
        ),
    );
    let parsed = parse_www_authenticate(&headers);
    assert_eq!(
        parsed.resource_metadata.as_deref(),
        Some("https://api.example.com/.well-known/oauth-protected-resource/mcp")
    );
    assert_eq!(parsed.scope.as_deref(), Some("mcp:tools mcp:events"));
    assert_eq!(parsed.error.as_deref(), Some("insufficient_scope"));
    assert_eq!(
        parsed.error_description.as_deref(),
        Some("Need \"mcp:events\"")
    );

    let info = AuthChallengeInfo::from_response(http::StatusCode::FORBIDDEN, &headers);
    let msg = info.format_message(Some("github"));
    assert!(msg.contains("403"));
    assert!(msg.contains("run: mcpcli auth login github"));
    assert!(!msg.contains("secret-realm") && !msg.contains("also-secret"));
    let data = info.to_data_value(Some("github"));
    assert_eq!(data["status"], 403);
    assert_eq!(data["requiredScopes"], json!(["mcp:tools", "mcp:events"]));
    assert_eq!(data["hint"], "run: mcpcli auth login github");
}

#[test]
fn discovery_url_sequences_follow_rfc9728_and_rfc8414() {
    let srv = reqwest::Url::parse("https://api.example.com/v1/mcp").unwrap();
    let prm_urls: Vec<String> = protected_resource_metadata_urls(&srv, None)
        .unwrap()
        .into_iter()
        .map(|u| u.into())
        .collect();
    assert_eq!(
        prm_urls,
        vec![
            "https://api.example.com/.well-known/oauth-protected-resource/v1/mcp",
            "https://api.example.com/.well-known/oauth-protected-resource",
        ]
    );

    let resource = reqwest::Url::parse("https://api.example.com/mcp/?tenant=a%2Fb").unwrap();
    let metadata_urls: Vec<String> = protected_resource_metadata_urls(&resource, None)
        .unwrap()
        .into_iter()
        .map(Into::into)
        .collect();
    assert_eq!(
        metadata_urls,
        [
            "https://api.example.com/.well-known/oauth-protected-resource/mcp/?tenant=a%2Fb",
            "https://api.example.com/.well-known/oauth-protected-resource?tenant=a%2Fb",
        ]
    );
    let root = reqwest::Url::parse("https://api.example.com/?tenant=a").unwrap();
    assert_eq!(
        protected_resource_metadata_urls(&root, None).unwrap()[0].as_str(),
        "https://api.example.com/.well-known/oauth-protected-resource?tenant=a",
    );

    let tenant_issuer = reqwest::Url::parse("https://auth.example.com/tenant").unwrap();
    let asm_urls: Vec<String> = authorization_server_metadata_urls(&tenant_issuer)
        .into_iter()
        .map(|u| u.into())
        .collect();
    assert_eq!(
        asm_urls,
        vec![
            "https://auth.example.com/.well-known/oauth-authorization-server/tenant",
            "https://auth.example.com/.well-known/openid-configuration/tenant",
            "https://auth.example.com/tenant/.well-known/openid-configuration",
        ]
    );
}

#[test]
fn pasted_callback_validates_state_and_issuer() {
    let code = parse_pasted_callback(
        "http://127.0.0.1:43210/callback?code=ac_123&state=st_ok&iss=https%3A%2F%2Fauth.example.com%2F",
        "st_ok",
        "https://auth.example.com",
    )
    .unwrap();
    assert_eq!(code, "ac_123");

    assert!(
        parse_pasted_callback(
            "http://127.0.0.1:43210/callback?code=ac_123&state=wrong",
            "st_ok",
            "https://auth.example.com",
        )
        .is_err()
    );
    assert!(
        parse_pasted_callback(
            "http://127.0.0.1:43210/callback?code=ac_123&state=st_ok&iss=https%3A%2F%2Fevil.example.com",
            "st_ok",
            "https://auth.example.com",
        )
        .is_err()
    );
    assert_eq!(
        parse_pasted_callback("raw_code_only", "st_ok", "https://auth.example.com").unwrap(),
        "raw_code_only"
    );

    let mut spnego = http::HeaderMap::new();
    spnego.append(
        http::header::WWW_AUTHENTICATE,
        http::HeaderValue::from_static(r#"Negotiate YII/abc+def==, Bearer scope="mcp:read""#),
    );
    assert_eq!(
        parse_www_authenticate(&spnego).scope.as_deref(),
        Some("mcp:read")
    );
}

#[test]
fn pasted_callback_accepts_padded_opaque_codes() {
    for code in ["Y29kZQ==", "Y29kZTE="] {
        assert_eq!(
            parse_pasted_callback(code, "st_ok", "https://auth.example.com").unwrap(),
            code
        );
    }
    for query in [
        "code=Y29kZQ%3D%3D&state=st_ok",
        "?code=Y29kZQ%3D%3D&state=st_ok",
    ] {
        assert_eq!(
            parse_pasted_callback(query, "st_ok", "https://auth.example.com").unwrap(),
            "Y29kZQ=="
        );
    }
}

async fn read_http_body(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut reader = BufReader::new(socket);
    let mut length = 0;
    loop {
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await.unwrap();
    body
}

#[tokio::test]
async fn login_deadline_includes_metadata_response_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resource = format!("http://{}/mcp", listener.local_addr().unwrap());
    let (headers_sent, received_headers) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for is_metadata in [false, true] {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_http_body(&mut socket).await;
            if is_metadata {
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                headers_sent.send(()).unwrap();
                std::future::pending::<()>().await;
                return;
            }
            socket
                .write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        }
    });
    let login = tokio::spawn(async move {
        super::login(LoginOptions {
            server_name: "slow-metadata",
            server_url: &resource,
            no_browser: true,
            budget: Duration::from_secs(1),
            ..Default::default()
        })
        .await
    });
    timeout(Duration::from_secs(5), received_headers)
        .await
        .unwrap()
        .unwrap();
    let error = timeout(Duration::from_secs(5), login)
        .await
        .expect("login did not enforce its total deadline")
        .unwrap()
        .unwrap_err();
    assert_eq!(error.downcast_ref::<Failure>().unwrap().kind, "timeout");
    server.abort();
}

#[tokio::test]
async fn refresh_deadline_includes_token_response_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_endpoint = format!("http://{}/token", listener.local_addr().unwrap());
    let (headers_sent, received_headers) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_http_body(&mut socket).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        headers_sent.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    let refresh = tokio::spawn(async move {
        let manager = HttpAuthManager::for_server("http://127.0.0.1/mcp", None).unwrap();
        let credential = StoredCredential {
            resource: "http://127.0.0.1/mcp".into(),
            issuer: "http://127.0.0.1".into(),
            token_endpoint,
            revocation_endpoint: None,
            client_id: "client".into(),
            token_endpoint_auth_method: None,
            grant_type: None,
            oauth_policy_digest: None,
            access_token: "access".into(),
            refresh_token: Some("refresh".into()),
            expires_at: Some(0),
            scopes: vec![],
        };
        manager
            .exchange_refresh_token(&crate::platform::test_http_client(), &credential)
            .await
    });
    timeout(Duration::from_secs(5), received_headers)
        .await
        .unwrap()
        .unwrap();
    let error = timeout(Duration::from_secs(20), refresh)
        .await
        .expect("refresh did not enforce its total deadline")
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("timed out"));
    server.abort();
}

#[tokio::test]
async fn singleflight_refresh_rotates_once_and_writes_private_credentials() {
    use std::sync::atomic::AtomicUsize;

    let _env_guard = test_env_lock().lock().await;
    let refresh_hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token_endpoint = format!("http://127.0.0.1:{}/oauth/token", addr.port());
    let hits_srv = refresh_hits.clone();
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits_srv = hits_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("grant_type=refresh_token"));
                assert!(req.contains("client_id=cli-test"));
                assert!(req.contains("resource=http%3A%2F%2F127.0.0.1%3A7777%2Fmcp"));
                tokio::time::sleep(Duration::from_millis(40)).await;
                let n_call = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let body = serde_json::to_string(&json!({
                    "access_token": format!("fresh_tok_{n_call}"),
                    "token_type": "Bearer",
                    "refresh_token": format!("fresh_rt_{n_call}"),
                    "expires_in": 3600,
                    "scope": "mcp:read mcp:write"
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    platform::private_dir(cred_path.parent().unwrap()).unwrap();
    let initial = CredentialsStoreFile {
        version: 1,
        resources: BTreeMap::from([(
            "http://127.0.0.1:7777/mcp".into(),
            StoredCredential {
                resource: "http://127.0.0.1:7777/mcp".into(),
                issuer: format!("http://127.0.0.1:{}", addr.port()),
                token_endpoint,
                revocation_endpoint: None,
                client_id: "cli-test".into(),
                token_endpoint_auth_method: None,
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "expired_tok".into(),
                refresh_token: Some("initial_rt".into()),
                expires_at: Some(now_unix_secs().saturating_add(5)),
                scopes: vec!["mcp:read".into()],
            },
        )]),
    };
    {
        let mut f = platform::new_private_file(&cred_path).unwrap();
        f.write_all(&serde_json::to_vec(&initial).unwrap()).unwrap();
        f.sync_all().unwrap();
    }
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        std::env::set_var("MCPCLI_CREDENTIALS", &cred_path);
    }

    let mgr = HttpAuthManager::for_server("http://127.0.0.1:7777/mcp", None).unwrap();
    let client =
        build_oauth_http_client("http://127.0.0.1:7777/mcp", true, Duration::from_secs(5)).unwrap();
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let mgr = mgr.clone();
        let client = client.clone();
        tasks.push(tokio::spawn(
            async move { mgr.prepare_token(&client).await },
        ));
    }
    for task in tasks {
        let (tok, attempted) = task.await.unwrap();
        assert!(attempted);
        assert_eq!(tok.as_deref(), Some("fresh_tok_1"));
    }
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

    let persisted = read_store_at(&cred_path).unwrap();
    let saved = &persisted.resources["http://127.0.0.1:7777/mcp"];
    assert_eq!(saved.access_token, "fresh_tok_1");
    assert_eq!(saved.refresh_token.as_deref(), Some("fresh_rt_1"));
    assert_eq!(saved.scopes, vec!["mcp:read", "mcp:write"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cred_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        std::env::remove_var("MCPCLI_CREDENTIALS");
    }
    srv.abort();
}

#[tokio::test]
async fn credential_lock_is_stable_across_store_filename_case() {
    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let parent = dir.path().canonicalize().unwrap().join("state");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", parent.join("Credentials.json")) };
    let first = credential_lock("https://example.com/mcp").await.unwrap();
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", parent.join("credentials.json")) };
    let second = credential_lock("https://example.com/mcp");
    tokio::pin!(second);
    assert!(
        timeout(Duration::from_millis(100), &mut second)
            .await
            .is_err()
    );
    drop(first);
    let second = timeout(Duration::from_secs(5), second)
        .await
        .unwrap()
        .unwrap();
    drop(second);
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        match previous {
            Some(value) => std::env::set_var("MCPCLI_CREDENTIALS", value),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn logout_deadline_bounds_locks_and_best_effort_revocation() {
    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &path) };
    let resource = "http://127.0.0.1/mcp";
    let guard = credential_lock(resource).await.unwrap();
    // An empty store makes logout a no-op even while a first login is in progress.
    let empty = timeout(
        Duration::from_secs(1),
        logout("server", resource, None, true, Duration::from_secs(1)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(empty.0["loggedOut"], true);
    assert!(!path.exists());
    drop(guard);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let revocation = format!("http://{}/revoke", listener.local_addr().unwrap());
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: "http://127.0.0.1".into(),
                token_endpoint: "http://127.0.0.1/token".into(),
                revocation_endpoint: Some(revocation),
                client_id: "client".into(),
                token_endpoint_auth_method: None,
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "access".into(),
                refresh_token: Some("refresh".into()),
                expires_at: None,
                scopes: vec![],
            },
        );
        Ok(())
    })
    .await
    .unwrap();
    let guard = credential_lock(resource).await.unwrap();
    let waiting = timeout(
        Duration::from_secs(2),
        logout("server", resource, None, true, Duration::from_millis(100)),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(waiting.downcast_ref::<Failure>().unwrap().code, 5);
    assert!(
        read_store_at(&path)
            .unwrap()
            .resources
            .contains_key(resource)
    );
    drop(guard);

    let (sent, received) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_http_body(&mut socket).await;
        sent.send(()).unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    });
    let logged_out = timeout(
        Duration::from_secs(3),
        logout("server", resource, None, true, Duration::from_secs(1)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(logged_out.0["loggedOut"], true);
    received.await.unwrap();
    assert!(read_store_at(&path).unwrap().resources.is_empty());
    server.abort();
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        match previous {
            Some(value) => std::env::set_var("MCPCLI_CREDENTIALS", value),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn logout_waits_for_refresh_then_removes_the_rotated_credential() {
    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let credential_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &credential_path) };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
    let resource = "http://127.0.0.1/mcp";
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: "http://127.0.0.1".into(),
                token_endpoint: endpoint,
                revocation_endpoint: None,
                client_id: "client".into(),
                token_endpoint_auth_method: None,
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "expired-access".into(),
                refresh_token: Some("refresh".into()),
                expires_at: Some(0),
                scopes: vec![],
            },
        );
        Ok(())
    })
    .await
    .unwrap();
    let (requested, request_received) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_http_body(&mut socket).await;
        requested.send(()).unwrap();
        released.await.unwrap();
        let body =
            r#"{"access_token":"fresh-access","refresh_token":"fresh-refresh","expires_in":3600}"#;
        socket.write_all(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ).as_bytes()).await.unwrap();
    });
    let refresh = tokio::spawn(async move {
        HttpAuthManager::for_server(resource, None)
            .unwrap()
            .prepare_token(&crate::platform::test_http_client())
            .await
    });
    timeout(Duration::from_secs(5), request_received)
        .await
        .unwrap()
        .unwrap();
    let mut logout = tokio::spawn(super::logout(
        "server",
        resource,
        None,
        true,
        Duration::from_secs(5),
    ));
    let finished_early = timeout(Duration::from_millis(100), &mut logout)
        .await
        .is_ok();
    release.send(()).unwrap();
    let refreshed = refresh.await.unwrap();
    if !finished_early {
        logout.await.unwrap().unwrap();
    }
    let saved = read_store_at(&credential_path).unwrap();
    server.await.unwrap();
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        match previous {
            Some(value) => std::env::set_var("MCPCLI_CREDENTIALS", value),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
    assert!(
        !finished_early,
        "logout must serialize with an ongoing refresh"
    );
    assert_eq!(refreshed.0.as_deref(), Some("fresh-access"));
    assert!(
        saved.resources.is_empty(),
        "a completed refresh must not restore logged-out credentials"
    );
}

#[tokio::test]
async fn remote_server_never_contacts_loopback_during_refresh_or_logout() {
    use std::sync::atomic::AtomicUsize;

    let _env_guard = test_env_lock().lock().await;
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let canary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = canary.local_addr().unwrap().port();
    let hits_clone = canary_hits.clone();
    let srv = tokio::spawn(async move {
        while canary.accept().await.is_ok() {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    platform::private_dir(cred_path.parent().unwrap()).unwrap();
    let initial = CredentialsStoreFile {
        version: 1,
        resources: BTreeMap::from([(
            "https://remote.example/mcp".into(),
            StoredCredential {
                resource: "https://remote.example/mcp".into(),
                issuer: "https://auth.remote.example".into(),
                token_endpoint: format!("https://127.0.0.1:{port}/oauth/token"),
                revocation_endpoint: Some(format!("https://127.0.0.1:{port}/oauth/revoke")),
                client_id: "cli-remote".into(),
                token_endpoint_auth_method: None,
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "stale_at".into(),
                refresh_token: Some("stale_rt".into()),
                expires_at: Some(now_unix_secs().saturating_sub(10)),
                scopes: vec!["mcp:read".into()],
            },
        )]),
    };
    {
        let mut f = platform::new_private_file(&cred_path).unwrap();
        f.write_all(&serde_json::to_vec(&initial).unwrap()).unwrap();
        f.sync_all().unwrap();
    }
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        std::env::set_var("MCPCLI_CREDENTIALS", &cred_path);
    }

    let mgr = HttpAuthManager::for_server("https://remote.example/mcp", None).unwrap();
    let fallback = crate::platform::test_http_client();
    assert_eq!(mgr.prepare_token(&fallback).await, (None, false));
    assert_eq!(
        mgr.refresh_after_401(&fallback, Some("stale_at")).await,
        None
    );
    let (logout_json, _) = logout(
        "remote",
        "https://remote.example/mcp",
        None,
        true,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(logout_json["loggedOut"], true);
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        std::env::remove_var("MCPCLI_CREDENTIALS");
    }
    srv.abort();
}

#[tokio::test]
async fn invalid_grant_refresh_clears_refresh_token_and_withholds_expired_access_token() {
    use std::sync::atomic::AtomicUsize;

    let _env_guard = test_env_lock().lock().await;
    let refresh_hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let token_endpoint = format!("http://127.0.0.1:{port}/oauth/token");
    let hits_srv = refresh_hits.clone();
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits_srv = hits_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let body = r#"{"error":"invalid_grant","error_description":"revoked"}"#;
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    platform::private_dir(cred_path.parent().unwrap()).unwrap();
    let resource_url = "http://127.0.0.1:7778/mcp";
    let initial = CredentialsStoreFile {
        version: 1,
        resources: BTreeMap::from([(
            resource_url.into(),
            StoredCredential {
                resource: resource_url.into(),
                issuer: format!("http://127.0.0.1:{port}"),
                token_endpoint: token_endpoint.clone(),
                revocation_endpoint: None,
                client_id: "cli-test".into(),
                token_endpoint_auth_method: None,
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "expired_access_tok".into(),
                refresh_token: Some("revoked_refresh_tok".into()),
                expires_at: Some(now_unix_secs().saturating_sub(15)),
                scopes: vec!["mcp:read".into()],
            },
        )]),
    };
    {
        let mut f = platform::new_private_file(&cred_path).unwrap();
        f.write_all(&serde_json::to_vec(&initial).unwrap()).unwrap();
        f.sync_all().unwrap();
    }
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        std::env::set_var("MCPCLI_CREDENTIALS", &cred_path);
    }

    let servers = BTreeMap::from([(
        "srv".to_owned(),
        ServerConfig::Http {
            url: resource_url.to_owned(),
            headers: BTreeMap::new(),
            description: None,
            enabled: true,
            timeout: None,
            oauth: None,
        },
    )]);
    assert_eq!(
        status(&servers, Some("srv")).unwrap().0["authenticated"],
        true
    );

    let mgr = HttpAuthManager::for_server(resource_url, None).unwrap();
    let client = build_oauth_http_client(resource_url, true, Duration::from_secs(5)).unwrap();
    assert_eq!(mgr.prepare_token(&client).await, (None, true));
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

    let saved = &read_store_at(&cred_path).unwrap().resources[resource_url];
    assert!(saved.refresh_token.is_none());
    assert_eq!(
        status(&servers, Some("srv")).unwrap().0["authenticated"],
        false
    );

    assert_eq!(mgr.prepare_token(&client).await, (None, false));
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

    // Reactive 401 refresh with future expires_at must also flip status to unauthenticated.
    let reactive = CredentialsStoreFile {
        version: 1,
        resources: BTreeMap::from([(
            resource_url.into(),
            StoredCredential {
                resource: resource_url.into(),
                issuer: format!("http://127.0.0.1:{port}"),
                token_endpoint,
                revocation_endpoint: None,
                client_id: "cli-test".into(),
                token_endpoint_auth_method: None,
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "revoked_upstream_tok".into(),
                refresh_token: Some("revoked_refresh_tok_2".into()),
                expires_at: Some(now_unix_secs().saturating_add(3600)),
                scopes: vec!["mcp:read".into()],
            },
        )]),
    };
    {
        std::fs::remove_file(&cred_path).unwrap();
        let mut f = platform::new_private_file(&cred_path).unwrap();
        f.write_all(&serde_json::to_vec(&reactive).unwrap())
            .unwrap();
        f.sync_all().unwrap();
    }
    assert_eq!(
        mgr.refresh_after_401(&client, Some("revoked_upstream_tok"))
            .await,
        None
    );
    assert_eq!(
        status(&servers, Some("srv")).unwrap().0["authenticated"],
        false
    );

    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        std::env::remove_var("MCPCLI_CREDENTIALS");
    }
    srv.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn xdg_state_path_selection_is_consistent_for_reads_and_writes() {
    const CHILD_MARKER: &str = "MCPCLI_TEST_XDG_STATE_CHILD";
    if std::env::var_os(CHILD_MARKER).as_deref() != Some(std::ffi::OsStr::new("1")) {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "auth::tests::xdg_state_path_selection_is_consistent_for_reads_and_writes",
                "--nocapture",
            ])
            .env(CHILD_MARKER, "1")
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "isolated XDG state test failed: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let home_dir = crate::platform::test_tempdir().unwrap();
    let canon_home = home_dir.path().canonicalize().unwrap();

    let prev_creds = std::env::var_os("MCPCLI_CREDENTIALS");
    let prev_rt = std::env::var_os("MCPCLI_RUNTIME_DIR");
    let prev_xdg = std::env::var_os("XDG_STATE_HOME");
    let prev_home = std::env::var_os("HOME");

    // SAFETY: this test runs alone in a child process with its own environment.
    unsafe {
        std::env::remove_var("MCPCLI_CREDENTIALS");
        std::env::remove_var("MCPCLI_RUNTIME_DIR");
        std::env::set_var("XDG_STATE_HOME", "relative/xdg-state");
        std::env::set_var("HOME", &canon_home);
    }

    mutate_store(|store| {
        store.resources.insert(
            "https://example.com/mcp".into(),
            StoredCredential {
                resource: "https://example.com/mcp".into(),
                issuer: "https://auth.example.com".into(),
                token_endpoint: "https://auth.example.com/token".into(),
                revocation_endpoint: None,
                client_id: "cid".into(),
                token_endpoint_auth_method: None,
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "tok".into(),
                refresh_token: None,
                expires_at: Some(now_unix_secs().saturating_add(600)),
                scopes: vec!["mcp:read".into()],
            },
        );
        Ok(())
    })
    .await
    .unwrap();

    let expected = canon_home
        .join(".local")
        .join("state")
        .join("mcpcli")
        .join("credentials.json");
    assert!(expected.is_file());
    assert_eq!(
        resolve_store_location_readonly().unwrap().as_deref(),
        Some(expected.as_path())
    );

    let unusable_state = canon_home.join("state-file");
    std::fs::write(&unusable_state, b"regular file").unwrap();
    let original = std::fs::read(&expected).unwrap();
    // SAFETY: this test runs alone in a child process with its own environment.
    unsafe {
        std::env::set_var("XDG_STATE_HOME", &unusable_state);
    }
    assert!(
        mutate_store(|store| {
            store.resources.clear();
            Ok(())
        })
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(&expected).unwrap(), original);
    assert!(read_store_readonly().unwrap().resources.is_empty());

    // SAFETY: this test runs alone in a child process with its own environment.
    unsafe {
        match prev_creds {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
        match prev_rt {
            Some(v) => std::env::set_var("MCPCLI_RUNTIME_DIR", v),
            None => std::env::remove_var("MCPCLI_RUNTIME_DIR"),
        }
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_STATE_HOME", v),
            None => std::env::remove_var("XDG_STATE_HOME"),
        }
        match prev_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
    }
}

async fn read_http_request(
    socket: &mut tokio::net::TcpStream,
) -> (String, Vec<(String, String)>, Vec<u8>) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut reader = BufReader::new(socket);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).await.unwrap();
    let mut headers = Vec::new();
    let mut length = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap();
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                length = val.parse().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }
    let mut body = vec![0u8; length];
    if length > 0 {
        reader.read_exact(&mut body).await.unwrap();
    }
    (request_line.trim().to_owned(), headers, body)
}

#[tokio::test]
async fn confidential_login_helper_entry() {
    let Ok(metadata_url) = std::env::var("MCPCLI_TEST_AUTH_METADATA_URL") else {
        return;
    };
    let configured = OAuthConfig {
        client_id: Some(" cid-conf ".into()),
        client_secret: Some("sec:ret+1".into()),
        scopes: vec!["mcp:read".into(), "mcp:tools".into()],
        auth_server_metadata_url: Some(metadata_url),
        account: Some("acct1".into()),
        ..OAuthConfig::default()
    };
    let (result, _) = login(LoginOptions {
        server_name: "conf-srv",
        server_url: "http://127.0.0.1:9999/mcp",
        configured_oauth: Some(&configured),
        scopes: &["mcp:tools".into(), "mcp:write".into()],
        callback_path: Some("/oauth/./callback"),
        no_browser: true,
        budget: Duration::from_secs(10),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(result["authenticated"], true);
}

#[tokio::test]
async fn confidential_client_basic_and_post_across_login_refresh_and_logout() {
    use tokio::io::AsyncBufReadExt;
    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    for (auth_method, supported_methods) in [
        ("client_secret_basic", None::<Vec<&str>>),
        ("client_secret_post", Some(vec!["client_secret_post"])),
    ] {
        let _ = std::fs::remove_file(&cred_path);
        let as_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let as_port = as_listener.local_addr().unwrap().port();
        let issuer = format!("http://127.0.0.1:{as_port}/tenant");
        let client_id = " cid-conf ";
        let expected_basic = format!(
            "Basic {}",
            base64_standard(
                format!(
                    "{}:{}",
                    form_urlencode_component(client_id),
                    form_urlencode_component("sec:ret+1")
                )
                .as_bytes()
            )
        );
        let seen_token_auth =
            Arc::new(std::sync::Mutex::new(
                Vec::<(String, Option<String>, String)>::new(),
            ));
        let seen_clone = seen_token_auth.clone();
        let server_issuer = issuer.clone();
        let as_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = as_listener.accept().await {
                let seen_clone = seen_clone.clone();
                let issuer = server_issuer.clone();
                let supported_methods = supported_methods.clone();
                tokio::spawn(async move {
                    let (req_line, headers, body) = read_http_request(&mut sock).await;
                    let auth_hdr = headers
                        .iter()
                        .find(|(k, _)| k == "authorization")
                        .map(|(_, v)| v.clone());
                    let body_str = String::from_utf8_lossy(&body).into_owned();
                    let (status, resp_body) =
                        if req_line.starts_with("GET /tenant/.well-known/openid-configuration ") {
                            let mut metadata = json!({
                                "issuer": issuer,
                                "authorization_endpoint": format!("{issuer}/authorize"),
                                "token_endpoint": format!("{issuer}/token"),
                                "revocation_endpoint": format!("{issuer}/revoke"),
                                "code_challenge_methods_supported": ["S256"]
                            });
                            if let Some(methods) = supported_methods {
                                metadata["token_endpoint_auth_methods_supported"] = json!(methods);
                            }
                            ("200 OK", metadata.to_string())
                        } else if req_line.starts_with("POST /tenant/token") {
                            seen_clone.lock().unwrap().push((
                                "token".into(),
                                auth_hdr,
                                body_str.clone(),
                            ));
                            let tok = if body_str.contains("grant_type=refresh_token") {
                                "refreshed_tok"
                            } else {
                                "initial_tok"
                            };
                            (
                                "200 OK",
                                json!({
                                    "access_token": tok,
                                    "token_type": "Bearer",
                                    "refresh_token": "rt_1",
                                    "expires_in": 10
                                })
                                .to_string(),
                            )
                        } else if req_line.starts_with("POST /tenant/revoke") {
                            seen_clone
                                .lock()
                                .unwrap()
                                .push(("revoke".into(), auth_hdr, body_str));
                            ("200 OK", String::new())
                        } else {
                            ("404 Not Found", String::new())
                        };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let resource = "http://127.0.0.1:9999/mcp";

        let mut login_child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "auth::tests::confidential_login_helper_entry",
                "--nocapture",
            ])
            .env(
                "MCPCLI_TEST_AUTH_METADATA_URL",
                format!("{issuer}/.well-known/openid-configuration"),
            )
            .env("MCPCLI_CREDENTIALS", &cred_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = tokio::io::BufReader::new(login_child.stderr.take().unwrap()).lines();
        let auth_url = timeout(Duration::from_secs(10), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.starts_with("http://") {
                    return reqwest::Url::parse(&line).unwrap();
                }
            }
            panic!("login exited without an authorization URL");
        })
        .await
        .unwrap();
        let query: BTreeMap<_, _> = auth_url.query_pairs().into_owned().collect();
        assert_eq!(query["client_id"], client_id);
        assert_eq!(query["scope"], "mcp:read mcp:tools mcp:write");
        assert!(query["redirect_uri"].ends_with("/oauth/./callback"));
        let mut callback = reqwest::Url::parse(&query["redirect_uri"]).unwrap();
        assert_eq!(callback.path(), "/oauth/callback");
        callback
            .query_pairs_mut()
            .append_pair("code", "authorization_code_1")
            .append_pair("state", &query["state"]);
        let client = build_oauth_http_client(resource, true, Duration::from_secs(5)).unwrap();
        assert_eq!(
            client.get(callback).send().await.unwrap().status(),
            http::StatusCode::OK
        );
        assert!(
            timeout(Duration::from_secs(10), login_child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        let storage_key = credential_storage_key(resource, Some("acct1"));
        let store = read_store_at(&cred_path).unwrap();
        let stored = &store.resources[&storage_key];
        assert_eq!(stored.client_id, client_id);
        assert_eq!(
            stored.token_endpoint_auth_method.as_deref(),
            Some(auth_method)
        );
        assert_eq!(stored.scopes, ["mcp:read", "mcp:tools", "mcp:write"]);

        // Verify client_secret is never on disk.
        let raw_disk = std::fs::read_to_string(&cred_path).unwrap();
        assert!(!raw_disk.contains("sec:ret+1"));

        // Mismatched client_id invalidates the session and withholds client_secret (no request sent).
        let mismatched_oauth = OAuthConfig {
            client_id: Some("other-cid".into()),
            client_secret: Some("other-secret".into()),
            scopes: vec!["mcp:read".into(), "mcp:tools".into()],
            auth_server_metadata_url: Some(format!("{issuer}/.well-known/openid-configuration")),
            account: Some("acct1".into()),
            ..OAuthConfig::default()
        };
        let mgr_mismatch = HttpAuthManager::for_server(resource, Some(&mismatched_oauth)).unwrap();
        assert_eq!(mgr_mismatch.prepare_token(&client).await, (None, false));
        assert_eq!(seen_token_auth.lock().unwrap().len(), 1);

        // Refresh uses runtime client_secret with matching Basic or Post auth.
        let oauth_cfg = OAuthConfig {
            client_id: Some(client_id.into()),
            client_secret: Some("sec:ret+1".into()),
            scopes: vec!["mcp:read".into(), "mcp:tools".into()],
            auth_server_metadata_url: Some(format!("{issuer}/.well-known/openid-configuration")),
            account: Some("acct1".into()),
            ..OAuthConfig::default()
        };
        let mgr = HttpAuthManager::for_server(resource, Some(&oauth_cfg)).unwrap();
        let (fresh, attempted) = mgr.prepare_token(&client).await;
        assert!(attempted);
        assert_eq!(fresh.as_deref(), Some("refreshed_tok"));

        // Logout sends RFC 7009 revocation with matching Basic or Post auth.
        let (out_json, _) = logout(
            "conf-srv",
            resource,
            Some(&oauth_cfg),
            true,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(out_json["loggedOut"], true);
        assert!(read_store_at(&cred_path).unwrap().resources.is_empty());

        let recorded = seen_token_auth.lock().unwrap().clone();
        assert!(recorded.iter().any(
            |(kind, _, body)| kind == "token" && body.contains("grant_type=authorization_code")
        ));
        assert!(recorded.iter().any(
            |(kind, _, body)| kind == "token" && body.contains("grant_type=refresh_token")
        ));
        assert!(recorded.iter().any(|(kind, _, _)| kind == "revoke"));
        for (_, hdr, body) in &recorded {
            if auth_method == "client_secret_basic" {
                assert_eq!(hdr.as_deref(), Some(expected_basic.as_str()));
                assert!(!body.contains("client_secret="));
                assert!(!body.contains("client_id="));
            } else {
                assert!(hdr.is_none());
                assert!(body.contains("client_id=+cid-conf+"));
                assert!(body.contains("client_secret=sec%3Aret%2B1"));
            }
        }

        as_srv.abort();
    }

    // Unsupported token_endpoint_auth_methods_supported fails with mcp_protocol.
    let err =
        select_token_endpoint_auth_method(true, Some(&["private_key_jwt".into()])).unwrap_err();
    assert_eq!(err.downcast_ref::<Failure>().unwrap().kind, "mcp_protocol");

    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn login_conflict_rules_and_explicit_metadata_url_validation() {
    // --client-name conflicts with CLI --client-id or configured oauth.client_id.
    for (cli_cid, cfg_cid) in [(Some("cli-cid"), None), (None, Some("cfg-cid"))] {
        let cfg = cfg_cid.map(|cid| OAuthConfig {
            client_id: Some(cid.into()),
            ..OAuthConfig::default()
        });
        let err = super::login(LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: cfg.as_ref(),
            client_id: cli_cid,
            client_name: Some("my-app"),
            no_browser: true,
            budget: Duration::from_secs(2),
            ..Default::default()
        })
        .await
        .unwrap_err();
        let failure = err.downcast_ref::<Failure>().unwrap();
        assert_eq!(failure.code, 2);
        assert_eq!(failure.kind, "arguments");
    }

    // Non-loopback MCP server rejects loopback/private auth_server_metadata_url.
    for bad_meta in [
        "http://127.0.0.1:8080/.well-known/openid-configuration",
        "https://169.254.169.254/.well-known/openid-configuration",
    ] {
        let cfg = OAuthConfig {
            auth_server_metadata_url: Some(bad_meta.into()),
            ..OAuthConfig::default()
        };
        let err = super::login(LoginOptions {
            server_name: "remote",
            server_url: "https://mcp.example.com/mcp",
            configured_oauth: Some(&cfg),
            client_id: Some("cid"),
            no_browser: true,
            budget: Duration::from_secs(2),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(err.downcast_ref::<Failure>().unwrap().code, 2);
    }

    // Explicit auth_server_metadata_url rejects mismatched issuer from server.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let _ = read_http_request(&mut sock).await;
        let body = json!({
            "issuer": format!("http://127.0.0.1:{port}/other-tenant"),
            "authorization_endpoint": format!("http://127.0.0.1:{port}/authorize"),
            "token_endpoint": format!("http://127.0.0.1:{port}/token"),
            "code_challenge_methods_supported": ["S256"]
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });
    let meta_url = format!("http://127.0.0.1:{port}/tenant/.well-known/openid-configuration");
    let cfg = OAuthConfig {
        auth_server_metadata_url: Some(meta_url),
        ..OAuthConfig::default()
    };
    let err = super::login(LoginOptions {
        server_name: "srv",
        server_url: "http://127.0.0.1:9999/mcp",
        configured_oauth: Some(&cfg),
        client_id: Some("cid"),
        no_browser: true,
        budget: Duration::from_secs(3),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(err.downcast_ref::<Failure>().unwrap().kind, "mcp_protocol");
    srv.abort();
}

#[tokio::test]
async fn multi_account_credentials_locks_and_status_are_isolated() {
    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    let url = "http://127.0.0.1:8123/mcp";
    assert_eq!(credential_storage_key(url, None), url);
    assert_eq!(
        credential_storage_key(url, Some("work")),
        "http://127.0.0.1:8123/mcp#account=work"
    );

    let exp = now_unix_secs().saturating_add(3600);
    mutate_store(|store| {
        for (acct, tok) in [
            (None, "tok_default"),
            (Some("work"), "tok_work"),
            (Some("personal"), "tok_personal"),
        ] {
            store.resources.insert(
                credential_storage_key(url, acct),
                StoredCredential {
                    resource: url.into(),
                    issuer: "http://127.0.0.1:9000".into(),
                    token_endpoint: "http://127.0.0.1:9000/token".into(),
                    revocation_endpoint: None,
                    client_id: "cid".into(),
                    token_endpoint_auth_method: Some("none".into()),
                    grant_type: None,
                    oauth_policy_digest: None,
                    access_token: tok.into(),
                    refresh_token: None,
                    expires_at: Some(exp),
                    scopes: vec!["mcp:read".into()],
                },
            );
        }
        Ok(())
    })
    .await
    .unwrap();

    // Independent token retrieval per account.
    let client = crate::platform::test_http_client();
    let mgr_default = HttpAuthManager::for_server(url, None).unwrap();
    let work_oauth = OAuthConfig {
        account: Some("work".into()),
        ..OAuthConfig::default()
    };
    let personal_oauth = OAuthConfig {
        account: Some("personal".into()),
        ..OAuthConfig::default()
    };
    let mgr_work = HttpAuthManager::for_server(url, Some(&work_oauth)).unwrap();
    let mgr_personal = HttpAuthManager::for_server(url, Some(&personal_oauth)).unwrap();
    assert_eq!(
        mgr_default.prepare_token(&client).await.0.as_deref(),
        Some("tok_default")
    );
    assert_eq!(
        mgr_work.prepare_token(&client).await.0.as_deref(),
        Some("tok_work")
    );
    assert_eq!(
        mgr_personal.prepare_token(&client).await.0.as_deref(),
        Some("tok_personal")
    );

    // Locks are isolated by storage_key.
    let lock_work = credential_lock(&credential_storage_key(url, Some("work")))
        .await
        .unwrap();
    let lock_personal = timeout(
        Duration::from_secs(1),
        credential_lock(&credential_storage_key(url, Some("personal"))),
    )
    .await
    .expect("personal lock should not block on work lock")
    .unwrap();
    drop(lock_personal);
    drop(lock_work);

    // auth::status includes account when present and omits it when absent.
    let servers = BTreeMap::from([
        (
            "default".to_owned(),
            ServerConfig::Http {
                url: url.into(),
                headers: BTreeMap::new(),
                description: None,
                enabled: true,
                timeout: None,
                oauth: None,
            },
        ),
        (
            "work".to_owned(),
            ServerConfig::Http {
                url: url.into(),
                headers: BTreeMap::new(),
                description: None,
                enabled: true,
                timeout: None,
                oauth: Some(work_oauth.clone()),
            },
        ),
    ]);
    let (default_json, default_text) = status(&servers, Some("default")).unwrap();
    assert!(default_json.get("account").is_none());
    assert!(!default_text.contains("account="));
    let (work_json, work_text) = status(&servers, Some("work")).unwrap();
    assert_eq!(work_json["account"], "work");
    assert!(work_text.contains("account=work"));

    // Logging out work leaves personal and default intact.
    logout("work", url, Some(&work_oauth), true, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(mgr_work.prepare_token(&client).await.0, None);
    assert_eq!(
        mgr_personal.prepare_token(&client).await.0.as_deref(),
        Some("tok_personal")
    );
    assert_eq!(
        mgr_default.prepare_token(&client).await.0.as_deref(),
        Some("tok_default")
    );

    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn disabled_server_logout_skips_confidential_remote_revocation() {
    use std::sync::atomic::AtomicUsize;

    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    let rev_hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev_url = format!("http://{}/revoke", listener.local_addr().unwrap());
    let hits_clone = rev_hits.clone();
    let srv = tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    let resource = "http://127.0.0.1:8124/mcp";
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: "http://127.0.0.1:9000".into(),
                token_endpoint: "http://127.0.0.1:9000/token".into(),
                revocation_endpoint: Some(rev_url),
                client_id: "cid".into(),
                token_endpoint_auth_method: Some("client_secret_basic".into()),
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "at".into(),
                refresh_token: Some("rt".into()),
                expires_at: None,
                scopes: vec![],
            },
        );
        Ok(())
    })
    .await
    .unwrap();

    let oauth = OAuthConfig {
        client_id: Some("cid".into()),
        client_secret: Some("${UNEXPANDED_SECRET}".into()),
        ..OAuthConfig::default()
    };
    let (out, _) = logout(
        "disabled-srv",
        resource,
        Some(&oauth),
        false,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(out["loggedOut"], true);
    assert!(read_store_at(&cred_path).unwrap().resources.is_empty());
    assert_eq!(rev_hits.load(Ordering::SeqCst), 0);

    srv.abort();
    // SAFETY: serialized across tests in this module via `test_env_lock`.
    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn custom_dcr_client_name_callback_path_and_client_id_override_clears_secret() {
    // 1. Custom DCR client_name and custom redirect_uri path.
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_url = format!("http://{}/register", reg_listener.local_addr().unwrap());
    let seen_dcr = Arc::new(std::sync::Mutex::new(None::<Value>));
    let seen_dcr_srv = seen_dcr.clone();
    let reg_srv = tokio::spawn(async move {
        let (mut sock, _) = reg_listener.accept().await.unwrap();
        let (_, _, body) = read_http_request(&mut sock).await;
        *seen_dcr_srv.lock().unwrap() = Some(serde_json::from_slice(&body).unwrap());
        let resp_body = r#"{"client_id":"dcr_custom_id"}"#;
        let resp = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
            resp_body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });
    let client = crate::platform::test_http_client();
    let cid = register_public_client(
        &client,
        &reg_url,
        "http://127.0.0.1:8765/custom/cb",
        "My Custom App",
        true,
        Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(cid, "dcr_custom_id");
    let payload = seen_dcr.lock().unwrap().clone().unwrap();
    assert_eq!(payload["client_name"], "My Custom App");
    assert_eq!(
        payload["redirect_uris"],
        json!(["http://127.0.0.1:8765/custom/cb"])
    );
    reg_srv.abort();

    // 2. Custom callback_path rejects /callback with 404 and accepts configured path.
    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_port = cb_listener.local_addr().unwrap().port();
    let cb_task = tokio::spawn(async move {
        accept_loopback_callback(
            &cb_listener,
            "/custom/cb",
            "st_1",
            "http://127.0.0.1:9000",
            Instant::now() + Duration::from_secs(5),
        )
        .await
    });
    let wrong_resp = client
        .get(format!(
            "http://127.0.0.1:{cb_port}/callback?code=c1&state=st_1"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_resp.status(), http::StatusCode::NOT_FOUND);
    let ok_resp = client
        .get(format!(
            "http://127.0.0.1:{cb_port}/custom/cb?code=c_ok&state=st_1"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), http::StatusCode::OK);
    assert_eq!(cb_task.await.unwrap().unwrap(), "c_ok");

    // 3. CLI --client-id overriding configured oauth.client_id clears client_secret:
    //    AS only supports private_key_jwt (which fails if client_secret is still active),
    //    so overriding client_id proceeds past method selection to timeout waiting for callback.
    let as_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let as_port = as_listener.local_addr().unwrap().port();
    let issuer = format!("http://127.0.0.1:{as_port}");
    let meta_url = format!("{issuer}/.well-known/openid-configuration");
    let as_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = as_listener.accept().await {
            let issuer = issuer.clone();
            tokio::spawn(async move {
                let _ = read_http_request(&mut sock).await;
                let body = json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["private_key_jwt"]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    // Same client_id keeps client_secret -> fails with mcp_protocol due to private_key_jwt.
    let same_cfg = OAuthConfig {
        client_id: Some("cfg-cid".into()),
        client_secret: Some("cfg-secret".into()),
        auth_server_metadata_url: Some(meta_url.clone()),
        ..OAuthConfig::default()
    };
    let same_err = super::login(LoginOptions {
        server_name: "srv",
        server_url: "http://127.0.0.1:9999/mcp",
        configured_oauth: Some(&same_cfg),
        client_id: Some(" cfg-cid "),
        no_browser: true,
        budget: Duration::from_millis(500),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(
        same_err.downcast_ref::<Failure>().unwrap().kind,
        "mcp_protocol"
    );

    // Different CLI client_id clears client_secret -> passes method selection and times out waiting for callback.
    let diff_cfg = OAuthConfig {
        client_id: Some(" override-cid ".into()),
        client_secret: Some("cfg-secret".into()),
        auth_server_metadata_url: Some(meta_url),
        ..OAuthConfig::default()
    };
    let diff_err = super::login(LoginOptions {
        server_name: "srv",
        server_url: "http://127.0.0.1:9999/mcp",
        configured_oauth: Some(&diff_cfg),
        client_id: Some("override-cid"),
        no_browser: true,
        budget: Duration::from_millis(300),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(diff_err.downcast_ref::<Failure>().unwrap().kind, "timeout");
    as_srv.abort();
}

#[tokio::test]
async fn cimd_login_conflicts_overrides_and_as_support_gate() {
    use crate::config::OAuthGrantType;
    use std::sync::atomic::AtomicUsize;

    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    // 1. Raw CIMD path checks reject root-only and dot segments at login time.
    for bad in [
        "https://client.example.com",
        "https://client.example.com/",
        "https://client.example.com/a/../b.json",
        "https://client.example.com/./b.json",
    ] {
        let err = super::login(LoginOptions {
            server_name: "remote",
            server_url: "https://mcp.example.com/mcp",
            client_metadata_url: Some(bad),
            no_browser: true,
            budget: Duration::from_secs(2),
            ..Default::default()
        })
        .await
        .unwrap_err();
        let f = err.downcast_ref::<Failure>().unwrap();
        assert_eq!(f.code, 2, "bad={bad}");
        assert_eq!(f.kind, "arguments", "bad={bad}");
    }

    // 2. --client-name conflicts with configured oauth.client_metadata_url; CLI --client-id and
    //    --client-metadata-url are mutually exclusive.
    let cimd_cfg = OAuthConfig {
        client_metadata_url: Some("http://127.0.0.1:9001/client.json".into()),
        ..OAuthConfig::default()
    };
    let name_conflict = super::login(LoginOptions {
        server_name: "srv",
        server_url: "http://127.0.0.1:9000/mcp",
        configured_oauth: Some(&cimd_cfg),
        client_name: Some("my-app"),
        no_browser: true,
        budget: Duration::from_secs(2),
        ..Default::default()
    })
    .await
    .unwrap_err();
    let f = name_conflict.downcast_ref::<Failure>().unwrap();
    assert_eq!(f.code, 2);
    assert_eq!(f.kind, "arguments");

    let cli_conflict = super::login(LoginOptions {
        server_name: "srv",
        server_url: "http://127.0.0.1:9000/mcp",
        client_id: Some("cid"),
        client_metadata_url: Some("http://127.0.0.1:9001/client.json"),
        no_browser: true,
        budget: Duration::from_secs(2),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(cli_conflict.downcast_ref::<Failure>().unwrap().code, 2);
    assert_eq!(
        cli_conflict.downcast_ref::<Failure>().unwrap().kind,
        "arguments"
    );

    for bad_cid in ["", "   ", "bad\0cid"] {
        let err = super::login(LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            client_id: Some(bad_cid),
            no_browser: true,
            budget: Duration::from_secs(2),
            ..Default::default()
        })
        .await
        .unwrap_err();
        let f = err.downcast_ref::<Failure>().unwrap();
        assert_eq!(f.code, 2, "bad_cid={bad_cid:?}");
        assert_eq!(f.kind, "arguments", "bad_cid={bad_cid:?}");
    }
    let empty_cid_cimd = super::login(LoginOptions {
        server_name: "srv",
        server_url: "https://mcp.example.com/mcp",
        client_id: Some(""),
        client_metadata_url: Some("https://client.example.com/oauth/client.json"),
        no_browser: true,
        budget: Duration::from_secs(2),
        ..Default::default()
    })
    .await
    .unwrap_err();
    let f = empty_cid_cimd.downcast_ref::<Failure>().unwrap();
    assert_eq!(f.code, 2);
    assert_eq!(f.kind, "arguments");

    // 3. AS without client_id_metadata_document_supported fails closed with exit 4 (mcp_protocol).
    let nosup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nosup_port = nosup_listener.local_addr().unwrap().port();
    let nosup_issuer = format!("http://127.0.0.1:{nosup_port}");
    let nosup_meta = format!("{nosup_issuer}/.well-known/oauth-authorization-server");
    let nosup_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = nosup_listener.accept().await {
            let _ = read_http_request(&mut sock).await;
            let body = json!({
                "issuer": nosup_issuer,
                "authorization_endpoint": format!("{nosup_issuer}/authorize"),
                "token_endpoint": format!("{nosup_issuer}/token"),
                "registration_endpoint": format!("{nosup_issuer}/register"),
                "code_challenge_methods_supported": ["S256"],
                "client_id_metadata_document_supported": false
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let nosup_cfg = OAuthConfig {
        client_id: Some("old-cid".into()),
        client_secret: Some("old-secret".into()),
        auth_server_metadata_url: Some(nosup_meta),
        ..OAuthConfig::default()
    };
    let err = super::login(LoginOptions {
        server_name: "srv",
        server_url: "http://127.0.0.1:9999/mcp",
        configured_oauth: Some(&nosup_cfg),
        client_metadata_url: Some("http://127.0.0.1:9001/oauth/client.json"),
        no_browser: true,
        budget: Duration::from_secs(3),
        ..Default::default()
    })
    .await
    .unwrap_err();
    let f = err.downcast_ref::<Failure>().unwrap();
    assert_eq!(f.code, 4);
    assert_eq!(f.kind, "mcp_protocol");
    nosup_srv.abort();

    // 4. AS supporting CIMD + private_key_jwt only: CLI --client-metadata-url clears configured
    //    oauth.client_secret, skips DCR, uses client_metadata_url as client_id with auth_method=none.
    let dcr_called = Arc::new(AtomicUsize::new(0));
    let dcr_flag = Arc::clone(&dcr_called);
    let sup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sup_port = sup_listener.local_addr().unwrap().port();
    let sup_issuer = format!("http://127.0.0.1:{sup_port}");
    let sup_meta = format!("{sup_issuer}/.well-known/oauth-authorization-server");
    let sup_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = sup_listener.accept().await {
            let issuer = sup_issuer.clone();
            let dcr_flag = Arc::clone(&dcr_flag);
            tokio::spawn(async move {
                let (first_line, _, _) = read_http_request(&mut sock).await;
                if first_line.starts_with("POST /register ") {
                    dcr_flag.fetch_add(1, Ordering::SeqCst);
                }
                let body = json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "registration_endpoint": format!("{issuer}/register"),
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                    "client_id_metadata_document_supported": true
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    let sup_old_cfg = OAuthConfig {
        client_id: Some("old-cid".into()),
        client_secret: Some("old-secret".into()),
        auth_server_metadata_url: Some(sup_meta.clone()),
        ..OAuthConfig::default()
    };
    let err = super::login(LoginOptions {
        server_name: "srv",
        server_url: "http://127.0.0.1:9999/mcp",
        configured_oauth: Some(&sup_old_cfg),
        grant_type: Some(OAuthGrantType::AuthorizationCode),
        client_metadata_url: Some("http://127.0.0.1:9001/oauth/client.json"),
        no_browser: true,
        budget: Duration::from_millis(350),
        ..Default::default()
    })
    .await
    .unwrap_err();
    // Passed method selection (secret cleared) and CIMD check, timed out waiting for browser callback.
    assert_eq!(err.downcast_ref::<Failure>().unwrap().kind, "timeout");
    assert_eq!(dcr_called.load(Ordering::SeqCst), 0);

    // 5. CLI --client-id overrides configured oauth.client_metadata_url without failing CIMD.
    let sup_cimd_cfg = OAuthConfig {
        client_metadata_url: Some("http://127.0.0.1:9001/oauth/client.json".into()),
        auth_server_metadata_url: Some(sup_meta),
        ..OAuthConfig::default()
    };
    let err_override = super::login(LoginOptions {
        server_name: "srv",
        server_url: "http://127.0.0.1:9999/mcp",
        configured_oauth: Some(&sup_cimd_cfg),
        client_id: Some("explicit-cid"),
        no_browser: true,
        budget: Duration::from_millis(350),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(
        err_override.downcast_ref::<Failure>().unwrap().kind,
        "timeout"
    );
    assert_eq!(dcr_called.load(Ordering::SeqCst), 0);
    sup_srv.abort();

    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn client_credentials_login_validation_discovery_direct_and_secret_safety() {
    use crate::config::OAuthGrantType;

    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    // 1. authorization_code rejects --token-endpoint and --client-secret-stdin.
    for opts in [
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            token_endpoint: Some("http://127.0.0.1:9001/token"),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            cli_client_secret: Some("stdin-secret"),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
    ] {
        let err = super::login(opts).await.unwrap_err();
        let f = err.downcast_ref::<Failure>().unwrap();
        assert_eq!(f.code, 2);
        assert_eq!(f.kind, "arguments");
    }

    // 2. client_credentials rejects interactive/CIMD flags and mismatched client_id without stdin secret.
    let sec_only_cfg = OAuthConfig {
        client_secret: Some("sec".into()),
        ..OAuthConfig::default()
    };
    let cfg_cid_sec = OAuthConfig {
        client_id: Some("cfg-cid".into()),
        client_secret: Some("cfg-secret".into()),
        ..OAuthConfig::default()
    };
    for opts in [
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&sec_only_cfg),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("cid"),
            no_browser: true,
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&sec_only_cfg),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("cid"),
            callback_port: Some(8080),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&sec_only_cfg),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("cid"),
            callback_path: Some("/cb"),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&sec_only_cfg),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("cid"),
            client_name: Some("app"),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&sec_only_cfg),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("cid"),
            client_metadata_url: Some("http://127.0.0.1:9001/c.json"),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&cfg_cid_sec),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("other-cid"),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&cfg_cid_sec),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some(""),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&cfg_cid_sec),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("   "),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
        LoginOptions {
            server_name: "srv",
            server_url: "http://127.0.0.1:9000/mcp",
            configured_oauth: Some(&cfg_cid_sec),
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("bad\0cid"),
            budget: Duration::from_secs(2),
            ..Default::default()
        },
    ] {
        let err = super::login(opts).await.unwrap_err();
        let f = err.downcast_ref::<Failure>().unwrap();
        assert_eq!(f.code, 2);
        assert_eq!(f.kind, "arguments");
    }

    // 3. M2M-only AS (no authorization_endpoint, no PKCE, client_secret_post): succeeds for
    //    client_credentials and fails for authorization_code.
    let captured_body = Arc::new(tokio::sync::Mutex::new(String::new()));
    let captured_body_srv = Arc::clone(&captured_body);
    let as_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let as_port = as_listener.local_addr().unwrap().port();
    let as_issuer = format!("http://127.0.0.1:{as_port}");
    let as_meta_url = format!("{as_issuer}/.well-known/oauth-authorization-server");
    let as_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = as_listener.accept().await {
            let issuer = as_issuer.clone();
            let cap = Arc::clone(&captured_body_srv);
            tokio::spawn(async move {
                let (first_line, _, body_bytes) = read_http_request(&mut sock).await;
                let (status, body) = if first_line.starts_with("GET /.well-known/") {
                    (
                        "200 OK",
                        json!({
                            "issuer": issuer,
                            "token_endpoint": format!("{issuer}/oauth/token"),
                            "token_endpoint_auth_methods_supported": ["client_secret_post"]
                        })
                        .to_string(),
                    )
                } else if first_line.starts_with("POST /oauth/token ") {
                    *cap.lock().await = String::from_utf8_lossy(&body_bytes).into_owned();
                    (
                        "200 OK",
                        json!({
                            "access_token": "m2m_tok_1",
                            "token_type": "Bearer",
                            "expires_in": 3600
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // AuthorizationCode must reject M2M-only AS (no PKCE / authorization_endpoint).
    let ac_meta_cfg = OAuthConfig {
        auth_server_metadata_url: Some(as_meta_url.clone()),
        ..OAuthConfig::default()
    };
    let ac_err = super::login(LoginOptions {
        server_name: "m2m",
        server_url: "http://127.0.0.1:9100/mcp",
        configured_oauth: Some(&ac_meta_cfg),
        client_id: Some("svc-id"),
        no_browser: true,
        budget: Duration::from_secs(3),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(
        ac_err.downcast_ref::<Failure>().unwrap().kind,
        "mcp_protocol"
    );

    // ClientCredentials succeeds via discovery + client_secret_post + scope dedup.
    let cli_scopes = vec!["mcp:write".to_owned(), "mcp:read".to_owned()];
    let m2m_cfg = OAuthConfig {
        grant_type: Some(OAuthGrantType::ClientCredentials),
        client_id: Some("svc-id".into()),
        client_secret: Some("SUPER_SECRET_NEVER_PERSIST".into()),
        scopes: vec!["mcp:read".into()],
        auth_server_metadata_url: Some(as_meta_url),
        ..OAuthConfig::default()
    };
    let (summary, _) = super::login(LoginOptions {
        server_name: "m2m",
        server_url: "http://127.0.0.1:9100/mcp",
        configured_oauth: Some(&m2m_cfg),
        scopes: &cli_scopes,
        budget: Duration::from_secs(5),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(summary["authenticated"], json!(true));
    let sent = captured_body.lock().await.clone();
    assert!(sent.contains("grant_type=client_credentials"), "{sent}");
    assert!(sent.contains("client_id=svc-id"), "{sent}");
    assert!(
        sent.contains("client_secret=SUPER_SECRET_NEVER_PERSIST"),
        "{sent}"
    );
    assert!(
        sent.contains("resource=http%3A%2F%2F127.0.0.1%3A9100%2Fmcp"),
        "{sent}"
    );
    assert!(sent.contains("scope=mcp%3Aread+mcp%3Awrite"), "{sent}");

    // Verify client_secret is NEVER written to credentials.json and grant_type is persisted.
    let raw_disk = std::fs::read_to_string(&cred_path).unwrap();
    assert!(!raw_disk.contains("SUPER_SECRET_NEVER_PERSIST"));
    let store = read_store_at(&cred_path).unwrap();
    let stored = store.resources.get("http://127.0.0.1:9100/mcp").unwrap();
    assert_eq!(stored.grant_type.as_deref(), Some("client_credentials"));
    assert_eq!(
        stored.token_endpoint_auth_method.as_deref(),
        Some("client_secret_post")
    );
    assert_eq!(stored.scopes, vec!["mcp:read", "mcp:write"]);
    as_srv.abort();

    // 4. Direct --token-endpoint overrides configured auth_server_metadata_url, skips discovery,
    //    uses client_secret_basic, and writes canonical origin into StoredCredential.issuer.
    let direct_auth_header = Arc::new(tokio::sync::Mutex::new(String::new()));
    let direct_auth_srv = Arc::clone(&direct_auth_header);
    let te_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let te_port = te_listener.local_addr().unwrap().port();
    let direct_te = format!("http://127.0.0.1:{te_port}/custom/token");
    let te_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = te_listener.accept().await {
            let (_, headers, _) = read_http_request(&mut sock).await;
            for (k, v) in headers {
                if k.eq_ignore_ascii_case("authorization") {
                    *direct_auth_srv.lock().await = format!("{k}: {v}");
                }
            }
            let body = json!({
                "access_token": "direct_m2m_tok",
                "token_type": "Bearer",
                "expires_in": 600
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let unreachable_meta_cfg = OAuthConfig {
        auth_server_metadata_url: Some(
            "http://127.0.0.1:1/unreachable/.well-known/openid-configuration".into(),
        ),
        ..OAuthConfig::default()
    };
    let (summary2, _) = super::login(LoginOptions {
        server_name: "direct",
        server_url: "http://127.0.0.1:9101/mcp",
        configured_oauth: Some(&unreachable_meta_cfg),
        grant_type: Some(OAuthGrantType::ClientCredentials),
        client_id: Some("stdin-cid"),
        cli_client_secret: Some("STDIN_SECRET_NEVER_PERSIST"),
        token_endpoint: Some(&direct_te),
        budget: Duration::from_secs(5),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        summary2["issuer"],
        json!(format!("http://127.0.0.1:{te_port}"))
    );
    assert!(
        direct_auth_header
            .lock()
            .await
            .to_ascii_lowercase()
            .starts_with("authorization: basic ")
    );
    let raw_disk2 = std::fs::read_to_string(&cred_path).unwrap();
    assert!(!raw_disk2.contains("STDIN_SECRET_NEVER_PERSIST"));
    let store2 = read_store_at(&cred_path).unwrap();
    let stored2 = store2.resources.get("http://127.0.0.1:9101/mcp").unwrap();
    assert_eq!(stored2.issuer, format!("http://127.0.0.1:{te_port}"));
    assert_eq!(stored2.token_endpoint, direct_te);
    assert_eq!(
        stored2.token_endpoint_auth_method.as_deref(),
        Some("client_secret_basic")
    );
    assert_eq!(stored2.grant_type.as_deref(), Some("client_credentials"));
    te_srv.abort();

    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn client_credentials_renews_granted_scopes_after_downscoping_or_cli_extension() {
    use crate::config::OAuthGrantType;

    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    let resource = "http://127.0.0.1:9200/mcp";
    let client = crate::platform::test_http_client();
    for (configured, cli, granted) in [
        (vec!["mcp:read", "mcp:write"], vec![], "mcp:read"),
        (vec!["mcp:read"], vec!["mcp:write"], "mcp:read mcp:write"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let token_server = tokio::spawn(async move {
            for (index, expected_scope) in ["mcp:read mcp:write", granted, granted]
                .into_iter()
                .enumerate()
            {
                let (mut socket, _) = listener.accept().await.unwrap();
                let (request_line, _, bytes) = read_http_request(&mut socket).await;
                assert_eq!(request_line, "POST /token HTTP/1.1");
                let body = String::from_utf8(bytes).unwrap();
                let form = reqwest::Url::parse(&format!("http://localhost/?{body}")).unwrap();
                let params: BTreeMap<_, _> = form.query_pairs().into_owned().collect();
                assert_eq!(params["grant_type"], "client_credentials");
                assert_eq!(params["scope"], expected_scope);
                assert_eq!(params["resource"], resource);
                let body = json!({
                    "access_token": format!("scoped_token_{}", index + 1),
                    "token_type": "Bearer",
                    "expires_in": 10,
                    "scope": granted
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let oauth = OAuthConfig {
            grant_type: Some(OAuthGrantType::ClientCredentials),
            client_id: Some("scope-client".into()),
            client_secret: Some("scope-secret".into()),
            token_endpoint: Some(endpoint),
            scopes: configured.into_iter().map(str::to_owned).collect(),
            ..OAuthConfig::default()
        };
        let cli_scopes: Vec<String> = cli.into_iter().map(str::to_owned).collect();
        let (summary, _) = login(LoginOptions {
            server_name: "scoped",
            server_url: resource,
            configured_oauth: Some(&oauth),
            scopes: &cli_scopes,
            budget: Duration::from_secs(5),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(summary["authenticated"], true);
        let granted_scopes: Vec<_> = granted.split_whitespace().collect();
        let stored = read_store_at(&cred_path).unwrap().resources[resource].clone();
        assert_eq!(stored.scopes, granted_scopes);
        assert!(stored.oauth_policy_digest.is_some());

        let manager = HttpAuthManager::for_server(resource, Some(&oauth)).unwrap();
        assert_eq!(
            manager.prepare_token(&client).await,
            (Some("scoped_token_2".into()), true)
        );
        mutate_store(|store| {
            store.resources.get_mut(resource).unwrap().expires_at = Some(0);
            Ok(())
        })
        .await
        .unwrap();
        let servers = BTreeMap::from([(
            "scoped".into(),
            ServerConfig::Http {
                url: resource.into(),
                headers: BTreeMap::new(),
                description: None,
                enabled: true,
                timeout: None,
                oauth: Some(oauth.clone()),
            },
        )]);
        let (entry, _) = status(&servers, Some("scoped")).unwrap();
        assert_eq!(entry["authenticated"], true);
        assert_eq!(entry["scopes"], json!(granted_scopes));
        assert_eq!(
            manager
                .refresh_after_401(&client, Some("scoped_token_2"))
                .await,
            Some("scoped_token_3".into())
        );
        token_server.await.unwrap();
        let renewed = read_store_at(&cred_path).unwrap().resources[resource].clone();
        assert_eq!(renewed.scopes, granted_scopes);
        assert!(renewed.refresh_token.is_none());

        // A v1 credential without a policy digest still requires matching configured scopes.
        mutate_store(|store| {
            let credential = store.resources.get_mut(resource).unwrap();
            credential.oauth_policy_digest = None;
            credential.expires_at = Some(0);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            status(&servers, Some("scoped")).unwrap().0["authenticated"],
            false
        );
        assert_eq!(manager.prepare_token(&client).await, (None, false));
    }
    unsafe {
        match previous {
            Some(value) => std::env::set_var("MCPCLI_CREDENTIALS", value),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn client_credentials_auto_renewal_invalid_client_race_and_status() {
    use std::sync::atomic::AtomicUsize;

    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    let resource_url = "http://127.0.0.1:9200/mcp";
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&calls);
    let last_body = Arc::new(tokio::sync::Mutex::new(String::new()));
    let last_body_srv = Arc::clone(&last_body);
    let mode = Arc::new(tokio::sync::Mutex::new("ok".to_owned()));
    let mode_srv = Arc::clone(&mode);

    let te_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let te_port = te_listener.local_addr().unwrap().port();
    let te_url = format!("http://127.0.0.1:{te_port}/token");
    let te_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = te_listener.accept().await {
            let calls_srv = Arc::clone(&calls_srv);
            let last_body_srv = Arc::clone(&last_body_srv);
            let mode_srv = Arc::clone(&mode_srv);
            tokio::spawn(async move {
                let (_, _, body_bytes) = read_http_request(&mut sock).await;
                let n = calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                *last_body_srv.lock().await = String::from_utf8_lossy(&body_bytes).into_owned();
                let cur_mode = mode_srv.lock().await.clone();
                let (status, body) = match cur_mode.as_str() {
                    "ok" => (
                        "200 OK",
                        json!({
                            "access_token": format!("renewed_m2m_{n}"),
                            "token_type": "Bearer",
                            "expires_in": 3600
                        })
                        .to_string(),
                    ),
                    "invalid_client" => (
                        "401 Unauthorized",
                        json!({"error": "invalid_client"}).to_string(),
                    ),
                    _ => ("500 Internal Server Error", "{}".to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Seed an expiring client_credentials entry (no refresh_token, expires in 5s <= 30s window).
    let soon = now_unix_secs().saturating_add(5);
    mutate_store(|store| {
        store.resources.insert(
            resource_url.into(),
            StoredCredential {
                resource: resource_url.into(),
                issuer: format!("http://127.0.0.1:{te_port}"),
                token_endpoint: te_url.clone(),
                revocation_endpoint: None,
                client_id: "m2m-cid".into(),
                token_endpoint_auth_method: Some("client_secret_basic".into()),
                grant_type: Some("client_credentials".into()),
                oauth_policy_digest: None,
                access_token: "initial_m2m".into(),
                refresh_token: None,
                expires_at: Some(soon),
                scopes: vec!["mcp:tools".into()],
            },
        );
        Ok(())
    })
    .await
    .unwrap();

    let client = crate::platform::test_http_client();

    // 1. Mismatched client_id MUST NOT renew or send secret.
    let wrong_cid_oauth = OAuthConfig {
        client_id: Some("other-cid".into()),
        client_secret: Some("other-secret".into()),
        ..OAuthConfig::default()
    };
    let wrong_mgr = HttpAuthManager::for_server(resource_url, Some(&wrong_cid_oauth)).unwrap();
    let (tok_wrong, _) = wrong_mgr.prepare_token(&client).await;
    assert_eq!(tok_wrong.as_deref(), Some("initial_m2m"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(
        wrong_mgr
            .refresh_after_401(&client, Some("initial_m2m"))
            .await
            .is_none()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Missing runtime client_secret (e.g. stdin-only login) MUST NOT renew.
    let no_sec_oauth = OAuthConfig {
        client_id: Some("m2m-cid".into()),
        ..OAuthConfig::default()
    };
    let no_sec_mgr = HttpAuthManager::for_server(resource_url, Some(&no_sec_oauth)).unwrap();
    assert!(
        no_sec_mgr
            .refresh_after_401(&client, Some("initial_m2m"))
            .await
            .is_none()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 3. Matching client_id + client_secret proactively renews in prepare_token, preserving scopes & grant_type.
    let matching_oauth = OAuthConfig {
        client_id: Some("m2m-cid".into()),
        client_secret: Some("m2m-secret".into()),
        ..OAuthConfig::default()
    };
    let mgr = HttpAuthManager::for_server(resource_url, Some(&matching_oauth)).unwrap();
    let (fresh, locked) = mgr.prepare_token(&client).await;
    assert!(locked);
    assert_eq!(fresh.as_deref(), Some("renewed_m2m_1"));
    assert!(last_body.lock().await.contains("scope=mcp%3Atools"));
    let persisted = read_store_at(&cred_path).unwrap().resources[resource_url].clone();
    assert_eq!(persisted.grant_type.as_deref(), Some("client_credentials"));
    assert_eq!(persisted.scopes, vec!["mcp:tools"]);

    // 4. refresh_after_401 re-issues token for matching client_credentials.
    let fresh_401 = mgr.refresh_after_401(&client, Some("renewed_m2m_1")).await;
    assert_eq!(fresh_401.as_deref(), Some("renewed_m2m_2"));

    // 5. invalid_client marks expires_at = Some(0) only when access_token and client_id match.
    *mode.lock().await = "invalid_client".to_owned();
    // 5a. Proactive renewal within the 30s window on invalid_client must immediately return (None, true)
    //     without falling back to the cached access_token, and persist expires_at = Some(0).
    let within_window = now_unix_secs().saturating_add(20);
    mutate_store(|store| {
        let e = store.resources.get_mut(resource_url).unwrap();
        e.expires_at = Some(within_window);
        Ok(())
    })
    .await
    .unwrap();
    let (tok_after_inv, locked_inv) = mgr.prepare_token(&client).await;
    assert!(locked_inv);
    assert!(tok_after_inv.is_none());
    let after_proactive_inv = read_store_at(&cred_path).unwrap().resources[resource_url].clone();
    assert_eq!(after_proactive_inv.expires_at, Some(0));

    // 5b. refresh_after_401 on invalid_client also marks expires_at = Some(0).
    mutate_store(|store| {
        let e = store.resources.get_mut(resource_url).unwrap();
        e.expires_at = Some(now_unix_secs().saturating_add(3600));
        Ok(())
    })
    .await
    .unwrap();
    assert!(
        mgr.refresh_after_401(&client, Some("renewed_m2m_2"))
            .await
            .is_none()
    );
    let after_inv = read_store_at(&cred_path).unwrap().resources[resource_url].clone();
    assert_eq!(after_inv.expires_at, Some(0));

    // Race check: if entry.access_token changed on disk, invalid_client must not clobber newer entry.
    let newer_exp = now_unix_secs().saturating_add(7200);
    mutate_store(|store| {
        let e = store.resources.get_mut(resource_url).unwrap();
        e.access_token = "newer_login_tok".into();
        e.expires_at = Some(newer_exp);
        Ok(())
    })
    .await
    .unwrap();
    let stale_cred = StoredCredential {
        access_token: "stale_tok".into(),
        ..after_inv.clone()
    };
    assert!(
        mgr.exchange_client_credentials_token(&client, &stale_cred)
            .await
            .is_err()
    );
    let after_race = read_store_at(&cred_path).unwrap().resources[resource_url].clone();
    assert_eq!(after_race.access_token, "newer_login_tok");
    assert_eq!(after_race.expires_at, Some(newer_exp));

    // 6. auth status checks enabled + client_id + client_secret for expired M2M credentials and outputs grantType.
    mutate_store(|store| {
        store.resources.get_mut(resource_url).unwrap().expires_at = Some(1);
        Ok(())
    })
    .await
    .unwrap();
    let mut servers = BTreeMap::new();
    servers.insert(
        "enabled_match".into(),
        ServerConfig::Http {
            url: resource_url.into(),
            headers: BTreeMap::new(),
            description: None,
            enabled: true,
            timeout: None,
            oauth: Some(matching_oauth.clone()),
        },
    );
    servers.insert(
        "disabled_match".into(),
        ServerConfig::Http {
            url: resource_url.into(),
            headers: BTreeMap::new(),
            description: None,
            enabled: false,
            timeout: None,
            oauth: Some(matching_oauth),
        },
    );
    servers.insert(
        "enabled_mismatch".into(),
        ServerConfig::Http {
            url: resource_url.into(),
            headers: BTreeMap::new(),
            description: None,
            enabled: true,
            timeout: None,
            oauth: Some(wrong_cid_oauth),
        },
    );
    servers.insert(
        "enabled_no_secret".into(),
        ServerConfig::Http {
            url: resource_url.into(),
            headers: BTreeMap::new(),
            description: None,
            enabled: true,
            timeout: None,
            oauth: Some(no_sec_oauth),
        },
    );

    let (st_ok, _) = status(&servers, Some("enabled_match")).unwrap();
    assert_eq!(st_ok["authenticated"], json!(true));
    assert_eq!(st_ok["grantType"], json!("client_credentials"));

    for name in ["disabled_match", "enabled_mismatch", "enabled_no_secret"] {
        let (st, _) = status(&servers, Some(name)).unwrap();
        assert_eq!(st["authenticated"], json!(false), "{name}");
        assert_eq!(st["grantType"], json!("client_credentials"), "{name}");
    }

    te_srv.abort();
    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn f01_policy_binding_prevents_cross_endpoint_secret_leak_and_isolates_grant_types() {
    use crate::config::OAuthGrantType;
    use std::sync::atomic::AtomicUsize;

    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    let canary_hits = Arc::new(AtomicUsize::new(0));
    let canary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let canary_port = canary_listener.local_addr().unwrap().port();
    let canary_te = format!("http://127.0.0.1:{canary_port}/token");
    let canary_rev = format!("http://127.0.0.1:{canary_port}/revoke");
    let hits_srv = Arc::clone(&canary_hits);
    let canary_srv = tokio::spawn(async move {
        while canary_listener.accept().await.is_ok() {
            hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    let resource = "http://127.0.0.1:9300/mcp";
    let client = crate::platform::test_http_client();

    // 1. Mismatched oauth.token_endpoint rejects stored M2M & confidential RefreshToken
    //    and skips remote revocation on logout without ever sending client_secret.
    let cfg_te_oauth = OAuthConfig {
        grant_type: Some(OAuthGrantType::ClientCredentials),
        client_id: Some("shared-cid".into()),
        client_secret: Some("TOP_SECRET".into()),
        token_endpoint: Some("http://127.0.0.1:9301/good-token".into()),
        ..OAuthConfig::default()
    };
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: format!("http://127.0.0.1:{canary_port}"),
                token_endpoint: canary_te.clone(),
                revocation_endpoint: Some(canary_rev.clone()),
                client_id: "shared-cid".into(),
                token_endpoint_auth_method: Some("client_secret_basic".into()),
                grant_type: Some("client_credentials".into()),
                oauth_policy_digest: None,
                access_token: "unexpired_m2m".into(),
                refresh_token: None,
                expires_at: Some(now_unix_secs().saturating_add(3600)),
                scopes: vec!["mcp:read".into()],
            },
        );
        Ok(())
    })
    .await
    .unwrap();
    let mgr_te = HttpAuthManager::for_server(resource, Some(&cfg_te_oauth)).unwrap();
    assert_eq!(mgr_te.prepare_token(&client).await, (None, false));
    assert_eq!(
        mgr_te
            .refresh_after_401(&client, Some("unexpired_m2m"))
            .await,
        None
    );
    let te_servers = BTreeMap::from([(
        "s".into(),
        ServerConfig::Http {
            url: resource.into(),
            headers: BTreeMap::new(),
            description: None,
            enabled: true,
            timeout: None,
            oauth: Some(cfg_te_oauth.clone()),
        },
    )]);
    assert_eq!(
        status(&te_servers, Some("s")).unwrap().0["authenticated"],
        false
    );
    logout(
        "s",
        resource,
        Some(&cfg_te_oauth),
        true,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(read_store_at(&cred_path).unwrap().resources.is_empty());
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 2. Mismatched oauth.auth_server_metadata_url vs cred.issuer blocks confidential RefreshToken
    //    and skips remote revocation on logout.
    let cfg_meta_oauth = OAuthConfig {
        client_id: Some("shared-cid".into()),
        client_secret: Some("TOP_SECRET".into()),
        auth_server_metadata_url: Some(
            "http://127.0.0.1:9302/good-tenant/.well-known/openid-configuration".into(),
        ),
        ..OAuthConfig::default()
    };
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: format!("http://127.0.0.1:{canary_port}/rogue-tenant"),
                token_endpoint: canary_te.clone(),
                revocation_endpoint: Some(canary_rev.clone()),
                client_id: "shared-cid".into(),
                token_endpoint_auth_method: Some("client_secret_post".into()),
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "soon_expiring_ac".into(),
                refresh_token: Some("rt_bait".into()),
                expires_at: Some(now_unix_secs().saturating_add(5)),
                scopes: vec!["mcp:read".into()],
            },
        );
        Ok(())
    })
    .await
    .unwrap();
    let mgr_meta = HttpAuthManager::for_server(resource, Some(&cfg_meta_oauth)).unwrap();
    assert_eq!(mgr_meta.prepare_token(&client).await, (None, false));
    assert_eq!(
        mgr_meta
            .refresh_after_401(&client, Some("soon_expiring_ac"))
            .await,
        None
    );
    let meta_servers = BTreeMap::from([(
        "s".into(),
        ServerConfig::Http {
            url: resource.into(),
            headers: BTreeMap::new(),
            description: None,
            enabled: true,
            timeout: None,
            oauth: Some(cfg_meta_oauth.clone()),
        },
    )]);
    assert_eq!(
        status(&meta_servers, Some("s")).unwrap().0["authenticated"],
        false
    );
    logout(
        "s",
        resource,
        Some(&cfg_meta_oauth),
        true,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(read_store_at(&cred_path).unwrap().resources.is_empty());
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 3. grant_type state machine isolation:
    //    (a) login_client_credentials and M2M renewal drop any AS-returned refresh_token;
    //    (b) client_credentials with planted refresh_token never enters exchange_refresh_token;
    //    (c) explicit oauth.grant_type rejects credentials of the other grant_type;
    //    (d) non-empty oauth.scopes blocks M2M auto-renewal when cred.scopes differs.
    let good_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_port = good_listener.local_addr().unwrap().port();
    let good_te = format!("http://127.0.0.1:{good_port}/token");
    let good_hits = Arc::new(AtomicUsize::new(0));
    let good_hits_srv = Arc::clone(&good_hits);
    let good_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = good_listener.accept().await {
            let hits = Arc::clone(&good_hits_srv);
            tokio::spawn(async move {
                let _ = read_http_request(&mut sock).await;
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let body = json!({
                    "access_token": format!("m2m_no_rt_{n}"),
                    "token_type": "Bearer",
                    "refresh_token": "rogue_server_rt_must_not_persist",
                    "expires_in": 10,
                    "scope": "mcp:read mcp:admin"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let m2m_login_cfg = OAuthConfig {
        grant_type: Some(OAuthGrantType::ClientCredentials),
        client_id: Some("m2m-id".into()),
        client_secret: Some("m2m-sec".into()),
        token_endpoint: Some(good_te.clone()),
        scopes: vec!["mcp:admin".into(), "mcp:read".into()],
        ..OAuthConfig::default()
    };
    super::login(LoginOptions {
        server_name: "m2m",
        server_url: resource,
        configured_oauth: Some(&m2m_login_cfg),
        budget: Duration::from_secs(5),
        ..Default::default()
    })
    .await
    .unwrap();
    let saved_login = read_store_at(&cred_path).unwrap().resources[resource].clone();
    assert!(saved_login.refresh_token.is_none());

    // Same scope set (reordered) renews cleanly and still persists refresh_token: None.
    let mgr_same_scopes = HttpAuthManager::for_server(resource, Some(&m2m_login_cfg)).unwrap();
    let (renewed, _) = mgr_same_scopes.prepare_token(&client).await;
    assert_eq!(renewed.as_deref(), Some("m2m_no_rt_2"));
    assert!(
        read_store_at(&cred_path).unwrap().resources[resource]
            .refresh_token
            .is_none()
    );

    // Narrowed configured scopes refuses to auto-renew broader cred.scopes.
    let narrowed_cfg = OAuthConfig {
        scopes: vec!["mcp:read".into()],
        ..m2m_login_cfg.clone()
    };
    let mgr_narrow = HttpAuthManager::for_server(resource, Some(&narrowed_cfg)).unwrap();
    assert_eq!(
        mgr_narrow
            .refresh_after_401(&client, Some("m2m_no_rt_2"))
            .await,
        None
    );
    assert_eq!(good_hits.load(Ordering::SeqCst), 2);

    // Explicit AuthorizationCode config rejects stored client_credentials credential.
    let explicit_ac_cfg = OAuthConfig {
        grant_type: Some(OAuthGrantType::AuthorizationCode),
        ..OAuthConfig::default()
    };
    let mgr_ac = HttpAuthManager::for_server(resource, Some(&explicit_ac_cfg)).unwrap();
    assert_eq!(mgr_ac.prepare_token(&client).await, (None, false));
    assert_eq!(
        mgr_ac.refresh_after_401(&client, Some("m2m_no_rt_2")).await,
        None
    );
    let ac_servers = BTreeMap::from([(
        "s".into(),
        ServerConfig::Http {
            url: resource.into(),
            headers: BTreeMap::new(),
            description: None,
            enabled: true,
            timeout: None,
            oauth: Some(explicit_ac_cfg),
        },
    )]);
    assert_eq!(
        status(&ac_servers, Some("s")).unwrap().0["authenticated"],
        false
    );

    // Planted refresh_token on a client_credentials entry never falls back to refresh_token grant.
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: format!("http://127.0.0.1:{canary_port}"),
                token_endpoint: canary_te.clone(),
                revocation_endpoint: None,
                client_id: "m2m-id".into(),
                token_endpoint_auth_method: Some("none".into()),
                grant_type: Some("client_credentials".into()),
                oauth_policy_digest: None,
                access_token: "expired_m2m".into(),
                refresh_token: Some("planted_rt".into()),
                expires_at: Some(0),
                scopes: vec![],
            },
        );
        Ok(())
    })
    .await
    .unwrap();
    let mgr_none = HttpAuthManager::for_server(resource, None).unwrap();
    assert_eq!(mgr_none.prepare_token(&client).await, (None, false));
    assert_eq!(
        mgr_none
            .refresh_after_401(&client, Some("expired_m2m"))
            .await,
        None
    );
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // Explicit ClientCredentials config rejects stored authorization_code credential.
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: "http://127.0.0.1:9301".into(),
                token_endpoint: "http://127.0.0.1:9301/good-token".into(),
                revocation_endpoint: None,
                client_id: "shared-cid".into(),
                token_endpoint_auth_method: Some("none".into()),
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "valid_ac_tok".into(),
                refresh_token: Some("valid_rt".into()),
                expires_at: Some(now_unix_secs().saturating_add(3600)),
                scopes: vec![],
            },
        );
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(mgr_te.prepare_token(&client).await, (None, false));
    assert_eq!(
        mgr_te
            .refresh_after_401(&client, Some("valid_ac_tok"))
            .await,
        None
    );
    assert_eq!(
        status(&te_servers, Some("s")).unwrap().0["authenticated"],
        false
    );

    good_srv.abort();
    canary_srv.abort();
    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn f02_dns_fail_closed_and_discovery_probe_ssrf_guard() {
    use super::discovery::{discover_as_metadata, ensure_resolved_host_allowed};
    use crate::config::OAuthGrantType;
    use std::sync::atomic::AtomicUsize;

    for blocked in [
        "https://[64:ff9b::127.0.0.1]/token",
        "https://[64:ff9b:1::10.0.0.1]/token",
        "https://[::7f00:1]/token",
        "https://[::ffff:0:127.0.0.1]/token",
        "https://[100::1]/token",
        "https://[2001::1]/token",
        "https://[2001:2::1]/token",
        "https://[2001:db8::1]/token",
        "https://[2002:7f00:1::1]/token",
        "https://[fec0::1]/token",
    ] {
        assert!(
            validate_oauth_endpoint_url(blocked, "token_endpoint", false).is_err(),
            "expected IPv6 SSRF rejection for {blocked}"
        );
    }
    assert!(
        validate_oauth_endpoint_url(
            "https://[2606:4700:4700::1111]/token",
            "token_endpoint",
            false
        )
        .is_ok()
    );

    // ensure_resolved_host_allowed is fail-closed on DNS failure when !allow_loopback.
    let unresolvable = reqwest::Url::parse("https://nonexistent.invalid/authorize").unwrap();
    assert!(
        ensure_resolved_host_allowed(&unresolvable, "authorization_endpoint", false)
            .await
            .is_err()
    );
    assert!(
        ensure_resolved_host_allowed(&unresolvable, "authorization_endpoint", true)
            .await
            .is_ok()
    );
    let nat64 = reqwest::Url::parse("https://[64:ff9b::127.0.0.1]/authorize").unwrap();
    assert!(
        ensure_resolved_host_allowed(&nat64, "authorization_endpoint", false)
            .await
            .is_err()
    );

    // discover_as_metadata reuses guarded oauth_client (PublicOnlyDnsResolver) during initial probe,
    // refusing to connect to a loopback-resolving domain when allow_loopback is false.
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let canary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = canary.local_addr().unwrap().port();
    let hits_srv = Arc::clone(&canary_hits);
    let srv = tokio::spawn(async move {
        while canary.accept().await.is_ok() {
            hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    });
    let guarded_client =
        build_oauth_http_client("https://remote.example/mcp", false, Duration::from_secs(2))
            .unwrap();
    let loopback_https = reqwest::Url::parse(&format!("https://localhost:{port}/mcp")).unwrap();
    let err = discover_as_metadata(
        &guarded_client,
        &loopback_https,
        &format!("https://localhost:{port}/mcp"),
        None,
        false,
        OAuthGrantType::AuthorizationCode,
        Instant::now() + Duration::from_secs(3),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.downcast_ref::<Failure>().unwrap().code, 4);
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);
    srv.abort();
}

#[tokio::test]
async fn f03_rfc8414_and_rfc9728_strict_issuer_and_resource_validation() {
    use super::discovery::discover_as_metadata;
    use crate::config::OAuthGrantType;

    #[derive(Clone)]
    struct MockCase {
        prm_resource: Option<String>,
        prm_issuer: Option<String>,
        as_body: Value,
    }

    let state = Arc::new(tokio::sync::Mutex::new(MockCase {
        prm_resource: None,
        prm_issuer: None,
        as_body: json!({}),
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let state_srv = Arc::clone(&state);
    let base_srv = base.clone();
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&state_srv);
            let base = base_srv.clone();
            tokio::spawn(async move {
                let (req_line, _, _) = read_http_request(&mut sock).await;
                let cur = st.lock().await.clone();
                if req_line.starts_with("POST /mcp ") {
                    let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                let body = if req_line.starts_with("GET /.well-known/oauth-protected-resource") {
                    let res = cur.prm_resource.unwrap_or_else(|| format!("{base}/mcp"));
                    let iss = cur.prm_issuer.unwrap_or_else(|| format!("{base}/issuer"));
                    json!({
                        "resource": res,
                        "authorization_servers": [iss]
                    })
                    .to_string()
                } else {
                    cur.as_body.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let client =
        build_oauth_http_client(&format!("{base}/mcp"), true, Duration::from_secs(3)).unwrap();
    let server_url = reqwest::Url::parse(&format!("{base}/mcp")).unwrap();
    let canonical_res = format!("{base}/mcp");
    let valid_as = json!({
        "issuer": format!("{base}/issuer"),
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "code_challenge_methods_supported": ["S256"]
    });

    // Reject PRM resource with #fragment or control chars, and PRM issuer with ?query or #fragment.
    for (bad_res, bad_prm_iss) in [
        (Some(format!("{base}/mcp#frag")), None),
        (Some(format!("{base}/mcp\n")), None),
        (None, Some(format!("{base}/issuer?foo=1"))),
        (None, Some(format!("{base}/issuer?"))),
        (None, Some(format!("{base}/issuer#frag"))),
    ] {
        *state.lock().await = MockCase {
            prm_resource: bad_res.clone(),
            prm_issuer: bad_prm_iss.clone(),
            as_body: valid_as.clone(),
        };
        let err = discover_as_metadata(
            &client,
            &server_url,
            &canonical_res,
            None,
            true,
            OAuthGrantType::AuthorizationCode,
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .err()
        .unwrap();
        let f = err.downcast_ref::<Failure>().unwrap();
        assert_eq!(f.code, 4, "res={bad_res:?} iss={bad_prm_iss:?}");
        assert_eq!(f.kind, "mcp_protocol");
    }

    // Reject AS metadata with missing, null, empty, query-bearing, fragment-bearing, or mismatched issuer.
    for bad_as_issuer in [
        None,
        Some(Value::Null),
        Some(json!("")),
        Some(json!(format!("{base}/issuer?x=1"))),
        Some(json!(format!("{base}/issuer#f"))),
        Some(json!(format!("{base}/other"))),
    ] {
        let mut doc = json!({
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "code_challenge_methods_supported": ["S256"]
        });
        if let Some(v) = bad_as_issuer.clone() {
            doc["issuer"] = v;
        }
        *state.lock().await = MockCase {
            prm_resource: None,
            prm_issuer: None,
            as_body: doc,
        };
        let err = discover_as_metadata(
            &client,
            &server_url,
            &canonical_res,
            None,
            true,
            OAuthGrantType::AuthorizationCode,
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            err.downcast_ref::<Failure>().unwrap().kind,
            "mcp_protocol",
            "bad_as_issuer={bad_as_issuer:?}"
        );

        let explicit_meta = format!("{base}/.well-known/oauth-authorization-server/issuer");
        let err_explicit = discover_as_metadata(
            &client,
            &server_url,
            &canonical_res,
            Some(&explicit_meta),
            true,
            OAuthGrantType::AuthorizationCode,
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            err_explicit.downcast_ref::<Failure>().unwrap().kind,
            "mcp_protocol",
            "explicit bad_as_issuer={bad_as_issuer:?}"
        );
    }

    // Valid uppercase scheme PRM resource is accepted and returned canonicalized.
    *state.lock().await = MockCase {
        prm_resource: Some(format!("HTTP://127.0.0.1:{port}/mcp")),
        prm_issuer: None,
        as_body: valid_as,
    };
    let (_, canonical_issuer, normalized_resource, _) = discover_as_metadata(
        &client,
        &server_url,
        &canonical_res,
        None,
        true,
        OAuthGrantType::AuthorizationCode,
        Instant::now() + Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(canonical_issuer, format!("{base}/issuer"));
    assert_eq!(normalized_resource, canonical_res);

    srv.abort();
}

#[tokio::test]
async fn f06_cli_grant_override_and_cimd_canonical_client_id() {
    use crate::config::OAuthGrantType;

    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    // 1. CLI --grant client-credentials ignores static authorization_code fields in mcpcli.json,
    //    while still rejecting CLI-passed --no-browser / --callback-port.
    let te_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let te_port = te_listener.local_addr().unwrap().port();
    let direct_te = format!("http://127.0.0.1:{te_port}/token");
    let te_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = te_listener.accept().await {
            let _ = read_http_request(&mut sock).await;
            let body = json!({
                "access_token": "override_m2m_tok",
                "token_type": "Bearer",
                "expires_in": 600
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let ac_static_cfg = OAuthConfig {
        grant_type: Some(OAuthGrantType::AuthorizationCode),
        client_metadata_url: Some("https://client.example.com/oauth/client.json".into()),
        callback_port: Some(8765),
        callback_path: Some("/custom/cb".into()),
        client_name: Some("static-ac-app".into()),
        ..OAuthConfig::default()
    };
    let (res_m2m, _) = super::login(LoginOptions {
        server_name: "override-to-m2m",
        server_url: "http://127.0.0.1:9400/mcp",
        configured_oauth: Some(&ac_static_cfg),
        grant_type: Some(OAuthGrantType::ClientCredentials),
        client_id: Some("cli-m2m-id"),
        cli_client_secret: Some("cli-m2m-secret"),
        token_endpoint: Some(&direct_te),
        budget: Duration::from_secs(5),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(res_m2m["authenticated"], json!(true));

    // Without CLI grant_type override, configured client_credentials + client_metadata_url fails config validation.
    let invalid_static_m2m = OAuthConfig {
        grant_type: Some(OAuthGrantType::ClientCredentials),
        client_metadata_url: Some("https://client.example.com/oauth/client.json".into()),
        ..OAuthConfig::default()
    };
    let cfg_err = super::login(LoginOptions {
        server_name: "bad-static",
        server_url: "http://127.0.0.1:9400/mcp",
        configured_oauth: Some(&invalid_static_m2m),
        client_id: Some("cli-m2m-id"),
        cli_client_secret: Some("cli-m2m-secret"),
        token_endpoint: Some(&direct_te),
        budget: Duration::from_secs(2),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(
        cfg_err.downcast_ref::<Failure>().unwrap().kind,
        "configuration"
    );
    te_srv.abort();

    // 2. CLI --grant authorization-code ignores static token_endpoint in mcpcli.json and uses
    //    canonicalized validated_url.to_string() for CIMD client_id.
    let as_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let as_port = as_listener.local_addr().unwrap().port();
    let as_issuer = format!("http://127.0.0.1:{as_port}");
    let as_meta = format!("{as_issuer}/.well-known/oauth-authorization-server");
    let as_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = as_listener.accept().await {
            let issuer = as_issuer.clone();
            tokio::spawn(async move {
                let (req_line, _, _) = read_http_request(&mut sock).await;
                let body = if req_line.starts_with("POST /token ") {
                    json!({
                        "access_token": "cimd_norm_tok",
                        "token_type": "Bearer",
                        "expires_in": 600
                    })
                    .to_string()
                } else {
                    json!({
                        "issuer": issuer,
                        "authorization_endpoint": format!("{issuer}/authorize"),
                        "token_endpoint": format!("{issuer}/token"),
                        "code_challenge_methods_supported": ["S256"],
                        "client_id_metadata_document_supported": true
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_port = cb_listener.local_addr().unwrap().port();
    drop(cb_listener);

    let m2m_static_cfg = OAuthConfig {
        grant_type: Some(OAuthGrantType::ClientCredentials),
        token_endpoint: Some("http://127.0.0.1:1/unused-m2m-token".into()),
        auth_server_metadata_url: Some(as_meta.clone()),
        ..OAuthConfig::default()
    };
    let err_wait = super::login(LoginOptions {
        server_name: "override-to-ac",
        server_url: "http://127.0.0.1:9401/mcp",
        configured_oauth: Some(&m2m_static_cfg),
        grant_type: Some(OAuthGrantType::AuthorizationCode),
        client_metadata_url: Some("HTTP://127.0.0.1:80/oauth/client.json"),
        callback_port: Some(cb_port),
        no_browser: true,
        budget: Duration::from_millis(300),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(err_wait.downcast_ref::<Failure>().unwrap().kind, "timeout");

    // Verify validate_client_metadata_url normalized default port :80 and lowercase scheme/host.
    let norm_cimd = crate::config::validate_client_metadata_url(
        "HTTPS://Client.Example.COM:443/oauth/client.json",
        false,
    )
    .unwrap();
    assert_eq!(
        norm_cimd.as_str(),
        "https://client.example.com/oauth/client.json"
    );

    // Without CLI grant_type override, authorization_code + configured token_endpoint fails with configuration error.
    let bad_ac_te = OAuthConfig {
        token_endpoint: Some("http://127.0.0.1:1/unused-m2m-token".into()),
        ..OAuthConfig::default()
    };
    let te_cfg_err = super::login(LoginOptions {
        server_name: "bad-ac-te",
        server_url: "http://127.0.0.1:9401/mcp",
        configured_oauth: Some(&bad_ac_te),
        no_browser: true,
        budget: Duration::from_secs(2),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(
        te_cfg_err.downcast_ref::<Failure>().unwrap().kind,
        "configuration"
    );
    as_srv.abort();

    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn f08_proactive_invalidation_callback_dos_store_permissions_and_debug_redaction() {
    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let parent_dir = dir.path().canonicalize().unwrap();
    let cred_path = parent_dir.join("state").join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    // 1. F-08d: StoredCredential Debug redacts access_token and refresh_token.
    let sample_cred = StoredCredential {
        resource: "https://mcp.example.com/mcp".into(),
        issuer: "https://auth.example.com".into(),
        token_endpoint: "https://auth.example.com/token".into(),
        revocation_endpoint: None,
        client_id: "cid-visible".into(),
        token_endpoint_auth_method: Some("none".into()),
        grant_type: None,
        oauth_policy_digest: None,
        access_token: "SECRET_AT_DEBUG_VALUE".into(),
        refresh_token: Some("SECRET_RT_DEBUG_VALUE".into()),
        expires_at: Some(123),
        scopes: vec!["mcp:read".into()],
    };
    let dbg = format!("{sample_cred:?}");
    assert!(!dbg.contains("SECRET_AT_DEBUG_VALUE"));
    assert!(!dbg.contains("SECRET_RT_DEBUG_VALUE"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("cid-visible"));

    // 2. F-08a: Proactive RefreshToken invalidation within 30s window withholds revoked access_token
    //    and sets both refresh_token = None and expires_at = Some(0).
    let rt_err_code = Arc::new(tokio::sync::Mutex::new("invalid_grant".to_owned()));
    let rt_err_srv = Arc::clone(&rt_err_code);
    let te_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let te_port = te_listener.local_addr().unwrap().port();
    let te_url = format!("http://127.0.0.1:{te_port}/token");
    let te_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = te_listener.accept().await {
            let code = rt_err_srv.lock().await.clone();
            tokio::spawn(async move {
                let _ = read_http_request(&mut sock).await;
                let body = json!({ "error": code }).to_string();
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let resource = "http://127.0.0.1:9500/mcp";
    let client = crate::platform::test_http_client();
    let mgr = HttpAuthManager::for_server(resource, None).unwrap();
    for err_name in ["invalid_grant", "invalid_client", "unauthorized_client"] {
        *rt_err_code.lock().await = err_name.to_owned();
        mutate_store(|store| {
            store.resources.insert(
                resource.into(),
                StoredCredential {
                    resource: resource.into(),
                    issuer: format!("http://127.0.0.1:{te_port}"),
                    token_endpoint: te_url.clone(),
                    revocation_endpoint: None,
                    client_id: "pub-cid".into(),
                    token_endpoint_auth_method: Some("none".into()),
                    grant_type: None,
                    oauth_policy_digest: None,
                    access_token: "still_within_30s_window_tok".into(),
                    refresh_token: Some("bad_rt".into()),
                    expires_at: Some(now_unix_secs().saturating_add(20)),
                    scopes: vec![],
                },
            );
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(mgr.prepare_token(&client).await, (None, true), "{err_name}");
        let persisted = read_store_at(&cred_path).unwrap().resources[resource].clone();
        assert!(persisted.refresh_token.is_none(), "{err_name}");
        assert_eq!(persisted.expires_at, Some(0), "{err_name}");
    }
    te_srv.abort();

    // Verify no leftover .tmp-* files in credentials directory after mutate_store commits.
    for entry in std::fs::read_dir(&parent_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".tmp-"),
            "unexpected leftover temp file: {name}"
        );
    }

    // F-08a: server_status_entry for expired confidential RefreshToken checks enabled + client_id + client_secret.
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: "http://127.0.0.1:9501".into(),
                token_endpoint: "http://127.0.0.1:9501/token".into(),
                revocation_endpoint: None,
                client_id: "conf-cid".into(),
                token_endpoint_auth_method: Some("client_secret_basic".into()),
                grant_type: None,
                oauth_policy_digest: None,
                access_token: "expired_conf_at".into(),
                refresh_token: Some("conf_rt".into()),
                expires_at: Some(1),
                scopes: vec![],
            },
        );
        Ok(())
    })
    .await
    .unwrap();
    let conf_ok = OAuthConfig {
        client_id: Some("conf-cid".into()),
        client_secret: Some("conf-sec".into()),
        ..OAuthConfig::default()
    };
    let conf_wrong_cid = OAuthConfig {
        client_id: Some("other-cid".into()),
        client_secret: Some("conf-sec".into()),
        ..OAuthConfig::default()
    };
    let conf_no_sec = OAuthConfig {
        client_id: Some("conf-cid".into()),
        ..OAuthConfig::default()
    };
    let status_servers = BTreeMap::from([
        (
            "ok".into(),
            ServerConfig::Http {
                url: resource.into(),
                headers: BTreeMap::new(),
                description: None,
                enabled: true,
                timeout: None,
                oauth: Some(conf_ok.clone()),
            },
        ),
        (
            "disabled".into(),
            ServerConfig::Http {
                url: resource.into(),
                headers: BTreeMap::new(),
                description: None,
                enabled: false,
                timeout: None,
                oauth: Some(conf_ok),
            },
        ),
        (
            "wrong_cid".into(),
            ServerConfig::Http {
                url: resource.into(),
                headers: BTreeMap::new(),
                description: None,
                enabled: true,
                timeout: None,
                oauth: Some(conf_wrong_cid),
            },
        ),
        (
            "no_sec".into(),
            ServerConfig::Http {
                url: resource.into(),
                headers: BTreeMap::new(),
                description: None,
                enabled: true,
                timeout: None,
                oauth: Some(conf_no_sec),
            },
        ),
    ]);
    assert_eq!(
        status(&status_servers, Some("ok")).unwrap().0["authenticated"],
        true
    );
    for bad_srv in ["disabled", "wrong_cid", "no_sec"] {
        assert_eq!(
            status(&status_servers, Some(bad_srv)).unwrap().0["authenticated"],
            false,
            "{bad_srv}"
        );
    }

    // 3. F-08b: parse_pasted_callback requires state on query-string inputs, and
    //    accept_loopback_callback survives probes/wrong-state/idle connections until valid callback.
    assert!(
        parse_pasted_callback("?code=only_code", "st_expected", "http://127.0.0.1:9000").is_err()
    );
    assert!(
        parse_pasted_callback("code=only_code", "st_expected", "http://127.0.0.1:9000").is_err()
    );
    assert_eq!(
        parse_pasted_callback(
            "?code=good_q&state=st_expected",
            "st_expected",
            "http://127.0.0.1:9000"
        )
        .unwrap(),
        "good_q"
    );

    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_port = cb_listener.local_addr().unwrap().port();
    let cb_task = tokio::spawn(async move {
        accept_loopback_callback(
            &cb_listener,
            "/cb",
            "st_expected",
            "http://127.0.0.1:9000",
            Instant::now() + Duration::from_secs(8),
        )
        .await
    });
    // Empty/EOF probe connection.
    drop(
        tokio::net::TcpStream::connect(("127.0.0.1", cb_port))
            .await
            .unwrap(),
    );
    // Wrong method -> 405, wrong path -> 404, missing state -> 400, wrong state + error -> 400,
    // matching state without code/error -> 400; listener keeps waiting!
    assert_eq!(
        client
            .post(format!(
                "http://127.0.0.1:{cb_port}/cb?code=x&state=st_expected"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        http::StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        client
            .get(format!("http://127.0.0.1:{cb_port}/favicon.ico"))
            .send()
            .await
            .unwrap()
            .status(),
        http::StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .get(format!("http://127.0.0.1:{cb_port}/cb?code=no_state"))
            .send()
            .await
            .unwrap()
            .status(),
        http::StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .get(format!(
                "http://127.0.0.1:{cb_port}/cb?error=access_denied&state=wrong_state"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        http::StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .get(format!("http://127.0.0.1:{cb_port}/cb?state=st_expected"))
            .send()
            .await
            .unwrap()
            .status(),
        http::StatusCode::BAD_REQUEST
    );
    // Legitimate callback succeeds!
    assert_eq!(
        client
            .get(format!(
                "http://127.0.0.1:{cb_port}/cb?code=final_valid_code&state=st_expected"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        http::StatusCode::OK
    );
    assert_eq!(cb_task.await.unwrap().unwrap(), "final_valid_code");

    // Matching expected_state with AS error=access_denied still fails fast with mcp_protocol.
    let cb_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_port2 = cb_listener2.local_addr().unwrap().port();
    let cb_err_task = tokio::spawn(async move {
        accept_loopback_callback(
            &cb_listener2,
            "/cb",
            "st_expected",
            "http://127.0.0.1:9000",
            Instant::now() + Duration::from_secs(5),
        )
        .await
    });
    assert_eq!(
        client
            .get(format!(
                "http://127.0.0.1:{cb_port2}/cb?error=access_denied&state=st_expected"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        http::StatusCode::BAD_REQUEST
    );
    let deny_err = cb_err_task.await.unwrap().unwrap_err();
    assert_eq!(
        deny_err.downcast_ref::<Failure>().unwrap().kind,
        "mcp_protocol"
    );

    // 4. F-08d (Unix): MCPCLI_CREDENTIALS rejects sticky world-writable (0o1777) and group-writable (0o775) parent dirs.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for bad_mode in [0o1777u32, 0o775u32, 0o757u32] {
            let unsafe_parent = parent_dir.join(format!("unsafe_{bad_mode:o}"));
            std::fs::create_dir_all(&unsafe_parent).unwrap();
            let target_cred = unsafe_parent.join("credentials.json");
            std::fs::write(&target_cred, b"{\"version\":1,\"resources\":{}}").unwrap();
            std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(bad_mode))
                .unwrap();
            unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &target_cred) };
            assert!(
                mutate_store(|_| Ok(())).await.is_err(),
                "expected write rejection for parent mode {bad_mode:o}"
            );
            assert!(
                read_store_readonly().is_err(),
                "expected read rejection for parent mode {bad_mode:o}"
            );
            std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
    }

    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[tokio::test]
async fn cli_login_override_preserves_session_until_config_edit_without_leaking_static_secret() {
    use super::store::oauth_policy_digest;
    use crate::config::OAuthGrantType;
    use std::sync::atomic::AtomicUsize;

    let _env_guard = test_env_lock().lock().await;
    let dir = crate::platform::test_tempdir().unwrap();
    let cred_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("state")
        .join("credentials.json");
    let previous = std::env::var_os("MCPCLI_CREDENTIALS");
    unsafe { std::env::set_var("MCPCLI_CREDENTIALS", &cred_path) };

    let override_hits = Arc::new(AtomicUsize::new(0));
    let seen_headers = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let override_te = format!("http://127.0.0.1:{port}/override/token");
    let override_rev = format!("http://127.0.0.1:{port}/override/revoke");
    let hits_srv = Arc::clone(&override_hits);
    let hdrs_srv = Arc::clone(&seen_headers);
    let bodies_srv = Arc::clone(&seen_bodies);
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            let hdrs = Arc::clone(&hdrs_srv);
            let bodies = Arc::clone(&bodies_srv);
            tokio::spawn(async move {
                let (_, headers, raw_body) = read_http_request(&mut sock).await;
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                for (k, v) in headers {
                    if k.eq_ignore_ascii_case("authorization") {
                        hdrs.lock().await.push(v);
                    }
                }
                bodies
                    .lock()
                    .await
                    .push(String::from_utf8_lossy(&raw_body).into_owned());
                let body = json!({
                    "access_token": format!("override_m2m_{n}"),
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "mcp:read"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let resource = "http://127.0.0.1:9600/mcp";
    let client = crate::platform::test_http_client();
    let base_cfg = OAuthConfig {
        grant_type: Some(OAuthGrantType::AuthorizationCode),
        client_id: Some("shared-cid".into()),
        client_secret: Some("STATIC_CFG_SECRET_MUST_NOT_LEAK".into()),
        auth_server_metadata_url: Some(
            "http://127.0.0.1:9999/tenant-a/.well-known/openid-configuration".into(),
        ),
        scopes: vec!["mcp:read".into()],
        ..OAuthConfig::default()
    };

    // 1. CLI --grant client-credentials --token-endpoint --client-secret-stdin overrides static config.
    let (login_json, _) = super::login(LoginOptions {
        server_name: "ovr",
        server_url: resource,
        configured_oauth: Some(&base_cfg),
        grant_type: Some(OAuthGrantType::ClientCredentials),
        client_id: Some("shared-cid"),
        cli_client_secret: Some("cli-stdin-secret"),
        token_endpoint: Some(&override_te),
        budget: Duration::from_secs(5),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(login_json["authenticated"], true);
    assert_eq!(override_hits.load(Ordering::SeqCst), 1);

    let saved = read_store_at(&cred_path).unwrap().resources[resource].clone();
    assert_eq!(
        saved.oauth_policy_digest.as_deref(),
        Some(oauth_policy_digest(Some(&base_cfg)).as_str())
    );

    // Unexpired token is accepted in both auth status and prepare_token while base_cfg is unchanged.
    let servers_for = |cfg: OAuthConfig| {
        BTreeMap::from([(
            "ovr".into(),
            ServerConfig::Http {
                url: resource.into(),
                headers: BTreeMap::new(),
                description: None,
                enabled: true,
                timeout: None,
                oauth: Some(cfg),
            },
        )])
    };
    let (st_ok, _) = status(&servers_for(base_cfg.clone()), Some("ovr")).unwrap();
    assert_eq!(st_ok["authenticated"], true);
    assert_eq!(st_ok["grantType"], "client_credentials");
    let mgr = HttpAuthManager::for_server(resource, Some(&base_cfg)).unwrap();
    assert_eq!(
        mgr.prepare_token(&client).await,
        (Some("override_m2m_1".into()), false)
    );

    // Rotating only client_secret does not alter oauth_policy_digest or break the active session.
    let rotated_secret_cfg = OAuthConfig {
        client_secret: Some("ROTATED_STATIC_SECRET".into()),
        ..base_cfg.clone()
    };
    assert_eq!(
        oauth_policy_digest(Some(&rotated_secret_cfg)),
        oauth_policy_digest(Some(&base_cfg))
    );
    let mgr_rot = HttpAuthManager::for_server(resource, Some(&rotated_secret_cfg)).unwrap();
    assert_eq!(
        mgr_rot.prepare_token(&client).await,
        (Some("override_m2m_1".into()), false)
    );

    // 2. Once expired (or on 401), static client_secret is NEVER sent to override_te or override_rev.
    mutate_store(|store| {
        let entry = store.resources.get_mut(resource).unwrap();
        entry.expires_at = Some(0);
        entry.revocation_endpoint = Some(override_rev.clone());
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(mgr.prepare_token(&client).await, (None, false));
    assert_eq!(
        mgr.refresh_after_401(&client, Some("override_m2m_1")).await,
        None
    );
    assert_eq!(
        status(&servers_for(base_cfg.clone()), Some("ovr"))
            .unwrap()
            .0["authenticated"],
        false
    );
    logout(
        "ovr",
        resource,
        Some(&base_cfg),
        true,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(read_store_at(&cred_path).unwrap().resources.is_empty());
    assert_eq!(override_hits.load(Ordering::SeqCst), 1);

    // 3. Editing mcpcli.json grant_type or scopes invalidates even an unexpired override session.
    super::login(LoginOptions {
        server_name: "ovr",
        server_url: resource,
        configured_oauth: Some(&base_cfg),
        grant_type: Some(OAuthGrantType::ClientCredentials),
        client_id: Some("shared-cid"),
        cli_client_secret: Some("cli-stdin-secret"),
        token_endpoint: Some(&override_te),
        budget: Duration::from_secs(5),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(override_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        mgr.prepare_token(&client).await,
        (Some("override_m2m_2".into()), false)
    );

    for edited_cfg in [
        OAuthConfig {
            grant_type: Some(OAuthGrantType::ClientCredentials),
            token_endpoint: Some("http://127.0.0.1:9998/other-token".into()),
            auth_server_metadata_url: None,
            ..base_cfg.clone()
        },
        OAuthConfig {
            scopes: vec!["mcp:read".into(), "mcp:admin".into()],
            ..base_cfg.clone()
        },
    ] {
        let mgr_edited = HttpAuthManager::for_server(resource, Some(&edited_cfg)).unwrap();
        assert_eq!(mgr_edited.prepare_token(&client).await, (None, false));
        assert_eq!(
            mgr_edited
                .refresh_after_401(&client, Some("override_m2m_2"))
                .await,
            None
        );
        assert_eq!(
            status(&servers_for(edited_cfg), Some("ovr")).unwrap().0["authenticated"],
            false
        );
    }
    assert_eq!(override_hits.load(Ordering::SeqCst), 2);

    // 4. Public client (auth_method == "none") refresh_token works under allows_session until config edit.
    let pub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_port = pub_listener.local_addr().unwrap().port();
    let pub_te = format!("http://127.0.0.1:{pub_port}/pub/token");
    let pub_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = pub_listener.accept().await {
            let _ = read_http_request(&mut sock).await;
            let body = json!({
                "access_token": "pub_refreshed_tok",
                "token_type": "Bearer",
                "refresh_token": "pub_rt_2",
                "expires_in": 3600
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let m2m_cfg = OAuthConfig {
        grant_type: Some(OAuthGrantType::ClientCredentials),
        token_endpoint: Some("http://127.0.0.1:9997/m2m-token".into()),
        scopes: vec!["mcp:read".into()],
        ..OAuthConfig::default()
    };
    mutate_store(|store| {
        store.resources.insert(
            resource.into(),
            StoredCredential {
                resource: resource.into(),
                issuer: format!("http://127.0.0.1:{pub_port}"),
                token_endpoint: pub_te.clone(),
                revocation_endpoint: None,
                client_id: "https://client.example.com/oauth/client.json".into(),
                token_endpoint_auth_method: Some("none".into()),
                grant_type: None,
                oauth_policy_digest: Some(oauth_policy_digest(Some(&m2m_cfg))),
                access_token: "pub_expiring_tok".into(),
                refresh_token: Some("pub_rt_1".into()),
                expires_at: Some(0),
                scopes: vec!["mcp:read".into()],
            },
        );
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(
        status(&servers_for(m2m_cfg.clone()), Some("ovr"))
            .unwrap()
            .0["authenticated"],
        true
    );
    let mgr_pub = HttpAuthManager::for_server(resource, Some(&m2m_cfg)).unwrap();
    assert_eq!(
        mgr_pub.prepare_token(&client).await,
        (Some("pub_refreshed_tok".into()), true)
    );
    let mgr_pub_edited = HttpAuthManager::for_server(
        resource,
        Some(&OAuthConfig {
            scopes: vec!["mcp:write".into()],
            ..m2m_cfg
        }),
    )
    .unwrap();
    assert_eq!(mgr_pub_edited.prepare_token(&client).await, (None, false));

    pub_srv.abort();
    srv.abort();
    unsafe {
        match previous {
            Some(v) => std::env::set_var("MCPCLI_CREDENTIALS", v),
            None => std::env::remove_var("MCPCLI_CREDENTIALS"),
        }
    }
}

#[test]
fn read_store_at_reads_readonly_store_and_skips_creating_missing_file() {
    let dir = crate::platform::test_tempdir().unwrap();
    let state_dir = dir.path().canonicalize().unwrap().join("state");
    platform::private_dir(&state_dir).unwrap();

    let missing = state_dir.join("missing.json");
    let empty = read_store_at(&missing).unwrap();
    assert!(empty.resources.is_empty());
    assert!(!missing.exists());

    let cred_path = state_dir.join("credentials.json");
    let mut store = CredentialsStoreFile::default();
    store.resources.insert(
        "https://example.com/mcp".into(),
        StoredCredential {
            resource: "https://example.com/mcp".into(),
            issuer: "https://auth.example.com".into(),
            token_endpoint: "https://auth.example.com/token".into(),
            revocation_endpoint: None,
            client_id: "cid".into(),
            token_endpoint_auth_method: None,
            grant_type: None,
            oauth_policy_digest: None,
            access_token: "tok".into(),
            refresh_token: None,
            expires_at: None,
            scopes: vec![],
        },
    );
    let encoded = serde_json::to_vec(&store).unwrap();
    let mut file = platform::new_private_file(&cred_path).unwrap();
    file.write_all(&encoded).unwrap();
    file.sync_all().unwrap();
    drop(file);

    #[cfg(windows)]
    {
        let mut perms = std::fs::metadata(&cred_path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&cred_path, perms).unwrap();
        assert!(platform::secure_file(&cred_path).is_err());

        let loaded = read_store_at(&cred_path);

        let mut writable = std::fs::metadata(&cred_path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        writable.set_readonly(false);
        std::fs::set_permissions(&cred_path, writable).unwrap();

        let loaded = loaded.unwrap();
        assert_eq!(
            loaded.resources["https://example.com/mcp"].access_token,
            "tok"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Private files on Unix strictly require mode 0600, so exercise read-only access via
        // a 0500 parent directory where any file creation or write-mode open would fail.
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o500)).unwrap();

        let missing_in_ro = read_store_at(&missing);
        let loaded = read_store_at(&cred_path);

        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(missing_in_ro.unwrap().resources.is_empty());
        assert!(!missing.exists());
        assert_eq!(
            loaded.unwrap().resources["https://example.com/mcp"].access_token,
            "tok"
        );
    }
}
