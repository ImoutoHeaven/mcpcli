use super::*;

#[test]
fn cli_definitions_are_consistent() {
    let cmd = Cli::command();
    cmd.clone().debug_assert();
    let catalog_sub = cmd.find_subcommand("catalog").unwrap();
    assert_eq!(
        catalog_sub.get_about().map(ToString::to_string).as_deref(),
        Some(
            "Preview global AGENTS.md (when configured) and list configured server descriptions and skill metadata without starting servers"
        )
    );
    let search_sub = cmd.find_subcommand("search").unwrap();
    assert_eq!(
        search_sub.get_about().map(ToString::to_string).as_deref(),
        Some("Search configured server and skill metadata offline")
    );
    let parsed = Cli::try_parse_from([
        "mcpcli",
        "call",
        "srv",
        "tool",
        "--inline-media",
        "--max-timeout",
        "300",
    ])
    .unwrap();
    assert!(!parsed.has_explicit_timeout());
    assert!(matches!(
        parsed.command,
        Command::Call {
            inline_media: true,
            max_timeout: Some(300),
            ..
        }
    ));
    assert!(Cli::try_parse_from(["mcpcli", "config", "validate"]).is_ok());
    let tools_cmd =
        Cli::try_parse_from(["mcpcli", "tools", "srv", "--filter", "search", "--summary"]).unwrap();
    assert!(matches!(
        tools_cmd.command,
        Command::Tools {
            ref server,
            ref filter,
            summary: true,
            refresh: false,
        } if server == "srv" && filter.as_deref() == Some("search")
    ));
}

#[test]
fn validate_call_max_timeout_enforces_bounds_and_order() {
    assert_eq!(validate_call_max_timeout(60, None).unwrap(), None);
    assert_eq!(
        validate_call_max_timeout(60, Some(60)).unwrap(),
        Some(Duration::from_secs(60))
    );
    assert_eq!(
        validate_call_max_timeout(60, Some(86_400)).unwrap(),
        Some(Duration::from_secs(86_400))
    );
    let too_small = validate_call_max_timeout(60, Some(59))
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(too_small.code, 2);
    assert_eq!(too_small.kind, "invalid_timeout");
    let too_large = validate_call_max_timeout(60, Some(86_401))
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(too_large.code, 2);
    assert_eq!(too_large.kind, "invalid_timeout");
}

#[test]
fn events_cli_commands_parse_all_flags_and_reject_conflicts() {
    let list = Cli::try_parse_from(["mcpcli", "events", "list", "github"]).unwrap();
    assert!(matches!(
        list.command,
        Command::Events {
            command: EventsCommand::List { ref server }
        } if server == "github"
    ));

    let poll = Cli::try_parse_from([
        "mcpcli",
        "events",
        "poll",
        "github",
        "pr.merged",
        "--args",
        r#"{"repo":"org/app"}"#,
        "--cursor",
        "1:5",
        "--max-age-ms",
        "60000",
        "--max-events",
        "10",
    ])
    .unwrap();
    assert!(matches!(
        poll.command,
        Command::Events {
            command: EventsCommand::Poll {
                ref server,
                ref event,
                args: Some(_),
                cursor: Some(_),
                max_age_ms: Some(60_000),
                max_events: Some(10),
                ..
            }
        } if server == "github" && event == "pr.merged"
    ));

    let stream = Cli::try_parse_from([
        "mcpcli",
        "--oneshot",
        "events",
        "stream",
        "github",
        "pr.merged",
        "--args",
        r#"{"repo":"org/app"}"#,
        "--mode",
        "poll",
        "--cursor-file",
        "/tmp/pr.cursor",
        "--max-age-ms",
        "120000",
        "--heartbeat-ms",
        "15000",
        "--once",
        "--timeout",
        "300000",
        "--exec-mode",
        "stream",
        "--exec-timeout",
        "5000",
        "--",
        "fastexec",
        "daemon",
        "emit",
        "--stream",
    ])
    .unwrap();
    assert!(stream.oneshot);
    assert_eq!(stream.timeout, Some(300_000));
    assert!(matches!(
        stream.command,
        Command::Events {
            command: EventsCommand::Stream {
                ref server,
                ref event,
                mode: CliStreamMode::Poll,
                cursor_file: Some(_),
                max_age_ms: Some(120_000),
                heartbeat_ms: Some(15_000),
                once: true,
                exec_mode: CliExecMode::Stream,
                exec_timeout: Some(5_000),
                ref callback,
                ..
            }
        } if server == "github" && event == "pr.merged" && callback == &["fastexec", "daemon", "emit", "--stream"]
    ));

    // --cursor and --cursor-file must conflict.
    assert!(
        Cli::try_parse_from([
            "mcpcli",
            "events",
            "stream",
            "github",
            "pr.merged",
            "--cursor",
            "1:1",
            "--cursor-file",
            "/tmp/c",
        ])
        .is_err()
    );
}

#[test]
fn grep_cli_parsing_and_validation() {
    let parsed = Cli::try_parse_from([
        "mcpcli",
        "grep",
        "read",
        "--server",
        "alpha",
        "--server",
        "beta",
        "--connected-only",
        "--case-sensitive",
        "--limit",
        "25",
        "--refresh",
    ])
    .unwrap();
    assert!(matches!(
        parsed.command,
        Command::Grep {
            ref pattern,
            ref servers,
            connected_only: true,
            case_sensitive: true,
            limit: 25,
            refresh: true,
        } if pattern == "read" && servers == &["alpha", "beta"]
    ));

    let default_grep = Cli::try_parse_from(["mcpcli", "grep", "search"]).unwrap();
    assert!(matches!(
        default_grep.command,
        Command::Grep {
            limit: 50,
            connected_only: false,
            case_sensitive: false,
            refresh: false,
            ref servers,
            ..
        } if servers.is_empty()
    ));

    let temp = tempfile::tempdir().unwrap();
    let cfg_path = temp.path().join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "enabled_srv": {"transport": "stdio", "command": "echo"},
                "disabled_srv": {"transport": "stdio", "command": "echo", "enabled": false}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&cfg_path).unwrap();

    // Empty pattern -> exit 2
    let err = validate_grep_args(&default_grep, &loaded, "", &[], false, 50)
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "invalid_pattern");

    // Limit out of range (0 and 1001) -> exit 2
    for bad_limit in [0usize, 1001] {
        let err = validate_grep_args(&default_grep, &loaded, "x", &[], false, bad_limit)
            .unwrap_err()
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "invalid_limit");
    }

    // --connected-only + --oneshot conflict -> exit 2
    let oneshot_cli =
        Cli::try_parse_from(["mcpcli", "--oneshot", "grep", "x", "--connected-only"]).unwrap();
    let err = validate_grep_args(&oneshot_cli, &loaded, "x", &[], true, 50)
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "mode");

    // Unknown and disabled --server -> exit 2
    let err = validate_grep_args(&default_grep, &loaded, "x", &["missing".into()], false, 50)
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "unknown_server");

    let err = validate_grep_args(
        &default_grep,
        &loaded,
        "x",
        &["disabled_srv".into()],
        false,
        50,
    )
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "server_disabled");

    // Valid call passes
    validate_grep_args(
        &default_grep,
        &loaded,
        "x",
        &["enabled_srv".into()],
        false,
        1000,
    )
    .unwrap();
}

#[test]
fn resources_and_refresh_cli_parsing() {
    for cmd in ["resources", "resource"] {
        let list = Cli::try_parse_from(["mcpcli", cmd, "list", "srv"]).unwrap();
        assert!(matches!(
            list.command,
            Command::Resources {
                command: ResourcesCommand::List { ref server }
            } if server == "srv"
        ));

        let templates = Cli::try_parse_from(["mcpcli", cmd, "templates", "srv"]).unwrap();
        assert!(matches!(
            templates.command,
            Command::Resources {
                command: ResourcesCommand::Templates { ref server }
            } if server == "srv"
        ));

        let read = Cli::try_parse_from([
            "mcpcli",
            cmd,
            "read",
            "srv",
            "file:///doc.txt",
            "--inline-media",
        ])
        .unwrap();
        assert!(matches!(
            read.command,
            Command::Resources {
                command: ResourcesCommand::Read {
                    ref server,
                    ref uri,
                    inline_media: true,
                }
            } if server == "srv" && uri == "file:///doc.txt"
        ));
    }

    let tools = Cli::try_parse_from(["mcpcli", "tools", "srv", "--refresh"]).unwrap();
    assert!(matches!(
        tools.command,
        Command::Tools { refresh: true, .. }
    ));

    let inspect = Cli::try_parse_from(["mcpcli", "inspect", "srv", "t1", "--refresh"]).unwrap();
    assert!(matches!(
        inspect.command,
        Command::Inspect { refresh: true, .. }
    ));

    let call = Cli::try_parse_from(["mcpcli", "call", "srv", "t1", "--refresh"]).unwrap();
    assert!(matches!(call.command, Command::Call { refresh: true, .. }));
}

#[test]
fn auth_login_v09_flags_and_mutual_exclusions() {
    let m2m = Cli::try_parse_from([
        "mcpcli",
        "auth",
        "login",
        "remote",
        "--grant",
        "client-credentials",
        "--client-id",
        "cid-1",
        "--client-secret-stdin",
        "--token-endpoint",
        "https://auth.example/token",
        "--scope",
        "read",
    ])
    .unwrap();
    assert!(matches!(
        m2m.command,
        Command::Auth {
            command: AuthCommand::Login {
                ref server,
                grant: Some(CliOAuthGrantType::ClientCredentials),
                client_id: Some(ref cid),
                client_metadata_url: None,
                client_secret_stdin: true,
                token_endpoint: Some(ref te),
                ref scopes,
                ..
            }
        } if server == "remote"
            && cid == "cid-1"
            && te == "https://auth.example/token"
            && scopes == &["read"]
    ));

    let cimd = Cli::try_parse_from([
        "mcpcli",
        "auth",
        "login",
        "remote",
        "--grant",
        "authorization-code",
        "--client-metadata-url",
        "https://client.example/meta.json",
    ])
    .unwrap();
    assert!(matches!(
        cimd.command,
        Command::Auth {
            command: AuthCommand::Login {
                grant: Some(CliOAuthGrantType::AuthorizationCode),
                client_metadata_url: Some(ref url),
                client_id: None,
                client_name: None,
                ..
            }
        } if url == "https://client.example/meta.json"
    ));

    // Pairwise mutual exclusion: --client-id, --client-metadata-url, --client-name
    for conflict_args in [
        vec![
            "mcpcli",
            "auth",
            "login",
            "remote",
            "--client-id",
            "a",
            "--client-metadata-url",
            "https://client.example/meta.json",
        ],
        vec![
            "mcpcli",
            "auth",
            "login",
            "remote",
            "--client-id",
            "a",
            "--client-name",
            "my-cli",
        ],
        vec![
            "mcpcli",
            "auth",
            "login",
            "remote",
            "--client-metadata-url",
            "https://client.example/meta.json",
            "--client-name",
            "my-cli",
        ],
        // Plaintext --client-secret argv must not exist
        vec![
            "mcpcli",
            "auth",
            "login",
            "remote",
            "--client-secret",
            "leaky",
        ],
    ] {
        assert!(
            Cli::try_parse_from(conflict_args.clone()).is_err(),
            "expected parse error for {conflict_args:?}"
        );
    }
}

#[test]
fn global_json_flag_replaces_text_and_help_flags_do_not_expose_agents() {
    let default_cli = Cli::try_parse_from(["mcpcli", "catalog"]).unwrap();
    assert!(!default_cli.json);

    let json_before = Cli::try_parse_from(["mcpcli", "--json", "catalog"]).unwrap();
    assert!(json_before.json);

    let json_after = Cli::try_parse_from(["mcpcli", "catalog", "--json"]).unwrap();
    assert!(json_after.json);

    let text_err = Cli::try_parse_from(["mcpcli", "--text", "catalog"])
        .err()
        .expect("--text must be rejected");
    assert_eq!(text_err.exit_code(), 2);

    for help_args in [
        vec!["mcpcli", "--help"],
        vec!["mcpcli", "-h"],
        vec!["mcpcli", "--json", "--help"],
        vec!["mcpcli", "--config", "/nonexistent/mcpcli.json", "--help"],
    ] {
        let err = Cli::try_parse_from(help_args)
            .err()
            .expect("help flags should return DisplayHelp");
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert_eq!(err.exit_code(), 0);
        let rendered = err.to_string();
        assert!(!rendered.contains("Global AGENTS.md"));
        assert!(rendered.contains("Preview global AGENTS.md (when configured)"));
        assert!(rendered.contains("Search configured server and skill metadata offline"));
    }
}
