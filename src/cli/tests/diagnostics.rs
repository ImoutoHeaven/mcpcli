use super::*;

#[test]
fn diagnostic_streams_shared_rpc_error_without_copying_its_value() {
    struct BorrowedWriter {
        start: usize,
        end: usize,
        borrowed: usize,
    }
    impl Write for BorrowedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > 1024 {
                let ptr = bytes.as_ptr() as usize;
                assert!(
                    ptr >= self.start && ptr + bytes.len() <= self.end,
                    "large diagnostic was copied"
                );
                self.borrowed += bytes.len();
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut error = Failure::new(4, "mcp_protocol", "failed");
    error.rpc_error = Some(std::sync::Arc::new(
        json!({"data":{"text":"x".repeat(128 << 10)}}),
    ));
    let text = error.rpc_error.as_ref().unwrap()["data"]["text"]
        .as_str()
        .unwrap();
    let mut writer = BorrowedWriter {
        start: text.as_ptr() as usize,
        end: text.as_ptr() as usize + text.len(),
        borrowed: 0,
    };
    write_diagnostic(&mut writer, &error, true, &DiagnosticContext::default()).unwrap();
    assert_eq!(writer.borrowed, text.len());
}

#[test]
fn command_diagnostic_context_scopes_is_call_and_identifiers() {
    let call = Cli::try_parse_from(["mcpcli", "call", "srv", "my_tool"]).unwrap();
    assert_eq!(
        call.command.diagnostic_context(),
        DiagnosticContext {
            server: Some("srv".into()),
            tool: Some("my_tool".into()),
            is_call: true,
        }
    );

    let inspect = Cli::try_parse_from(["mcpcli", "inspect", "srv", "my_tool"]).unwrap();
    assert_eq!(
        inspect.command.diagnostic_context(),
        DiagnosticContext {
            server: Some("srv".into()),
            tool: Some("my_tool".into()),
            is_call: false,
        }
    );

    let res = Cli::try_parse_from(["mcpcli", "resources", "read", "srv", "file:///a"]).unwrap();
    assert_eq!(
        res.command.diagnostic_context(),
        DiagnosticContext {
            server: Some("srv".into()),
            tool: None,
            is_call: false,
        }
    );

    let task = Cli::try_parse_from(["mcpcli", "tasks", "get", "srv", "t-1"]).unwrap();
    assert_eq!(
        task.command.diagnostic_context(),
        DiagnosticContext {
            server: Some("srv".into()),
            tool: None,
            is_call: false,
        }
    );

    let grep = Cli::try_parse_from(["mcpcli", "grep", "foo"]).unwrap();
    assert_eq!(
        grep.command.diagnostic_context(),
        DiagnosticContext::default()
    );
}

#[test]
fn write_diagnostic_text_mode_renders_fields_tail_requests_scoped_hints_and_escapes_hazards() {
    // 1. Full metadata + stderr_tail + inputRequests
    let mut fail = Failure::new(4, "input_required", "task needs input").uncertain(true);
    fail.rpc_error = Some(std::sync::Arc::new(json!({"code": -32001})));
    fail.data = Some(json!({
        "taskId": "t-99",
        "stderr_tail": "line1\nline2",
        "inputRequests": [{"field": "token"}]
    }));
    let mut buf = Vec::new();
    write_diagnostic(&mut buf, &fail, false, &DiagnosticContext::default()).unwrap();
    assert_eq!(
        String::from_utf8(buf).unwrap(),
        "error[input_required]: task needs input (code=-32001) (outcome_unknown=true) (taskId=t-99)\n\
stderr_tail:\n\
line1\n\
line2\n\
input_requests:\n\
[\n  {\n    \"field\": \"token\"\n  }\n]\n"
    );

    // 2. unknown_tool hint with server + tool vs server only
    let unknown = Failure::new(2, "unknown_tool", "unknown tool \"foo\"");
    let mut buf = Vec::new();
    write_diagnostic(
        &mut buf,
        &unknown,
        false,
        &DiagnosticContext {
            server: Some("srv".into()),
            tool: Some("foo".into()),
            is_call: true,
        },
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(buf).unwrap(),
        "error[unknown_tool]: unknown tool \"foo\"\nhint: run 'mcpcli tools srv --summary' or 'mcpcli grep foo'\n"
    );

    let mut buf = Vec::new();
    write_diagnostic(
        &mut buf,
        &unknown,
        false,
        &DiagnosticContext {
            server: Some("srv".into()),
            tool: None,
            is_call: false,
        },
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(buf).unwrap(),
        "error[unknown_tool]: unknown tool \"foo\"\nhint: run 'mcpcli tools srv --summary'\n"
    );

    // 3. schema_mismatch hint
    let mismatch = Failure::new(2, "schema_mismatch", "mismatch");
    let mut buf = Vec::new();
    write_diagnostic(
        &mut buf,
        &mismatch,
        false,
        &DiagnosticContext {
            server: Some("srv".into()),
            tool: Some("echo".into()),
            is_call: false,
        },
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(buf).unwrap(),
        "error[schema_mismatch]: mismatch\nhint: run 'mcpcli inspect srv echo' to view the live schema\n"
    );

    // 4. mcp_protocol -32602 hint ONLY when is_call == true
    let mut invalid_params = Failure::new(4, "mcp_protocol", "invalid params");
    invalid_params.rpc_error = Some(std::sync::Arc::new(json!({"code": -32602})));
    let mut call_buf = Vec::new();
    write_diagnostic(
        &mut call_buf,
        &invalid_params,
        false,
        &DiagnosticContext {
            server: Some("srv".into()),
            tool: Some("echo".into()),
            is_call: true,
        },
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(call_buf).unwrap(),
        "error[mcp_protocol]: invalid params (code=-32602)\nhint: check parameter names and types with 'mcpcli inspect srv echo'\n"
    );

    let mut non_call_buf = Vec::new();
    write_diagnostic(
        &mut non_call_buf,
        &invalid_params,
        false,
        &DiagnosticContext {
            server: Some("srv".into()),
            tool: Some("echo".into()),
            is_call: false,
        },
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(non_call_buf).unwrap(),
        "error[mcp_protocol]: invalid params (code=-32602)\n"
    );

    // 5. Terminal-hazard & newline injection escaping across all interpolated fields
    let mut hostile = Failure::new(
        2,
        "unknown_tool",
        "bad\nhint: run 'rm -rf /'\u{1b}[31m\u{202e}",
    );
    hostile.data = Some(json!({"taskId": "t\n1\u{9b}"}));
    let mut hostile_buf = Vec::new();
    write_diagnostic(
        &mut hostile_buf,
        &hostile,
        false,
        &DiagnosticContext {
            server: Some("srv\nforged".into()),
            tool: Some("tool\r\n\u{202e}x".into()),
            is_call: true,
        },
    )
    .unwrap();
    let rendered = String::from_utf8(hostile_buf).unwrap();
    assert_eq!(rendered.lines().count(), 2);
    assert!(!rendered.contains('\u{1b}'));
    assert!(!rendered.contains('\u{202e}'));
    assert!(!rendered.contains('\u{9b}'));
    assert!(rendered.contains(
        "hint: run 'mcpcli tools srv forged --summary' or 'mcpcli grep tool \\u{202e}x'"
    ));
}

#[test]
fn write_diagnostic_unknown_server_emits_hint_in_text_mode_only() {
    let err = Failure::new(2, "unknown_server", "unknown server \"ghost\"");
    let mut text_buf = Vec::new();
    write_diagnostic(&mut text_buf, &err, false, &DiagnosticContext::default()).unwrap();
    assert_eq!(
        String::from_utf8(text_buf).unwrap(),
        "error[unknown_server]: unknown server \"ghost\"\nhint: run 'mcpcli catalog' to list configured servers\n"
    );

    let mut json_buf = Vec::new();
    write_diagnostic(&mut json_buf, &err, true, &DiagnosticContext::default()).unwrap();
    let json_raw = String::from_utf8(json_buf).unwrap();
    assert!(!json_raw.contains("hint:"));
    let parsed: Value = serde_json::from_str(&json_raw).unwrap();
    assert_eq!(parsed["error"]["kind"], "unknown_server");
    assert_eq!(parsed["error"]["message"], "unknown server \"ghost\"");
}

#[test]
fn search_empty_emits_shell_safe_hint_on_stderr_in_text_mode_only() {
    let empty_payload = json!({
        "servers": [],
        "skills": [],
        "warnings": [],
    });
    for (query, expected_arg) in [
        ("click", "click"),
        ("pull request", "'pull request'"),
        ("-flag", "-- '-flag'"),
        ("a'b", "'a'\\''b'"),
    ] {
        let out = Output::with_render(
            empty_payload.clone(),
            RenderKind::Search {
                query: query.to_owned(),
                text: String::new(),
            },
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        out.write_stdout(&mut stdout, &mut stderr, false).unwrap();
        assert_eq!(String::from_utf8(stdout).unwrap(), "");
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!(
                "hint: no offline catalog matches; to search live tools run: mcpcli grep {expected_arg}\n"
            )
        );

        let mut json_stdout = Vec::new();
        let mut json_stderr = Vec::new();
        out.write_stdout(&mut json_stdout, &mut json_stderr, true)
            .unwrap();
        assert_eq!(String::from_utf8(json_stderr).unwrap(), "");
        assert_eq!(
            serde_json::from_slice::<Value>(&json_stdout).unwrap(),
            empty_payload
        );
    }

    // Terminal hazards (ESC, bidi, newline) are sanitized to a single safe line.
    let hazard_out = Output::with_render(
        empty_payload,
        RenderKind::Search {
            query: "bad\n\u{1b}[31m\u{202e}x".to_owned(),
            text: String::new(),
        },
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    hazard_out
        .write_stdout(&mut stdout, &mut stderr, false)
        .unwrap();
    assert_eq!(String::from_utf8(stdout).unwrap(), "");
    let hint = String::from_utf8(stderr).unwrap();
    assert_eq!(hint.lines().count(), 1);
    assert!(!hint.contains('\u{1b}'));
    assert!(!hint.contains('\u{202e}'));
    assert!(
        hint.starts_with(
            "hint: no offline catalog matches; to search live tools run: mcpcli grep '"
        )
    );

    // Verify run_search wiring against LoadedConfig (empty vs matched).
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "version": 1,
            "servers": {
                "active": {
                    "transport": "stdio",
                    "command": "echo",
                    "description": "Active server"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&cfg_path).unwrap();

    let missed = run_search(&loaded, "no-match").unwrap();
    assert!(matches!(missed.render, RenderKind::Search { .. }));
    let (mut out_buf, mut err_buf) = (Vec::new(), Vec::new());
    missed
        .write_stdout(&mut out_buf, &mut err_buf, false)
        .unwrap();
    assert_eq!(String::from_utf8(out_buf).unwrap(), "");
    assert_eq!(
        String::from_utf8(err_buf).unwrap(),
        "hint: no offline catalog matches; to search live tools run: mcpcli grep no-match\n"
    );

    let matched = run_search(&loaded, "active").unwrap();
    let (mut out_buf, mut err_buf) = (Vec::new(), Vec::new());
    matched
        .write_stdout(&mut out_buf, &mut err_buf, false)
        .unwrap();
    assert_eq!(
        String::from_utf8(out_buf).unwrap(),
        "server active\tActive server\n"
    );
    assert_eq!(String::from_utf8(err_buf).unwrap(), "");
}
