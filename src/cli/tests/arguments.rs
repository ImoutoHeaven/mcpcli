use super::*;

#[tokio::test]
async fn argument_reads_and_parse_retain_the_source_value_owner() {
    let input = serde_json::to_string(&json!({"text":"ordinary ".repeat(256) + "\n"})).unwrap();
    let peak = input.len() * 2 + input::scratch_bytes(input.as_bytes());
    for limit in [peak - 1, peak] {
        let budget = ByteBudget::new(limit);
        let result = arguments(
            &Some(input.clone()),
            &None,
            false,
            Duration::from_secs(1),
            &budget,
        )
        .await;
        if limit < peak {
            assert_eq!(
                result.unwrap_err().downcast_ref::<Failure>().unwrap().kind,
                "memory_limit_exceeded"
            );
        } else {
            let arguments = result.unwrap();
            assert_eq!(arguments["text"], "ordinary ".repeat(256) + "\n");
            assert_eq!(budget.used(), input.len());
            drop(arguments);
        }
        assert_eq!(budget.used(), 0);
    }
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("arguments.json");
    std::fs::write(&file, &input).unwrap();
    let budget = ByteBudget::new(peak);
    let result = arguments(&None, &Some(file), false, Duration::from_secs(1), &budget)
        .await
        .unwrap();
    assert_eq!(budget.used(), input.len());
    drop(result);
    assert_eq!(budget.used(), 0);

    let budget = ByteBudget::new(64);
    let (mut sender, reader) = tokio::io::duplex(64);
    tokio::io::AsyncWriteExt::write_all(&mut sender, b"part")
        .await
        .unwrap();
    let mut reading = Box::pin(read_argument_bytes(reader, &budget));
    assert!(
        timeout(Duration::from_millis(10), &mut reading)
            .await
            .is_err()
    );
    assert_eq!(budget.used(), 4);
    drop(reading);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn raw_arguments_enforce_normalized_limit_and_release_budget() {
    let template = r#"{"value":1e2,"pad":""}"#;
    let encoded_template = r#"{"value":100.0,"pad":""}"#;
    for extra in [0, 1] {
        let source = template.replace(
            "\"\"",
            &format!(
                "\"{}\"",
                "x".repeat(ARGUMENT_LIMIT + extra - encoded_template.len())
            ),
        );
        assert!(source.len() < ARGUMENT_LIMIT);
        let budget = ByteBudget::new(8 << 20);
        let result = arguments(&Some(source), &None, false, Duration::from_secs(1), &budget).await;
        if extra == 0 {
            let result = result.unwrap();
            assert_eq!(result["value"], json!(100.0));
            assert_eq!(serde_json::to_vec(&*result).unwrap().len(), ARGUMENT_LIMIT);
            drop(result);
        } else {
            let failure = result.unwrap_err().downcast::<Failure>().unwrap();
            assert_eq!(failure.code, 2);
            assert_eq!(failure.kind, "arguments");
        }
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn expected_schema_limits_preserve_boundary_and_release_budget() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("schema.json");
    for template in [
        r#"{"type":"object","description":""}"#,
        r#"{"inputSchema":{"type":"object","description":""},"outputSchema":{"type":"object"}}"#,
    ] {
        for extra in [0, 1] {
            let source = template.replace(
                "\"\"",
                &format!(
                    "\"{}\"",
                    "x".repeat(MAX_SCHEMA_BYTES + extra - template.len())
                ),
            );
            assert_eq!(source.len(), MAX_SCHEMA_BYTES + extra);
            std::fs::write(&path, source).unwrap();
            for mode in [SchemaMode::Compatible, SchemaMode::Exact] {
                let budget = ByteBudget::new(8 << 20);
                let result = load_expected_schema(&path, mode, &budget).await;
                if extra == 0 {
                    let result = result.unwrap();
                    assert_eq!(
                        serde_json::to_vec(&result.user_schema()).unwrap().len(),
                        MAX_SCHEMA_BYTES
                    );
                    drop(result);
                } else {
                    let failure = result.unwrap_err().downcast::<Failure>().unwrap();
                    assert_eq!(failure.code, 2);
                    assert_eq!(failure.kind, "schema");
                }
                assert_eq!(budget.used(), 0);
            }
        }
    }

    let template = r#"{"type":"object","default":1e2,"description":""}"#;
    let encoded_template = r#"{"type":"object","default":100.0,"description":""}"#;
    let source = template.replace(
        "\"\"",
        &format!(
            "\"{}\"",
            "x".repeat(MAX_SCHEMA_BYTES + 1 - encoded_template.len())
        ),
    );
    assert!(source.len() < MAX_SCHEMA_BYTES);
    std::fs::write(&path, source).unwrap();
    let budget = ByteBudget::new(8 << 20);
    let failure = load_expected_schema(&path, SchemaMode::Compatible, &budget)
        .await
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(failure.code, 2);
    assert_eq!(failure.kind, "schema");
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn cli_argument_string_capacity_survives_reader_and_value_handoffs() {
    for exact in [false, true] {
        let mut cli = Cli::try_parse_from(["mcpcli", "call", "srv", "sample"]).unwrap();
        let mut text = String::with_capacity(512);
        text.push_str("{\"text\":\"ordinary\\ntext\"}");
        let capacity = text.capacity();
        let length = text.len();
        let peak = capacity + 2 * length + input::scratch_bytes(text.as_bytes());
        let Command::Call { args, .. } = &mut cli.command else {
            unreachable!()
        };
        *args = Some(text);
        let budget = ByteBudget::new(if exact { peak } else { peak - 1 });
        let cli = retain_cli_input(cli, &budget).unwrap();
        assert_eq!(budget.used(), capacity);
        let Command::Call { args, .. } = &cli.command else {
            unreachable!()
        };
        let parsed = arguments(args, &None, false, Duration::from_secs(1), &budget).await;
        if exact {
            let parsed = parsed.unwrap();
            assert_eq!(parsed["text"], "ordinary\ntext");
            assert_eq!(budget.used(), capacity + length);
            drop(parsed);
        } else {
            assert_eq!(
                parsed.unwrap_err().downcast_ref::<Failure>().unwrap().kind,
                "memory_limit_exceeded"
            );
        }
        assert_eq!(budget.used(), capacity);
        drop(cli);
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn client_secret_stdin_line_reader_enforces_bounds_and_sanitization() {
    assert_eq!(
        read_client_secret_line(&b"my-secret\nignored-second-line\n"[..])
            .await
            .unwrap(),
        "my-secret"
    );
    assert_eq!(
        read_client_secret_line(&b"win-secret\r\n"[..])
            .await
            .unwrap(),
        "win-secret"
    );
    let max_ok = format!("{}\r\n", "s".repeat(MAX_CLIENT_SECRET_BYTES));
    assert_eq!(
        read_client_secret_line(max_ok.as_bytes())
            .await
            .unwrap()
            .len(),
        MAX_CLIENT_SECRET_BYTES
    );

    let too_long = format!("{}\n", "s".repeat(MAX_CLIENT_SECRET_BYTES + 1));
    for bad in [
        &b""[..],
        &b"   \r\n"[..],
        &b"sec\0ret\n"[..],
        too_long.as_bytes(),
    ] {
        let err = read_client_secret_line(bad)
            .await
            .unwrap_err()
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "arguments");
    }
}

#[tokio::test]
async fn kv_cli_arguments_support_all_four_operators_and_release_budget() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("payload.txt");
    std::fs::write(&file_path, "file line 1\nfile line 2\n").unwrap();

    let budget = ByteBudget::new(1 << 20);
    let items: Vec<String> = vec![
        "id=12345".into(),
        "flag=true".into(),
        "user=@octocat".into(),
        "blank=".into(),
        "expr=a:=b@=c".into(),
        "-dash=ok".into(),
        "count:=42".into(),
        "ok:=true".into(),
        "empty:=null".into(),
        "list:=[1, 2]".into(),
        r#"obj:={"k":"v=1"}"#.into(),
        "stdin_body@=-".into(),
        format!("file_body@={}", file_path.display()),
    ];
    let stdin_data = b"hello from stdin\nline 2\n";
    let parsed = parse_kv_cli_arguments_with_stdin(
        &items,
        &stdin_data[..],
        Duration::from_secs(1),
        &budget,
        None,
    )
    .await
    .unwrap();

    assert_eq!(parsed["id"], json!("12345"));
    assert_eq!(parsed["flag"], json!("true"));
    assert_eq!(parsed["user"], json!("@octocat"));
    assert_eq!(parsed["blank"], json!(""));
    assert_eq!(parsed["expr"], json!("a:=b@=c"));
    assert_eq!(parsed["-dash"], json!("ok"));
    assert_eq!(parsed["count"], json!(42));
    assert_eq!(parsed["ok"], json!(true));
    assert_eq!(parsed["empty"], json!(null));
    assert_eq!(parsed["list"], json!([1, 2]));
    assert_eq!(parsed["obj"], json!({"k": "v=1"}));
    assert_eq!(parsed["stdin_body"], json!("hello from stdin\nline 2\n"));
    assert_eq!(parsed["file_body"], json!("file line 1\nfile line 2\n"));
    assert!(budget.used() > 0);
    drop(parsed);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn kv_cli_arguments_count_the_outer_object_in_the_depth_limit() {
    let budget = ByteBudget::new(1 << 20);
    for depth in [63, 64] {
        let value = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        let result = parse_kv_cli_arguments_with_stdin(
            &["kept=first".into(), format!("nested:={value}")],
            tokio::io::empty(),
            Duration::from_secs(1),
            &budget,
            None,
        )
        .await;
        if depth == 63 {
            let parsed = result.unwrap();
            assert_eq!(serde_json::to_string(&parsed["nested"]).unwrap(), value);
            input::parse(&serde_json::to_vec(&*parsed).unwrap()).unwrap();
            assert!(budget.used() > 0);
            drop(parsed);
        } else {
            let error = result.unwrap_err().downcast::<Failure>().unwrap();
            assert_eq!(error.code, 2);
            assert_eq!(error.kind, "arguments");
            assert!(error.message.contains("maximum nesting depth of 64"));
        }
        assert_eq!(budget.used(), 0, "budget leaked at depth {depth}");
    }
}

#[tokio::test]
async fn kv_cli_arguments_reject_invalid_json_duplicates_and_multiple_stdin() {
    let budget = ByteBudget::new(1 << 20);

    for bad_items in [
        vec!["no_sep".to_string()],
        vec!["=v".to_string()],
        vec![":=1".to_string()],
        vec!["@=-".to_string()],
        vec!["k:=".to_string()],
        vec!["k@=".to_string()],
        vec!["k:=plain_unquoted".to_string()],
        vec!["k:=18446744073709551616".to_string()],
        vec![r#"k:={"a":1,"a":2}"#.to_string()],
        vec!["k=1".to_string(), "k:=2".to_string()],
        vec!["a@=-".to_string(), "b@=-".to_string()],
    ] {
        let err = parse_kv_cli_arguments_with_stdin(
            &bad_items,
            tokio::io::empty(),
            Duration::from_secs(1),
            &budget,
            None,
        )
        .await
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
        assert_eq!(err.code, 2, "for {bad_items:?}");
        assert_eq!(err.kind, "arguments", "for {bad_items:?}");
        assert_eq!(budget.used(), 0, "budget leaked for {bad_items:?}");
    }

    // Duplicate @=- must fail immediately even when stdin never sends EOF.
    let (_tx, rx) = tokio::io::duplex(64);
    let err = parse_kv_cli_arguments_with_stdin(
        &["a@=-".to_string(), "b@=-".to_string()],
        rx,
        Duration::from_secs(5),
        &budget,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "arguments");
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn kv_cli_arguments_handle_empty_stdin_non_utf8_timeout_and_cancellation() {
    let budget = ByteBudget::new(1 << 20);

    // Empty stdin -> ""
    let parsed = parse_kv_cli_arguments_with_stdin(
        &["body@=-".to_string()],
        tokio::io::empty(),
        Duration::from_secs(1),
        &budget,
        None,
    )
    .await
    .unwrap();
    assert_eq!(parsed["body"], json!(""));
    drop(parsed);
    assert_eq!(budget.used(), 0);

    // Non-UTF-8 stdin -> exit 2
    let invalid_utf8: &[u8] = &[0xff, 0xfe, 0x00];
    let err = parse_kv_cli_arguments_with_stdin(
        &["body@=-".to_string()],
        invalid_utf8,
        Duration::from_secs(1),
        &budget,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "arguments");
    assert_eq!(budget.used(), 0);

    // Timeout reading stdin -> exit 5
    let (_tx, rx) = tokio::io::duplex(64);
    let err = parse_kv_cli_arguments_with_stdin(
        &["body@=-".to_string()],
        rx,
        Duration::from_millis(20),
        &budget,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 5);
    assert_eq!(err.kind, "timeout");
    assert_eq!(budget.used(), 0);

    // Cancelled via CancellationToken -> exit 130
    let (_tx, rx) = tokio::io::duplex(64);
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();
    let err = parse_kv_cli_arguments_with_stdin(
        &["body@=-".to_string()],
        rx,
        Duration::from_secs(5),
        &budget,
        Some(&cancel),
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 130);
    assert_eq!(err.kind, "cancelled");
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn kv_cli_arguments_reject_non_regular_files_and_non_utf8_files() {
    let dir = tempfile::tempdir().unwrap();
    let budget = ByteBudget::new(1 << 20);

    // Directory rejected
    let err = parse_kv_cli_arguments_with_stdin(
        &[format!("d@={}", dir.path().display())],
        tokio::io::empty(),
        Duration::from_secs(1),
        &budget,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "arguments");
    assert_eq!(budget.used(), 0);

    // Non-UTF-8 regular file rejected
    let bin_path = dir.path().join("bad.bin");
    std::fs::write(&bin_path, [0x80u8, 0xff, 0xfe]).unwrap();
    let err = parse_kv_cli_arguments_with_stdin(
        &[format!("f@={}", bin_path.display())],
        tokio::io::empty(),
        Duration::from_secs(1),
        &budget,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "arguments");
    assert_eq!(budget.used(), 0);

    // FIFO rejected without blocking (Unix)
    #[cfg(unix)]
    {
        let fifo_path = dir.path().join("pipe.fifo");
        let c_path = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        let err = parse_kv_cli_arguments_with_stdin(
            &[format!("p@={}", fifo_path.display())],
            tokio::io::empty(),
            Duration::from_secs(1),
            &budget,
            None,
        )
        .await
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "arguments");
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn kv_cli_arguments_enforce_cumulative_cap_and_allow_whitespace_heavy_json() {
    let dir = tempfile::tempdir().unwrap();
    let budget = ByteBudget::new(4 << 20);

    // Two 600 KiB files exceed cumulative 1 MiB cap -> rejected with exit 2.
    let f1 = dir.path().join("a.txt");
    let f2 = dir.path().join("b.txt");
    let chunk = "a".repeat(600 * 1024);
    std::fs::write(&f1, &chunk).unwrap();
    std::fs::write(&f2, &chunk).unwrap();
    let err = parse_kv_cli_arguments_with_stdin(
        &[
            format!("a@={}", f1.display()),
            format!("b@={}", f2.display()),
        ],
        tokio::io::empty(),
        Duration::from_secs(1),
        &budget,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "arguments");
    assert_eq!(budget.used(), 0);

    // Whitespace-heavy KEY:=VALUE whose serialized form is tiny must NOT be falsely rejected,
    // even when combined with a 600 KiB file (raw sum > 1 MiB, serialized sum < 1 MiB).
    let padded_json = format!("a:={}1{}", " ".repeat(600 * 1024), " ".repeat(100));
    let parsed = parse_kv_cli_arguments_with_stdin(
        &[padded_json, format!("b@={}", f1.display())],
        tokio::io::empty(),
        Duration::from_secs(1),
        &budget,
        None,
    )
    .await
    .unwrap();
    assert_eq!(parsed["a"], json!(1));
    assert_eq!(parsed["b"].as_str().unwrap().len(), 600 * 1024);
    drop(parsed);
    assert_eq!(budget.used(), 0);

    // Tight ByteBudget returns memory_limit_exceeded and leaks zero bytes.
    let tiny = ByteBudget::new(16);
    let err = parse_kv_cli_arguments_with_stdin(
        &[format!("b@={}", f1.display())],
        tokio::io::empty(),
        Duration::from_secs(1),
        &tiny,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 1);
    assert_eq!(err.kind, "memory_limit_exceeded");
    assert_eq!(tiny.used(), 0);

    // Oversized KEY=VALUE must exit 2 (arguments) even under a tight ByteBudget.
    let oversized_kv = format!("k={}", "x".repeat(mcpcli::ipc::ARGUMENT_LIMIT));
    let err = parse_kv_cli_arguments_with_stdin(
        &[oversized_kv],
        tokio::io::empty(),
        Duration::from_secs(1),
        &tiny,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "arguments");
    assert_eq!(tiny.used(), 0);
}

#[tokio::test]
async fn kv_cli_json_enforces_peak_budget_during_parse_and_shrinks_after() {
    let key = "payload";
    let compact = serde_json::to_string(&json!({"text": "x".repeat(512)})).unwrap();
    let raw = format!("{}{}", " ".repeat(256), compact);
    let item = format!("{key}:={raw}");
    let peak = key.len() + raw.len() + input::scratch_bytes(raw.as_bytes());
    let expected_retained = key.len() + compact.len();

    let below_peak = ByteBudget::new(peak - 1);
    let err = parse_kv_cli_arguments_with_stdin(
        std::slice::from_ref(&item),
        tokio::io::empty(),
        Duration::from_secs(1),
        &below_peak,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 1);
    assert_eq!(err.kind, "memory_limit_exceeded");
    assert_eq!(below_peak.used(), 0);

    let at_peak = ByteBudget::new(peak);
    let parsed = parse_kv_cli_arguments_with_stdin(
        &[item],
        tokio::io::empty(),
        Duration::from_secs(1),
        &at_peak,
        None,
    )
    .await
    .unwrap();
    assert_eq!(parsed[key], json!({"text": "x".repeat(512)}));
    assert_eq!(at_peak.used(), expected_retained);
    drop(parsed);
    assert_eq!(at_peak.used(), 0);
}

#[tokio::test]
async fn kv_cli_duplicate_key_with_stdin_fails_immediately_without_waiting() {
    let budget = ByteBudget::new(1 << 20);
    let (_tx, rx) = tokio::io::duplex(64);
    let err = timeout(
        Duration::from_millis(200),
        parse_kv_cli_arguments_with_stdin(
            &["a@=-".to_string(), "a=1".to_string()],
            rx,
            Duration::from_secs(5),
            &budget,
            None,
        ),
    )
    .await
    .expect("duplicate key check must not wait on stdin")
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "arguments");
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn kv_cli_json_escaping_expansion_exceeding_argument_limit_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("quotes.txt");
    // 600 KiB of '"' fits under the 1 MiB raw cap, but expands to > 1.2 MiB once JSON-escaped.
    std::fs::write(&file_path, "\"".repeat(600 * 1024)).unwrap();

    let budget = ByteBudget::new(4 << 20);
    let err = parse_kv_cli_arguments_with_stdin(
        &[format!("q@={}", file_path.display())],
        tokio::io::empty(),
        Duration::from_secs(1),
        &budget,
        None,
    )
    .await
    .unwrap_err()
    .downcast::<Failure>()
    .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "arguments");
    assert_eq!(budget.used(), 0);
}

#[test]
fn event_cursor_and_argument_sources_keep_separate_charges() {
    for action in ["poll", "stream"] {
        for with_args in [false, true] {
            let mut argv = vec![
                "mcpcli", "events", action, "srv", "notice", "--cursor", " token ",
            ];
            if with_args {
                argv.extend(["--args", "{}"]);
            }
            let mut cli = Cli::try_parse_from(argv).unwrap();
            let Command::Events {
                command:
                    EventsCommand::Poll {
                        cursor: Some(cursor),
                        args,
                        ..
                    }
                    | EventsCommand::Stream {
                        cursor: Some(cursor),
                        args,
                        ..
                    },
            } = &mut cli.command
            else {
                unreachable!()
            };
            cursor.reserve(512);
            let bytes = cursor.capacity() + args.as_ref().map_or(0, String::capacity);
            let budget = ByteBudget::new(bytes);
            let held = retain_cli_input(cli, &budget).unwrap();
            assert_eq!(budget.used(), bytes);
            let (cli, lease) = held.into_parts();
            drop(lease);
            assert_eq!(budget.used(), 0);
            let smaller = ByteBudget::new(bytes - 1);
            let err = retain_cli_input(cli, &smaller).err().unwrap();
            assert_eq!(err.kind, "memory_limit_exceeded");
            assert_eq!(smaller.used(), 0);
        }
    }
}

#[test]
fn event_cursor_copy_reserves_its_bytes_before_dispatch() {
    use super::super::input::copy_event_cursor;
    let token = " opaque 游标 ";
    for limit in [token.len() - 1, token.len()] {
        let budget = ByteBudget::new(limit);
        let mut lease = budget.empty_lease();
        assert_eq!(copy_event_cursor(None, &mut lease).unwrap(), None);
        assert_eq!(
            copy_event_cursor(Some(""), &mut lease).unwrap().as_deref(),
            Some("")
        );
        let copy = copy_event_cursor(Some(token), &mut lease);
        if limit < token.len() {
            assert_eq!(
                copy.unwrap_err().downcast_ref::<Failure>().unwrap().kind,
                "memory_limit_exceeded"
            );
            assert_eq!(budget.used(), 0);
        } else {
            let held = mcpcli::budget::Leased::new(copy.unwrap(), lease);
            assert_eq!(held.as_deref(), Some(token));
            assert_eq!(budget.used(), token.len());
            drop(held);
        }
        assert_eq!(budget.used(), 0);
    }
}
