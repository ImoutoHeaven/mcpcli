use super::args::{
    AuthCommand, Cli, CliExecMode, CliOAuthGrantType, CliStreamMode, Command, DaemonCommand,
    DiagnosticContext, EventsCommand, ResourcesCommand, SkillCommand, load as load_cli_config,
    validate_call_max_timeout,
};
use super::input::{
    MAX_CLIENT_SECRET_BYTES, arguments, load_expected_schema, parse_kv_cli_arguments_with_stdin,
    read_argument_bytes, read_client_secret_line, retain_cli_input,
};
use super::offline::{
    MAX_BRIEF_CHARS, brief, brief_preview, catalog, run_agents, run_local_skills, run_search,
    safe_path_slot,
};
use super::output::{
    MAX_STRUCTURED_DEDUP_BYTES, Output, RemoteOutput, RenderKind, project_tools, take_listed_tool,
    write_diagnostic, write_grep_text, write_remote_skill_read_text, write_resource_read_text,
    write_resource_templates_text, write_resources_list_text, write_server_text,
    write_task_get_text, write_text, write_tool_text, write_tools_text,
};
use super::remote::check_dispatch_budgets;
use super::resources::validate_grep_args;
use super::run;
use crate::entry;
use anyhow::Result;
use clap::{CommandFactory, Parser};
use mcpcli::{
    budget::ByteBudget,
    config::LoadedConfig,
    discovery::{self, safe_text, write_text_json},
    ipc::{ARGUMENT_LIMIT, Failure},
    json as input,
    schema::{MAX_SCHEMA_BYTES, SchemaMode},
};
use serde_json::{Value, json};
use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::time::timeout;

fn server_text(value: &Value) -> Result<String> {
    let mut bytes = Vec::new();
    write_server_text(&mut bytes, value)?;
    Ok(String::from_utf8(bytes)?)
}

fn tools_text(value: &Value) -> Result<String> {
    let mut bytes = Vec::new();
    write_tools_text(&mut bytes, value)?;
    Ok(String::from_utf8(bytes)?)
}

fn tool_text(result: &Value, inline_media: bool) -> String {
    let mut output = Vec::new();
    write_tool_text(&mut output, result, inline_media).unwrap();
    String::from_utf8(output).unwrap()
}

#[test]
fn tool_text_streams_large_borrowed_spans_and_normalizes_joined_crlf() {
    struct BorrowedWriter {
        start: usize,
        end: usize,
        borrowed: usize,
        written: usize,
    }
    impl Write for BorrowedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > 1024 {
                let ptr = bytes.as_ptr() as usize;
                assert!(
                    ptr >= self.start && ptr + bytes.len() <= self.end,
                    "large text was copied"
                );
                self.borrowed += bytes.len();
            }
            self.written += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let value = json!({"content": [{"type":"text", "text":"x".repeat(128 << 10)}]});
    let text = value["content"][0]["text"].as_str().unwrap();
    let mut writer = BorrowedWriter {
        start: text.as_ptr() as usize,
        end: text.as_ptr() as usize + text.len(),
        borrowed: 0,
        written: 0,
    };
    write_tool_text(&mut writer, &value, true).unwrap();
    assert_eq!(writer.borrowed, text.len());
    assert_eq!(writer.written, text.len() + 1);
    assert_eq!(
        tool_text(
            &json!({"content": [
                {"type":"text", "text":"first\r"}, {"type":"text", "text":"second\r\n"}
            ]}),
            true
        ),
        "first\nsecond\n"
    );
}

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
fn structured_and_fallback_text_streams_escape_c1_without_changing_json() {
    let structured = json!({"key\u{85}": "normal é😀\u{85}\u{9b}\n"});
    let expected = safe_text(&serde_json::to_string_pretty(&structured).unwrap());
    assert_eq!(
        tool_text(&json!({"structuredContent": structured}), true),
        format!("Structured content:\n{expected}\n")
    );
    let mut bytes = Vec::new();
    write_text_json(&mut bytes, &structured).unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), expected);
    let json = serde_json::to_vec(&structured).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&json).unwrap(), structured);
    assert_eq!(structured["key\u{85}"], "normal é😀\u{85}\u{9b}\n");
}

#[test]
fn empty_tool_text_blocks_preserve_structured_output_without_blank_lines() {
    for count in [1, 2] {
        let mut result = json!({
            "content": vec![json!({"type": "text", "text": ""}); count]
        });
        assert_eq!(tool_text(&result, true), "");
        result["structuredContent"] = json!({"answer": 42});
        assert_eq!(
            tool_text(&result, true),
            format!(
                "Structured content:\n{}\n",
                serde_json::to_string_pretty(&result["structuredContent"]).unwrap()
            )
        );
    }
    assert_eq!(
        tool_text(&json!({"content": [{"type": "text", "text": " \n"}]}), true),
        " \n"
    );
}

#[test]
fn tool_text_renders_saved_media_summary_and_ignores_remote_field_when_inline() {
    let saved = json!({
        "content": [
            {"type": "text", "text": "Read video"},
            {"type": "resource", "resource": {"uri": "file:///x.mp4", "mimeType": "video/mp4"}}
        ],
        "savedMedia": [{
            "contentIndex": 1,
            "kind": "resource",
            "savedPath": "/tmp/media/abc.mp4",
            "mimeType": "video/mp4",
            "bytes": 1234
        }]
    });
    let local = json!({"result": saved, "savedMedia": saved["savedMedia"]});
    assert_eq!(
        tool_text(&local, false),
        "Read video\nSaved resource [video/mp4] (1234 B): /tmp/media/abc.mp4\n"
    );
    // When --inline-media is set, remote savedMedia is ignored and resource blocks without
    // text/blob fall back to compact terminal-safe JSON instead of being dropped.
    let inline_rendered = tool_text(&saved, true);
    assert!(!inline_rendered.contains("Saved resource"));
    assert_eq!(
        inline_rendered,
        "Read video\n{\"resource\":{\"mimeType\":\"video/mp4\",\"uri\":\"file:///x.mp4\"},\"type\":\"resource\"}\n"
    );
}

#[test]
fn tool_text_renders_inline_text_resources_and_resource_links_without_omitted_warning() {
    let payload = json!({
        "content": [
            {"type": "text", "text": "Header"},
            {"type": "resource", "resource": {
                "uri": "file:///notes/todo.txt",
                "mimeType": "text/plain",
                "text": "line 1\r\nline 2"
            }},
            {"type": "resource_link", "uri": "https://example.test/spec.md", "name": "spec.md", "mimeType": "text/markdown"}
        ]
    });
    assert_eq!(
        tool_text(&payload, true),
        "Header\nResource [text/plain] file:///notes/todo.txt:\nline 1\nline 2\nResource link [text/markdown] spec.md: https://example.test/spec.md\n"
    );

    let auth_login = Cli::try_parse_from([
        "mcpcli",
        "auth",
        "login",
        "remote",
        "--scope",
        "mcp:read",
        "--scope",
        "mcp:write",
        "--client-id",
        "my-client",
        "--callback-port",
        "8765",
        "--callback-path",
        "/oauth/cb",
        "--no-browser",
    ])
    .unwrap();
    assert!(matches!(
        auth_login.command,
        Command::Auth {
            command: AuthCommand::Login {
                ref server,
                ref scopes,
                ref client_id,
                callback_port: Some(8765),
                ref callback_path,
                client_name: None,
                no_browser: true,
                ..
            }
        } if server == "remote"
            && scopes == &["mcp:read", "mcp:write"]
            && client_id.as_deref() == Some("my-client")
            && callback_path.as_deref() == Some("/oauth/cb")
    ));
    let auth_login_name = Cli::try_parse_from([
        "mcpcli",
        "auth",
        "login",
        "remote",
        "--client-name",
        "my-cli",
        "--no-browser",
    ])
    .unwrap();
    assert!(matches!(
        auth_login_name.command,
        Command::Auth {
            command: AuthCommand::Login {
                ref server,
                client_id: None,
                ref client_name,
                no_browser: true,
                ..
            }
        } if server == "remote" && client_name.as_deref() == Some("my-cli")
    ));
    assert!(
        Cli::try_parse_from(["mcpcli", "auth", "login", "remote", "--callback-port", "0"]).is_err()
    );
    assert!(Cli::try_parse_from(["mcpcli", "auth", "status"]).is_ok());
    assert!(Cli::try_parse_from(["mcpcli", "auth", "status", "remote"]).is_ok());
    assert!(Cli::try_parse_from(["mcpcli", "auth", "logout", "remote"]).is_ok());
}

#[test]
fn server_text_preserves_full_instruction_body() {
    let value = json!({
        "source":"initialize",
        "protocolVersion":"2025-11-25",
        "result":{
            "serverInfo":{"name":"sample","version":"1.0"},
            "capabilities":{"tools":{}},
            "instructions":"    first line\nsecond line  \n\n"
        }
    });
    let rendered = server_text(&value).unwrap();
    assert_eq!(
        rendered,
        "sample 1.0 (protocol 2025-11-25)\nCapabilities: tools\n\nInstructions:\n    first line\nsecond line  \n\n"
    );
    assert_eq!(
        value["result"]["instructions"],
        "    first line\nsecond line  \n\n"
    );
}

#[test]
fn tools_text_keeps_multiline_and_long_descriptions() {
    let description = format!("    first\n{}  ", "x".repeat(300));
    let tools =
        json!({"pages":[{"tools":[{"name":"sample","description":description,"inputSchema":{}}]}]});
    let rendered = tools_text(&tools).unwrap();
    assert_eq!(rendered, format!("sample\n{description}\n"));
}

#[test]
fn text_stdout_sanitizes_server_tools_and_call_results_without_changing_json() {
    let raw = " \tindented  \nnext\r\nbare\r\u{1b}\u{9b}\u{0}  \n\n";
    let server = json!({"result":{"instructions":raw}});
    let tools = json!({"pages":[{"tools":[{"name":"sample","description":raw}]}]});
    let call = json!({"content":[{"type":"text","text":raw}]});
    for rendered in [
        server_text(&server).unwrap(),
        tools_text(&tools).unwrap(),
        tool_text(&call, true),
    ] {
        let mut bytes = Vec::new();
        write_text(&mut bytes, &rendered).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.ends_with(" \tindented  \nnext\nbare\\r\\u{1b}\\u{9b}\\u{0}  \n\n"));
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
        );
    }
    assert_eq!(server["result"]["instructions"], raw);
    assert_eq!(tools["pages"][0]["tools"][0]["description"], raw);
    assert_eq!(call["content"][0]["text"], raw);
}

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

#[test]
fn noncall_text_borrows_payloads_and_inspect_moves_the_selected_value() {
    struct BorrowedWriter {
        ranges: Vec<std::ops::Range<usize>>,
        borrowed: usize,
    }
    impl Write for BorrowedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > 1024 {
                let start = bytes.as_ptr() as usize;
                assert!(
                    self.ranges
                        .iter()
                        .any(|range| range.start <= start && start + bytes.len() <= range.end),
                    "large text was copied"
                );
                self.borrowed += bytes.len();
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn ranges(value: &Value, output: &mut Vec<std::ops::Range<usize>>) {
        match value {
            Value::String(text) if text.len() > 1024 => {
                let start = text.as_ptr() as usize;
                output.push(start..start + text.len());
            }
            Value::Array(items) => {
                for item in items {
                    ranges(item, output);
                }
            }
            Value::Object(fields) => {
                for value in fields.values() {
                    ranges(value, output);
                }
            }
            _ => {}
        }
    }
    let server = json!({"result":{"instructions":"i".repeat(128 << 10)}});
    let tools =
        json!({"pages":[{"tools":[{"name":"sample", "description":"d".repeat(128 << 10)}]}]});
    let tool = json!({"name":"sample", "description":"d".repeat(128 << 10),
        "inputSchema":{"description":"s".repeat(128 << 10)}, "_meta":{"long":"m".repeat(128 << 10)}});
    for (kind, value) in [(0, &server), (1, &tools), (2, &tool)] {
        let mut writer = BorrowedWriter {
            ranges: Vec::new(),
            borrowed: 0,
        };
        ranges(value, &mut writer.ranges);
        let expected: usize = writer.ranges.iter().map(|range| range.len()).sum();
        match kind {
            0 => write_server_text(&mut writer, value).unwrap(),
            1 => write_tools_text(&mut writer, value).unwrap(),
            _ => discovery::write_tool(&mut writer, value).unwrap(),
        }
        assert_eq!(writer.borrowed, expected);
    }
    let mut pages = json!({"pages":[{"tools":[{"name":"other"}, tool]}]});
    let pointer = pages["pages"][0]["tools"][1]["description"]
        .as_str()
        .unwrap()
        .as_ptr();
    let selected = take_listed_tool(&mut pages, "sample").unwrap();
    assert_eq!(selected["description"].as_str().unwrap().as_ptr(), pointer);
    assert!(pages["pages"][0]["tools"][1].is_null());
    assert_eq!(selected["_meta"]["long"].as_str().unwrap().len(), 128 << 10);
}

#[test]
fn noncall_text_keeps_control_and_separator_semantics() {
    let tools = json!({"pages":[{"tools":[
        {"name":"first\r","description":"body\u{85}é\r"},
        {"name":"next"}
    ]}]});
    assert_eq!(tools_text(&tools).unwrap(), "first\nbody\\u{85}é\n\nnext\n");
    assert_eq!(
        tools_text(&json!({"pages":[{"tools":[{"name":""},{"name":""}]}]})).unwrap(),
        "\n\n"
    );
    assert_eq!(tools_text(&json!({"pages":[{"tools":[]}]})).unwrap(), "");
    let server = json!({"result":{"serverInfo":{"name":"é\u{85}"},"instructions":""}});
    assert!(
        server_text(&server)
            .unwrap()
            .ends_with("\n\nInstructions:\n")
    );
    assert!(server_text(&server).unwrap().contains("é\\u{85}"));
    assert_eq!(server["result"]["serverInfo"]["name"], "é\u{85}");
    let tool = json!({"name":"  name\tpart ", "description":"description\r",
        "inputSchema":{"title":"é\u{9b}"}, "extra":null});
    let mut text = Vec::new();
    discovery::write_tool(&mut text, &tool).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.starts_with("name part\n\ndescription\\r\n\nInput schema:\n"));
    assert!(text.contains("é\\u{9b}"));
    assert!(text.contains("\"extra\":null"));
    assert_eq!(tool["inputSchema"]["title"], "é\u{9b}");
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

#[test]
fn cleanup_failure_does_not_replace_known_tool_error_exit() {
    let mut output = Output::json(json!({"isError":true}));
    output.code = 3;
    let output = output.cleanup(Some(Failure::new(1, "cleanup", "cleanup failed")));
    assert_eq!(output.code, 3);
    assert_eq!(output.value, Some(json!({"isError":true})));
    assert_eq!(output.diagnostic.unwrap().kind, "cleanup");
}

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
fn write_tools_text_renders_flattened_tools_array() {
    let flat = json!({
        "tools": [
            {"name": "alpha", "description": "First line\nSecond line"},
            {"name": "beta"}
        ]
    });
    assert_eq!(
        tools_text(&flat).unwrap(),
        "alpha\nFirst line\nSecond line\n\nbeta\n"
    );
}

#[test]
fn tools_projection_moves_payloads_and_retains_new_description_lease() {
    for summary in [false, true] {
        let value = json!({"pages":[{"tools":[{
            "name":"sample", "description":"First line\nSecond line",
            "inputSchema":{"type":"object", "description":"s".repeat(64 << 10)},
            "annotations":{"note":"a".repeat(64 << 10)}
        }]}]});
        let annotation = value["pages"][0]["tools"][0]["annotations"]["note"]
            .as_str()
            .unwrap()
            .as_ptr();
        let schema = value["pages"][0]["tools"][0]["inputSchema"]["description"]
            .as_str()
            .unwrap()
            .as_ptr();
        let bytes = input::serialized_len(&value).unwrap();
        let budget = ByteBudget::new(bytes + 2 * 4 * 257);
        let source_lease = budget.try_acquire(bytes).unwrap();
        let remote = RemoteOutput {
            value,
            connection: None,
            inflight: None,
            lease: Some(source_lease),
        };
        let output = remote.into_output(|value| {
            let (value, lease) =
                project_tools(value, Some("SAMPLE"), summary, &budget)?.into_parts();
            Ok(Output::json(value).with_lease(Some(lease)))
        });
        assert_eq!(output.code, 0);
        let selected = &output.value.as_ref().unwrap()["tools"][0];
        assert_eq!(
            selected["annotations"]["note"].as_str().unwrap().as_ptr(),
            annotation
        );
        if summary {
            assert_eq!(selected["description"], "First line");
            assert!(selected.get("inputSchema").is_none());
            assert!(budget.used() > bytes);
        } else {
            assert_eq!(
                selected["inputSchema"]["description"]
                    .as_str()
                    .unwrap()
                    .as_ptr(),
                schema
            );
            assert_eq!(selected["description"], "First line\nSecond line");
            assert_eq!(budget.used(), bytes);
        }
        assert_eq!(output.lease.as_ref().unwrap().bytes(), budget.used());
        drop(output);
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn filtered_text_preserves_multiline_descriptions_while_summary_truncates() {
    let pages = json!({
        "pages": [{"tools": [{
            "name": "sample",
            "description": "\n First line \nSecond line",
            "inputSchema": {"type": "object"}
        }]}]
    });
    let budget = ByteBudget::new(1 << 20);
    let filtered = project_tools(pages.clone(), Some("sample"), false, &budget)
        .unwrap()
        .into_parts()
        .0;
    assert_eq!(
        tools_text(&filtered).unwrap(),
        "sample\n\n First line \nSecond line\n"
    );
    assert_eq!(
        tools_text(&pages).unwrap(),
        "sample\n\n First line \nSecond line\n"
    );

    let summarized = project_tools(pages, Some("sample"), true, &budget)
        .unwrap()
        .into_parts()
        .0;
    assert_eq!(tools_text(&summarized).unwrap(), "sample\nFirst line\n");
    assert_eq!(summarized["tools"][0]["description"], "First line");
    assert!(summarized["tools"][0].get("inputSchema").is_none());
}

#[test]
fn catalog_includes_enabled_flag_and_marks_disabled_in_text() {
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
                    "description": "Active server",
                    "timeout": 15
                },
                "off": {
                    "transport": "stdio",
                    "command": "~/nonexistent/bin",
                    "cwd": "/definitely/missing/dir",
                    "env": {"TOKEN": "${MISSING_SECRET_VAR}"},
                    "enabled": false,
                    "description": "Disabled server"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&cfg_path).unwrap();
    let out = catalog(&loaded).unwrap();
    let servers = out.value.as_ref().unwrap()["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 2);
    let active = servers.iter().find(|s| s["name"] == "active").unwrap();
    let off = servers.iter().find(|s| s["name"] == "off").unwrap();
    assert_eq!(active["enabled"], true);
    assert_eq!(off["enabled"], false);
    let RenderKind::PlainText(text) = out.render else {
        panic!("expected plain text render for catalog");
    };
    assert!(text.contains("server active\tActive server"));
    assert!(text.contains("server off [disabled]\tDisabled server"));

    let cli = Cli::try_parse_from(["mcpcli", "tools", "active"]).unwrap();
    assert_eq!(cli.timeout_secs_for(&loaded.config.servers["active"]), 15);
    let cli_override =
        Cli::try_parse_from(["mcpcli", "--timeout", "9", "tools", "active"]).unwrap();
    assert_eq!(
        cli_override.timeout_secs_for(&loaded.config.servers["active"]),
        9
    );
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
fn sub_millisecond_dispatch_budget_returns_exit_5_timeout() {
    let err = check_dispatch_budgets(
        Duration::from_millis(1000),
        None,
        Duration::from_micros(999_500),
    )
    .unwrap_err();
    assert_eq!(err.code, 5);
    assert_eq!(err.kind, "timeout");

    let hard_err = check_dispatch_budgets(
        Duration::from_secs(5),
        Some(Duration::from_millis(1000)),
        Duration::from_micros(999_999),
    )
    .unwrap_err();
    assert_eq!(hard_err.code, 5);
    assert_eq!(hard_err.kind, "timeout");

    let zero_err =
        check_dispatch_budgets(Duration::from_secs(1), None, Duration::from_secs(2)).unwrap_err();
    assert_eq!(zero_err.code, 5);
    assert_eq!(zero_err.kind, "timeout");

    let (rem, rem_hard) = check_dispatch_budgets(
        Duration::from_millis(1000),
        Some(Duration::from_millis(2000)),
        Duration::from_millis(999),
    )
    .unwrap();
    assert_eq!(rem, Duration::from_millis(1));
    assert_eq!(rem_hard, Some(Duration::from_millis(1001)));
}

#[test]
fn top_level_futures_stay_within_windows_stack_budget() {
    let cli = Cli::try_parse_from(["mcpcli", "catalog"]).unwrap();
    let uncertain = AtomicBool::new(false);
    let run_size = std::mem::size_of_val(&run(&cli, &uncertain, None));
    let entry_size = std::mem::size_of_val(&entry(cli));
    assert!(
        entry_size < 32 * 1024,
        "entry future is {entry_size} bytes; keep under 32 KiB for Windows 1 MiB stacks"
    );
    assert!(
        run_size < 64 * 1024,
        "run future is {run_size} bytes; keep under 64 KiB for Windows 1 MiB stacks"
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

#[test]
fn resources_and_grep_text_formatting() {
    let mut out = Vec::new();
    write_resources_list_text(
        &mut out,
        &json!({
            "pages": [
                {"resources": [
                    {"uri": "file:///a.txt", "name": "alpha", "mimeType": "text/plain"},
                    {"uri": "file:///b.bin", "name": "beta"}
                ]},
                {"resources": [
                    {"uri": "file:///c\x1b.txt", "name": "gamma\nline", "mimeType": "text/markdown"}
                ]}
            ]
        }),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "file:///a.txt\talpha [text/plain]\nfile:///b.bin\tbeta\nfile:///c\\u{1b}.txt\tgamma line [text/markdown]\n"
    );

    let mut out = Vec::new();
    write_resource_templates_text(
        &mut out,
        &json!({
            "pages": [
                {"resourceTemplates": [
                    {"uriTemplate": "file:///{path}", "name": "files", "mimeType": "application/octet-stream"},
                    {"uriTemplate": "mem:///{id}", "name": "memory"}
                ]}
            ]
        }),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "file:///{path}\tfiles [application/octet-stream]\nmem:///{id}\tmemory\n"
    );

    let mut out = Vec::new();
    write_resource_read_text(
        &mut out,
        &json!({
            "result": {
                "contents": [
                    {"uri": "file:///a.txt", "text": "hello\r"},
                    {"uri": "file:///b.png", "mimeType": "image/png"}
                ]
            },
            "savedMedia": [{
                "contentIndex": 1,
                "kind": "resource",
                "mimeType": "image/png",
                "bytes": 512,
                "savedPath": "/tmp/media/b.png"
            }]
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "hello\nSaved resource [image/png] (512 B): /tmp/media/b.png\n"
    );

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    write_grep_text(
        &mut stdout,
        &mut stderr,
        &json!({
            "pattern": "read",
            "matches": [
                {"server": "fs", "name": "read_file", "description": "Read a file", "annotations": {}}
            ],
            "errors": [
                {"server": "remote", "error": {"code": 4, "kind": "auth_required", "message": "login needed"}}
            ]
        }),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        "fs / read_file\tRead a file\n"
    );
    assert_eq!(
        String::from_utf8(stderr).unwrap(),
        "mcpcli: grep remote [auth_required]: login needed\n"
    );

    // Zero matches -> empty stdout
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    write_grep_text(
        &mut stdout,
        &mut stderr,
        &json!({"pattern": "none", "matches": [], "errors": []}),
    )
    .unwrap();
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());
}

#[tokio::test]
async fn oneshot_grep_and_client_secret_stdin_respect_interrupt() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "version": 1,
            "servers": {
                "remote": {
                    "transport": "http",
                    "url": "https://example.invalid/mcp"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let cfg_str = cfg_path.to_str().unwrap();
    let uncertain = AtomicBool::new(false);
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();

    let grep_cli =
        Cli::try_parse_from(["mcpcli", "--config", cfg_str, "--oneshot", "grep", "tool"]).unwrap();
    let grep_err = run(&grep_cli, &uncertain, Some(&cancel))
        .await
        .err()
        .expect("expected grep cancellation")
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(grep_err.code, 130);
    assert_eq!(grep_err.kind, "cancelled");
    assert_eq!(grep_err.message, "interrupted during grep");

    let login_cli = Cli::try_parse_from([
        "mcpcli",
        "--config",
        cfg_str,
        "auth",
        "login",
        "remote",
        "--grant",
        "client-credentials",
        "--client-secret-stdin",
    ])
    .unwrap();
    let login_err = run(&login_cli, &uncertain, Some(&cancel))
        .await
        .err()
        .expect("expected client secret stdin cancellation")
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(login_err.code, 130);
    assert_eq!(login_err.kind, "cancelled");
    assert_eq!(
        login_err.message,
        "interrupted while reading client secret from stdin"
    );
}

#[tokio::test]
async fn daemon_reload_cli_parsing_and_oneshot_rejection() {
    let basic = Cli::try_parse_from(["mcpcli", "daemon", "reload"]).unwrap();
    assert_eq!(basic.timeout, None);
    assert!(matches!(
        basic.command,
        Command::Daemon {
            command: DaemonCommand::Reload { force: false }
        }
    ));

    let forced = Cli::try_parse_from(["mcpcli", "daemon", "reload", "--force"]).unwrap();
    assert!(matches!(
        forced.command,
        Command::Daemon {
            command: DaemonCommand::Reload { force: true }
        }
    ));

    let timed = Cli::try_parse_from(["mcpcli", "--timeout", "25", "daemon", "reload"]).unwrap();
    assert_eq!(timed.timeout, Some(25));
    assert!(matches!(
        timed.command,
        Command::Daemon {
            command: DaemonCommand::Reload { force: false }
        }
    ));

    let oneshot = Cli::try_parse_from(["mcpcli", "--oneshot", "daemon", "reload"]).unwrap();
    let uncertain = AtomicBool::new(false);
    let err = run(&oneshot, &uncertain, None)
        .await
        .err()
        .expect("expected --oneshot daemon reload rejection")
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "mode");
}

#[tokio::test]
async fn daemon_reload_status_probe_detects_build_and_protocol_mismatch() {
    use super::remote::reload_daemon;
    use mcpcli::{ipc, platform, runtime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(all(unix, not(target_os = "android")))]
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(any(target_os = "android", windows))]
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    std::fs::write(&cfg_path, r#"{"version":1,"servers":{}}"#).unwrap();
    let root = dir.path().join("rt");
    let paths = runtime::Paths::with_root(cfg_path, "default", &root).unwrap();
    let _daemon_lock = runtime::Lock::try_acquire(&paths.daemon_lock())
        .unwrap()
        .expect("daemon lock must be free");
    let mut listener = platform::local::Listener::bind(paths.control_socket.as_os_str()).unwrap();
    platform::secure_endpoint(&paths.control_socket).unwrap();

    for (reply_protocol, reply_build, expected_code, expected_kind) in [
        (ipc::PROTOCOL, "old-pre-reload-build", 6, "daemon_mismatch"),
        (
            ipc::PROTOCOL - 1,
            paths.build.as_str(),
            6,
            "daemon_mismatch",
        ),
        (ipc::PROTOCOL, paths.build.as_str(), 4, "daemon_transport"),
    ] {
        let ns = paths.namespace.clone();
        let build = reply_build.to_owned();
        let server = tokio::spawn(async move {
            // 1. Accept Reload and immediately drop connection (simulates pre-reload daemon).
            let mut conn = listener.accept().await.unwrap();
            let mut hdr = [0u8; 4];
            conn.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_le_bytes(hdr) as usize;
            let mut body = vec![0u8; len];
            conn.read_exact(&mut body).await.unwrap();
            drop(conn);

            // 2. Accept follow-up Status probe and send synthetic response.
            let mut conn = listener.accept().await.unwrap();
            conn.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_le_bytes(hdr) as usize;
            let mut body = vec![0u8; len];
            conn.read_exact(&mut body).await.unwrap();
            let resp = ipc::Response {
                protocol: reply_protocol,
                namespace: ns,
                build,
                epoch: "mock-old".into(),
                result: Some(json!({"running": true})),
                error: None,
            };
            let payload = serde_json::to_vec(&resp).unwrap();
            conn.write_all(&(payload.len() as u32).to_le_bytes())
                .await
                .unwrap();
            conn.write_all(&payload).await.unwrap();
            conn.flush().await.unwrap();
            listener
        });

        let err = reload_daemon(&paths, false, Duration::from_secs(2))
            .await
            .err()
            .expect("expected reload failure")
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(err.code, expected_code);
        assert_eq!(err.kind, expected_kind);
        listener = server.await.unwrap();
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
fn server_text_renders_initialize_discover_and_sanitizes_fields() {
    // 2026-07-28 server/discover layout (_meta["io.modelcontextprotocol/serverInfo"])
    let discover = json!({
        "source": "server/discover",
        "result": {
            "protocolVersion": "2026-07-28",
            "capabilities": {
                "tools": {},
                "resources": {},
                "extensions": {}
            },
            "_meta": {
                "io.modelcontextprotocol/serverInfo": {
                    "name": "mock-2026\nspoof",
                    "version": "2.1\tbeta"
                }
            }
        }
    });
    assert_eq!(
        server_text(&discover).unwrap(),
        "mock-2026 spoof 2.1 beta (protocol 2026-07-28)\nCapabilities: extensions, resources, tools\n"
    );

    // Missing name falls back to <unnamed>; empty capabilities omitted; protocolVersion sanitized.
    let minimal = json!({
        "protocolVersion": "2025-11-25\u{202e}",
        "result": {
            "serverInfo": {"name": ""},
            "capabilities": {}
        }
    });
    assert_eq!(
        server_text(&minimal).unwrap(),
        "<unnamed> (protocol 2025-11-25\\u{202e})\n"
    );
}

#[test]
fn call_text_renders_lossless_structured_content_inline_media_and_unknown_blocks() {
    // Text without trailing newline + non-null structuredContent -> \n\nStructured content:\n
    let both_no_lf = json!({
        "content": [{"type": "text", "text": "summary"}],
        "structuredContent": {"ok": true}
    });
    assert_eq!(
        tool_text(&both_no_lf, true),
        "summary\n\nStructured content:\n{\n  \"ok\": true\n}\n"
    );

    // Text with trailing newline + non-null structuredContent -> \nStructured content:\n
    let both_with_lf = json!({
        "content": [{"type": "text", "text": "summary\n"}],
        "structuredContent": {"ok": true}
    });
    assert_eq!(
        tool_text(&both_with_lf, true),
        "summary\n\nStructured content:\n{\n  \"ok\": true\n}\n"
    );

    // Explicit structuredContent: null with no prior content -> Structured content:\nnull\n
    let null_only = json!({
        "content": [],
        "structuredContent": null
    });
    assert_eq!(tool_text(&null_only, true), "Structured content:\nnull\n");

    // Explicit structuredContent: null with prior text -> omitted
    let text_with_null = json!({
        "content": [{"type": "text", "text": "hello"}],
        "structuredContent": null
    });
    assert_eq!(tool_text(&text_with_null, true), "hello\n");

    // --inline-media renders placeholders for image, audio, and blob resource (with default mime & sanitization)
    // and compact JSON for unknown block types.
    let mixed_inline = json!({
        "content": [
            {"type": "image", "mimeType": "image/png", "data": "abcd1234"},
            {"type": "audio", "mimeType": "", "data": "xyz"},
            {"type": "resource", "resource": {"uri": "file:///a.bin", "mimeType": "application/pdf\nspoof", "blob": "123456"}},
            {"type": "custom_widget", "id": 7}
        ]
    });
    assert_eq!(
        tool_text(&mixed_inline, true),
        "[inline image image/png (8 base64 chars); pass --json for raw payload]\n\
[inline audio application/octet-stream (3 base64 chars); pass --json for raw payload]\n\
[inline resource application/pdf spoof (6 base64 chars); pass --json for raw payload]\n\
{\"id\":7,\"type\":\"custom_widget\"}\n"
    );
}

#[test]
fn task_get_resource_read_and_remote_skill_read_text_modes() {
    // 1. tasks get completed with tool result + savedMedia + structuredContent
    let mut out = Vec::new();
    write_task_get_text(
        &mut out,
        &json!({
            "taskId": "t-1",
            "status": "completed",
            "result": {
                "content": [
                    {"type": "text", "text": "done"},
                    {"type": "image", "mimeType": "image/png"}
                ],
                "structuredContent": {"count": 2}
            },
            "savedMedia": [{
                "contentIndex": 1,
                "kind": "image",
                "mimeType": "image/png",
                "bytes": 67,
                "savedPath": "/tmp/a.png"
            }]
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "task t-1 [completed]\n\ndone\nSaved image [image/png] (67 B): /tmp/a.png\n\nStructured content:\n{\n  \"count\": 2\n}\n"
    );

    // 2. tasks get completed with --inline-media
    let mut out_inline = Vec::new();
    write_task_get_text(
        &mut out_inline,
        &json!({
            "taskId": "t-2",
            "status": "completed",
            "result": {
                "content": [
                    {"type": "image", "mimeType": "image/png", "data": "QUJDRA=="}
                ]
            }
        }),
        true,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out_inline).unwrap(),
        "task t-2 [completed]\n\n[inline image image/png (8 base64 chars); pass --json for raw payload]\n"
    );

    // 3. tasks get completed with non-tool result -> fallback write_text_json
    let mut out_non_tool = Vec::new();
    write_task_get_text(
        &mut out_non_tool,
        &json!({
            "taskId": "t-3",
            "status": "completed",
            "result": {"plain": 123}
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out_non_tool).unwrap(),
        "task t-3 [completed]\n\n{\n  \"plain\": 123\n}\n"
    );

    // 4. tasks get failed & input_required preserve error / inputRequests
    let mut out_fail = Vec::new();
    write_task_get_text(
        &mut out_fail,
        &json!({
            "taskId": "t-f",
            "status": "failed",
            "statusMessage": "crashed",
            "error": {"code": -32000, "message": "boom"}
        }),
        false,
    )
    .unwrap();
    let fail_str = String::from_utf8(out_fail).unwrap();
    assert!(fail_str.starts_with("task t-f [failed]\ncrashed\n\n"));
    assert!(fail_str.contains("\"message\": \"boom\""));

    let mut out_input = Vec::new();
    write_task_get_text(
        &mut out_input,
        &json!({
            "taskId": "t-i",
            "status": "input_required",
            "inputRequests": [{"name": "confirm"}]
        }),
        false,
    )
    .unwrap();
    let input_str = String::from_utf8(out_input).unwrap();
    assert!(input_str.starts_with("task t-i [input_required]\n\n"));
    assert!(input_str.contains("\"confirm\""));

    // 5. resources read --inline-media emits placeholder instead of dropping blob
    let mut res_inline = Vec::new();
    write_resource_read_text(
        &mut res_inline,
        &json!({
            "contents": [
                {"uri": "file:///a.bin", "blob": "AAAA"}
            ]
        }),
        true,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(res_inline).unwrap(),
        "[inline resource application/octet-stream (4 base64 chars); pass --json for raw payload]\n"
    );

    // 6. skills read --server --inline-media emits placeholder for flat {"mimeType", "blob"}
    let mut skill_inline = Vec::new();
    write_remote_skill_read_text(
        &mut skill_inline,
        &json!({
            "server": "srv",
            "uri": "skill://team/demo/assets/pic.png",
            "mimeType": "image/png",
            "blob": "QUJDRA=="
        }),
        true,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(skill_inline).unwrap(),
        "[inline resource image/png (8 base64 chars); pass --json for raw payload]\n"
    );

    let mut skill_default_mime = Vec::new();
    write_remote_skill_read_text(
        &mut skill_default_mime,
        &json!({"mimeType": "", "blob": "AA"}),
        true,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(skill_default_mime).unwrap(),
        "[inline resource application/octet-stream (2 base64 chars); pass --json for raw payload]\n"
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

#[test]
fn daemon_and_reset_render_kinds_emit_compact_text_and_preserve_json() {
    let cases = [
        (
            RenderKind::DaemonStatus,
            json!({
                "running": true,
                "pid": 4242,
                "session": "default",
                "version": "0.12.0",
                "servers": {
                    "alpha": {"state": "connected", "calls": 3},
                    "beta": {"state": "busy"}
                }
            }),
            "daemon running (pid 4242, session default, version 0.12.0)\nservers:\n- alpha: connected (calls=3)\n- beta: busy\n",
        ),
        (
            RenderKind::DaemonStatus,
            json!({"running": false, "session": "default", "namespace": "ns"}),
            "daemon stopped (session default)\n",
        ),
        (
            RenderKind::DaemonStop,
            json!({"running": false, "stopped": true}),
            "daemon stopped\n",
        ),
        (
            RenderKind::DaemonStop,
            json!({"running": false, "stopped": false}),
            "daemon not running\n",
        ),
        (
            RenderKind::DaemonReload,
            json!({
                "reloaded": true,
                "added": ["peer"],
                "unchanged": ["state"]
            }),
            "daemon reloaded\nadded: peer\nunchanged: state\n",
        ),
        (
            RenderKind::DaemonReload,
            json!({
                "reloaded": false,
                "unchanged": ["state"]
            }),
            "daemon unchanged (config already up to date)\nunchanged: state\n",
        ),
        (
            RenderKind::ServerReset,
            json!({"server": "state", "reset": true, "state": "lazy"}),
            "reset state (state: lazy)\n",
        ),
    ];

    for (kind, payload, expected_text) in cases {
        let out = Output::with_render(payload.clone(), kind);
        let (mut text_out, mut text_err) = (Vec::new(), Vec::new());
        out.write_stdout(&mut text_out, &mut text_err, false)
            .unwrap();
        assert_eq!(String::from_utf8(text_out).unwrap(), expected_text);
        assert_eq!(String::from_utf8(text_err).unwrap(), "");

        let (mut json_out, mut json_err) = (Vec::new(), Vec::new());
        out.write_stdout(&mut json_out, &mut json_err, true)
            .unwrap();
        assert_eq!(String::from_utf8(json_err).unwrap(), "");
        assert_eq!(serde_json::from_slice::<Value>(&json_out).unwrap(), payload);
    }
}

#[test]
fn call_text_deduplicates_equal_single_json_text_and_structured_content() {
    // Compact object and array payloads (FastMCP / MCP SDK backwards-compat pattern).
    let obj = json!({
        "content": [{"type": "text", "text": r#"{"ok":true,"count":2}"#}],
        "structuredContent": {"ok": true, "count": 2}
    });
    assert_eq!(tool_text(&obj, true), "{\"ok\":true,\"count\":2}\n");

    let arr = json!({
        "content": [{"type": "text", "text": r#"["rust","mcp","cli"]"#}],
        "structuredContent": ["rust", "mcp", "cli"]
    });
    assert_eq!(tool_text(&arr, true), "[\"rust\",\"mcp\",\"cli\"]\n");

    // Different key order and surrounding whitespace still deduplicate losslessly.
    let reordered = json!({
        "content": [{"type": "text", "text": "  {\n  \"b\": 2,\n  \"a\": 1\n}\n"}],
        "structuredContent": {"a": 1, "b": 2}
    });
    assert_eq!(
        tool_text(&reordered, true),
        "  {\n  \"b\": 2,\n  \"a\": 1\n}\n"
    );

    // Matching signed negative zero deduplicates losslessly.
    let neg_zero = json!({
        "content": [{"type": "text", "text": r#"{"z":-0.0}"#}],
        "structuredContent": {"z": -0.0}
    });
    assert_eq!(tool_text(&neg_zero, true), "{\"z\":-0.0}\n");

    // --json preserves both content and structuredContent verbatim.
    let call_payload = json!({"result": obj, "savedMedia": []});
    let out = Output::with_render(
        call_payload.clone(),
        RenderKind::Call {
            inline_media: false,
        },
    );
    let (mut json_out, mut json_err) = (Vec::new(), Vec::new());
    out.write_stdout(&mut json_out, &mut json_err, true)
        .unwrap();
    assert_eq!(String::from_utf8(json_err).unwrap(), "");
    assert_eq!(
        serde_json::from_slice::<Value>(&json_out).unwrap(),
        call_payload
    );
}

#[test]
fn call_text_preserves_structured_content_when_dedup_preconditions_fail() {
    let oversized = format!("\"{}\"", "a".repeat(MAX_STRUCTURED_DEDUP_BYTES));
    let oversized_str = "a".repeat(MAX_STRUCTURED_DEDUP_BYTES);
    let cases = [
        // Unequal values
        json!({
            "content": [{"type": "text", "text": r#"{"a":1}"#}],
            "structuredContent": {"a": 2}
        }),
        // Integer vs float distinction (1 vs 1.0)
        json!({
            "content": [{"type": "text", "text": r#"{"n":1}"#}],
            "structuredContent": {"n": 1.0}
        }),
        // Signed zero distinction (0.0 vs -0.0 and -0 vs 0.0)
        json!({
            "content": [{"type": "text", "text": r#"{"z":0.0}"#}],
            "structuredContent": {"z": -0.0}
        }),
        json!({
            "content": [{"type": "text", "text": r#"{"z":-0}"#}],
            "structuredContent": {"z": 0.0}
        }),
        // Duplicate object keys in text
        json!({
            "content": [{"type": "text", "text": r#"{"a":1,"a":2}"#}],
            "structuredContent": {"a": 2}
        }),
        // Prose / non-JSON text
        json!({
            "content": [{"type": "text", "text": "summary"}],
            "structuredContent": {"ok": true}
        }),
        // Trailing data after JSON
        json!({
            "content": [{"type": "text", "text": r#"{"a":1} trailing"#}],
            "structuredContent": {"a": 1}
        }),
        // Exceeds MAX_STRUCTURED_DEDUP_BYTES
        json!({
            "content": [{"type": "text", "text": oversized}],
            "structuredContent": oversized_str
        }),
        // Multiple text blocks
        json!({
            "content": [
                {"type": "text", "text": r#"{"a":1}"#},
                {"type": "text", "text": r#"{"a":1}"#}
            ],
            "structuredContent": {"a": 1}
        }),
    ];
    for case in cases {
        let rendered = tool_text(&case, true);
        assert!(
            rendered.contains("\n\nStructured content:\n"),
            "expected structuredContent to be preserved for {case:?}, got {rendered:?}"
        );
    }

    // Text + saved media must not merge even when text equals structuredContent.
    let with_saved = json!({
        "result": {
            "content": [
                {"type": "text", "text": r#"{"ok":true}"#},
                {"type": "image", "mimeType": "image/png"}
            ],
            "structuredContent": {"ok": true}
        },
        "savedMedia": [{
            "contentIndex": 1,
            "kind": "image",
            "mimeType": "image/png",
            "bytes": 3,
            "savedPath": "/tmp/a.png"
        }]
    });
    let rendered = tool_text(&with_saved, false);
    assert!(rendered.contains("Saved image [image/png] (3 B): /tmp/a.png"));
    assert!(rendered.contains("\n\nStructured content:\n{\n  \"ok\": true\n}\n"));

    // Malformed type: "text" block (non-string text) renders as compact JSON and prevents dedup.
    let malformed_text = json!({
        "content": [
            {"type": "text", "text": 123},
            {"type": "text", "text": r#"{"a":1}"#}
        ],
        "structuredContent": {"a": 1}
    });
    assert_eq!(
        tool_text(&malformed_text, true),
        "{\"text\":123,\"type\":\"text\"}\n{\"a\":1}\n\nStructured content:\n{\n  \"a\": 1\n}\n"
    );
}

#[test]
fn task_get_deduplicates_equal_structured_content_without_leaking_to_result_fields() {
    // Without extra top-level result fields.
    let mut plain = Vec::new();
    write_task_get_text(
        &mut plain,
        &json!({
            "taskId": "t-dedup-1",
            "status": "completed",
            "result": {
                "content": [{"type": "text", "text": r#"{"tags":["a","b"]}"#}],
                "structuredContent": {"tags": ["a", "b"]}
            }
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(plain).unwrap(),
        "task t-dedup-1 [completed]\n\n{\"tags\":[\"a\",\"b\"]}\n"
    );

    // With extra top-level result field (_meta): structuredContent must stay excluded from Result fields.
    let mut with_meta = Vec::new();
    write_task_get_text(
        &mut with_meta,
        &json!({
            "taskId": "t-dedup-2",
            "status": "completed",
            "result": {
                "content": [{"type": "text", "text": r#"{"tags":["a","b"]}"#}],
                "structuredContent": {"tags": ["a", "b"]},
                "_meta": {"trace": "abc"}
            }
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(with_meta).unwrap(),
        "task t-dedup-2 [completed]\n\n{\"tags\":[\"a\",\"b\"]}\n\nResult fields:\n{\n  \"_meta\": {\n    \"trace\": \"abc\"\n  }\n}\n"
    );

    // text: "null" + structuredContent: null merges without emitting Result fields.
    let mut null_merged = Vec::new();
    write_task_get_text(
        &mut null_merged,
        &json!({
            "taskId": "t-dedup-null",
            "status": "completed",
            "result": {
                "content": [{"type": "text", "text": "null"}],
                "structuredContent": null
            }
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(null_merged).unwrap(),
        "task t-dedup-null [completed]\n\nnull\n"
    );

    // Non-null prose text + structuredContent: null still preserves structuredContent in Result fields.
    let mut null_preserved = Vec::new();
    write_task_get_text(
        &mut null_preserved,
        &json!({
            "taskId": "t-keep-null",
            "status": "completed",
            "result": {
                "content": [{"type": "text", "text": "done"}],
                "structuredContent": null
            }
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(null_preserved).unwrap(),
        "task t-keep-null [completed]\n\ndone\n\nResult fields:\n{\n  \"structuredContent\": null\n}\n"
    );
}

fn legacy_brief_reference(value: &str, max_chars: usize) -> String {
    let line = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = line.chars();
    let mut result: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        result.push('…');
    }
    result
}

#[test]
fn brief_preview_matches_legacy_brief_and_bounds_work() {
    assert_eq!(MAX_BRIEF_CHARS, 240);
    assert_eq!(brief_preview("", 0), (String::new(), false));
    assert_eq!(
        brief_preview("   \r\n\t\x0b\x0c\u{0085}\u{2028}\u{2029}", 0),
        (String::new(), false)
    );
    assert_eq!(brief_preview("", 240), (String::new(), false));
    assert_eq!(brief_preview("   \n\t  ", 240), (String::new(), false));
    assert_eq!(brief_preview("a", 0), ("…".to_owned(), true));
    assert_eq!(brief_preview("  a", 0), ("…".to_owned(), true));

    assert_eq!(brief_preview("hello     ", 5), ("hello".to_owned(), false));
    assert_eq!(brief_preview("hello world", 5), ("hello…".to_owned(), true));
    assert_eq!(
        brief_preview("hello world", 6),
        ("hello …".to_owned(), true)
    );
    assert_eq!(
        brief_preview("one\r\ntwo\tthree\u{2028}four\u{2029}five", 240),
        ("one two three four five".to_owned(), false)
    );

    let exact_240 = "a".repeat(240);
    assert_eq!(brief_preview(&exact_240, 240), (exact_240.clone(), false));
    assert_eq!(brief(&exact_240), exact_240);

    let over_240 = "a".repeat(241);
    let (preview_241, trunc_241) = brief_preview(&over_240, 240);
    assert!(trunc_241);
    assert_eq!(preview_241, format!("{}…", "a".repeat(240)));
    assert_eq!(preview_241.chars().count(), 241);

    let emojis = "😀".repeat(241);
    let (emoji_preview, emoji_trunc) = brief_preview(&emojis, 240);
    assert!(emoji_trunc);
    assert_eq!(emoji_preview.chars().count(), 241);
    assert!(emoji_preview.ends_with('…'));

    for sample in [
        "",
        "   ",
        "hello     ",
        "hello world",
        "  lead \t\r\n mid\u{2028}tail\u{2029}  ",
        &"x".repeat(240),
        &"x".repeat(241),
        &format!("{} {}", "😀".repeat(120), "🦀".repeat(130)),
    ] {
        for max in [1, 5, 6, 12, 240] {
            assert_eq!(
                brief_preview(sample, max).0,
                legacy_brief_reference(sample, max),
                "sample={sample:?} max={max}"
            );
        }
    }

    let huge_spaceless = "x".repeat(1 << 20);
    let (huge_preview, huge_trunc) = brief_preview(&huge_spaceless, 240);
    assert!(huge_trunc);
    assert_eq!(huge_preview.chars().count(), 241);
    assert!(huge_preview.ends_with('…'));
}

#[test]
fn safe_path_slot_escapes_hazards_and_preserves_spaces_and_backslashes() {
    use std::path::Path;

    assert_eq!(
        safe_path_slot(Path::new(
            "dir\r\nspoof\t\x1b\u{202e}\u{2028}\u{2029}/AGENTS.md"
        )),
        "dir\\r\\nspoof\\t\\u{1b}\\u{202e}\\u{2028}\\u{2029}/AGENTS.md"
    );
    assert_eq!(
        safe_path_slot(Path::new("dir\rspoof/AGENTS.md")),
        "dir\\rspoof/AGENTS.md"
    );
    assert_eq!(
        safe_path_slot(Path::new("dir\nspoof/AGENTS.md")),
        "dir\\nspoof/AGENTS.md"
    );
    assert_eq!(
        safe_path_slot(Path::new(r"C:\Program Files\my dir\AGENTS.md")),
        r"C:\Program Files\my dir\AGENTS.md"
    );
}

#[test]
fn run_local_skills_show_and_files_use_safe_path_slot_in_text_mode() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    let skill_root = dir.path().join("my skills");
    let skill_dir = skill_root.join("space-skill");
    let sub_dir = skill_dir.join("sub dir");
    std::fs::create_dir_all(&sub_dir).unwrap();
    std::fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: space-skill\ndescription: Skill with spaces\n---\nBody line\n",
    )
    .unwrap();
    std::fs::write(sub_dir.join("my file.txt"), "hello").unwrap();

    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "version": 1,
            "servers": {},
            "skills": [skill_root]
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&cfg_path).unwrap();
    let canonical_skill_dir = skill_dir.canonicalize().unwrap();

    let show_out = run_local_skills(
        &loaded,
        &SkillCommand::Show {
            server: None,
            name: "space-skill".to_owned(),
        },
    )
    .unwrap();
    let (show_text, _) = render_output_pair(&show_out, false);
    assert_eq!(
        show_text,
        format!(
            "Base directory: {}\n\n---\nname: space-skill\ndescription: Skill with spaces\n---\nBody line\n",
            safe_path_slot(&canonical_skill_dir)
        )
    );

    let files_out = run_local_skills(
        &loaded,
        &SkillCommand::Files {
            server: None,
            dir: None,
            name: "space-skill".to_owned(),
        },
    )
    .unwrap();
    let (files_text, _) = render_output_pair(&files_out, false);
    assert_eq!(files_text, "sub dir/my file.txt\n");
}

#[cfg(unix)]
#[test]
fn run_local_skills_show_and_files_escape_newlines_and_hazards_in_paths() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    let skill_root = dir.path().join("skills\r\n\t\x1b\u{2028}root");
    let skill_dir = skill_root.join("hazard-skill");
    std::fs::create_dir_all(&skill_dir).unwrap();
    std::fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: hazard-skill\ndescription: Hazard path skill\n---\nBody\n",
    )
    .unwrap();
    let hazard_file = "note\r\n\t\x1b\u{2028}.txt";
    std::fs::write(skill_dir.join(hazard_file), "data").unwrap();

    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "version": 1,
            "servers": {},
            "skills": [skill_root]
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&cfg_path).unwrap();
    let canonical_skill_dir = skill_dir.canonicalize().unwrap();

    let show_out = run_local_skills(
        &loaded,
        &SkillCommand::Show {
            server: None,
            name: "hazard-skill".to_owned(),
        },
    )
    .unwrap();
    let (show_text, _) = render_output_pair(&show_out, false);
    let expected_root = safe_path_slot(&canonical_skill_dir);
    assert!(!expected_root.contains('\n'));
    assert!(!expected_root.contains('\r'));
    assert!(!expected_root.contains('\x1b'));
    assert_eq!(
        show_text,
        format!(
            "Base directory: {expected_root}\n\n---\nname: hazard-skill\ndescription: Hazard path skill\n---\nBody\n"
        )
    );
    let (show_json, _) = render_output_pair(&show_out, true);
    let show_parsed: Value = serde_json::from_str(&show_json).unwrap();
    assert_eq!(
        show_parsed["root"],
        canonical_skill_dir.to_string_lossy().as_ref()
    );

    let files_out = run_local_skills(
        &loaded,
        &SkillCommand::Files {
            server: None,
            dir: None,
            name: "hazard-skill".to_owned(),
        },
    )
    .unwrap();
    let (files_text, _) = render_output_pair(&files_out, false);
    assert_eq!(files_text, "note\\r\\n\\t\\u{1b}\\u{2028}.txt\n");
    let (files_json, _) = render_output_pair(&files_out, true);
    let files_parsed: Value = serde_json::from_str(&files_json).unwrap();
    assert_eq!(files_parsed["files"], json!([hazard_file]));
}

fn render_output_pair(out: &Output, json_output: bool) -> (String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    out.write_stdout(&mut stdout, &mut stderr, json_output)
        .unwrap();
    (
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn catalog_progressive_disclosure_text_and_json_contracts() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    let agents_path = dir.path().join("AGENTS.md");
    let skill_root = dir.path().join("skills");
    let skill_dir = skill_root.join("alpha-skill");
    std::fs::create_dir_all(&skill_dir).unwrap();
    std::fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: alpha-skill\ndescription: Local helper skill\n---\nBody\n",
    )
    .unwrap();

    // 1. Unconfigured agents, no servers/skills -> null in JSON, empty stdout in text.
    std::fs::write(&cfg_path, r#"{"version":1,"servers":{}}"#).unwrap();
    let unconfigured = LoadedConfig::load(&cfg_path).unwrap();
    let out = catalog(&unconfigured).unwrap();
    assert_eq!(
        render_output_pair(&out, false),
        (String::new(), String::new())
    );
    let (json_out, json_err) = render_output_pair(&out, true);
    assert!(json_err.is_empty());
    let parsed: Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(
        parsed,
        json!({"agents": null, "servers": [], "skills": [], "warnings": []})
    );

    // Configure agents + one server + one skill for subsequent checks.
    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "version": 1,
            "agents": agents_path,
            "servers": {
                "srv": {
                    "transport": "stdio",
                    "command": "echo",
                    "description": "Server desc"
                }
            },
            "skills": [skill_root]
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&cfg_path).unwrap();
    std::fs::write(&agents_path, "").unwrap();
    let canonical_agents = agents_path.canonicalize().unwrap();

    // 2. Empty, BOM-only, and BOM+whitespace-only -> preview: "", truncated: false, no hint.
    for raw in ["", "\u{feff}", "\u{feff} \r\n\t\u{2028}"] {
        std::fs::write(&agents_path, raw).unwrap();
        let out = catalog(&loaded).unwrap();
        let (text_out, _) = render_output_pair(&out, false);
        let expected_path = safe_path_slot(&canonical_agents);
        assert_eq!(
            text_out,
            format!(
                "agents {expected_path}\nserver srv\tServer desc\nskill alpha-skill\tLocal helper skill\n"
            )
        );
        let (json_out, _) = render_output_pair(&out, true);
        let parsed: Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(
            parsed["agents"],
            json!({
                "path": canonical_agents,
                "preview": "",
                "truncated": false
            })
        );
        assert!(parsed["agents"].get("content").is_none());
        assert!(parsed["agents"].get("hint").is_none());
    }

    // 3. BOM-prefixed non-empty -> BOM stripped in catalog preview, preserved verbatim in run_agents.
    let bom_body = "\u{feff}# Global\r\nShort\tinstructions";
    std::fs::write(&agents_path, bom_body).unwrap();
    let cat_out = catalog(&loaded).unwrap();
    let (text_out, _) = render_output_pair(&cat_out, false);
    let expected_path = safe_path_slot(&canonical_agents);
    assert_eq!(
        text_out,
        format!(
            "agents {expected_path}\t# Global Short instructions\trun 'mcpcli agents' to read full global AGENTS.md if you have not read it yet\nserver srv\tServer desc\nskill alpha-skill\tLocal helper skill\n"
        )
    );
    let (json_out, _) = render_output_pair(&cat_out, true);
    let parsed: Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(
        parsed["agents"],
        json!({
            "path": canonical_agents,
            "preview": "# Global Short instructions",
            "truncated": false
        })
    );
    assert!(parsed["agents"].get("content").is_none());
    assert!(parsed["agents"].get("hint").is_none());

    let agents_out = run_agents(&loaded).unwrap();
    let (agents_json, _) = render_output_pair(&agents_out, true);
    let agents_parsed: Value = serde_json::from_str(&agents_json).unwrap();
    assert_eq!(agents_parsed["agents"]["content"], bom_body);
    let (agents_text, _) = render_output_pair(&agents_out, false);
    assert_eq!(agents_text, "\u{feff}# Global\nShort\tinstructions\n");

    // 4. Long (> 240 chars) -> truncated: true, preview ends with '…' (241 chars).
    let long_body = format!("{} tail", "w".repeat(250));
    std::fs::write(&agents_path, &long_body).unwrap();
    let long_out = catalog(&loaded).unwrap();
    let (long_json, _) = render_output_pair(&long_out, true);
    let long_parsed: Value = serde_json::from_str(&long_json).unwrap();
    assert_eq!(long_parsed["agents"]["truncated"], true);
    let preview = long_parsed["agents"]["preview"].as_str().unwrap();
    assert_eq!(preview.chars().count(), 241);
    assert!(preview.ends_with('…'));
    assert!(long_parsed["agents"].get("content").is_none());

    // 5. Non-whitespace terminal hazards raw in JSON preview, escaped in text stdout.
    let hazard_body = "Spoof\rGuard\r\x1b[31mred\u{202e}bidi";
    std::fs::write(&agents_path, hazard_body).unwrap();
    let hazard_out = catalog(&loaded).unwrap();
    let (hazard_json, _) = render_output_pair(&hazard_out, true);
    let hazard_parsed: Value = serde_json::from_str(&hazard_json).unwrap();
    assert_eq!(
        hazard_parsed["agents"]["preview"],
        "Spoof Guard \x1b[31mred\u{202e}bidi"
    );
    let (hazard_text, _) = render_output_pair(&hazard_out, false);
    let first_line = hazard_text.lines().next().unwrap();
    assert!(!first_line.contains('\x1b'));
    assert!(!first_line.contains('\u{202e}'));
    assert!(first_line.contains("Spoof Guard \\u{1b}[31mred\\u{202e}bidi"));
    assert!(first_line.ends_with(
        "\trun 'mcpcli agents' to read full global AGENTS.md if you have not read it yet"
    ));

    // 6. agents::load error precedence before skill discovery (failing skills root must not shadow agents error).
    std::fs::remove_file(&agents_path).unwrap();
    let missing_skills = dir.path().join("missing-skills");
    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "version": 1,
            "agents": agents_path,
            "servers": {},
            "skills": [missing_skills]
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_both = LoadedConfig::load(&cfg_path).unwrap();
    let err = catalog(&bad_both)
        .err()
        .expect("missing agents must fail catalog")
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "agents");
}

#[test]
fn search_ignores_agents_files_and_omits_agents_key() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    let agents_path = dir.path().join("AGENTS.md");
    std::fs::write(&agents_path, "UNIQUE_AGENT_TOKEN\n").unwrap();
    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "version": 1,
            "agents": agents_path,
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

    // Must not match AGENTS.md content or filename, and JSON must omit "agents".
    for query in ["UNIQUE_AGENT_TOKEN", "AGENTS"] {
        let out = run_search(&loaded, query).unwrap();
        let (text_out, text_err) = render_output_pair(&out, false);
        assert!(text_out.is_empty());
        assert!(text_err.contains("hint: no offline catalog matches;"));
        let (json_out, json_err) = render_output_pair(&out, true);
        assert!(json_err.is_empty());
        let parsed: Value = serde_json::from_str(&json_out).unwrap();
        assert!(parsed.get("agents").is_none());
        assert_eq!(parsed, json!({"servers": [], "skills": [], "warnings": []}));
    }

    // Succeeds when configured AGENTS.md is missing, directory, > 1 MiB, or non-UTF-8 (while catalog fails).
    let agents_dir = dir.path().join("agents-dir");
    std::fs::create_dir(&agents_dir).unwrap();
    let oversized = dir.path().join("oversized.md");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(mcpcli::agents::MAX_AGENTS_BYTES + 1)
        .unwrap();
    let non_utf8 = dir.path().join("binary.md");
    std::fs::write(&non_utf8, [0xff, 0xfe, 0xfd]).unwrap();
    let missing = dir.path().join("missing.md");

    for bad_path in [&missing, &agents_dir, &oversized, &non_utf8] {
        std::fs::write(
            &cfg_path,
            serde_json::to_string(&json!({
                "version": 1,
                "agents": bad_path,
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
        let bad_loaded = LoadedConfig::load(&cfg_path).unwrap();
        let cat_err = catalog(&bad_loaded)
            .err()
            .expect("catalog must fail on broken agents")
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(cat_err.kind, "agents");

        let search_out = run_search(&bad_loaded, "active").unwrap();
        let (search_json, _) = render_output_pair(&search_out, true);
        let parsed: Value = serde_json::from_str(&search_json).unwrap();
        assert!(parsed.get("agents").is_none());
        assert_eq!(parsed["servers"].as_array().unwrap().len(), 1);
    }

    // Symlinked AGENTS.md fails catalog (kind: "agents") while run_search still succeeds.
    let link_target = dir.path().join("real.md");
    std::fs::write(&link_target, "# Real\n").unwrap();
    let linked = dir.path().join("linked.md");
    #[cfg(unix)]
    let symlink_res = std::os::unix::fs::symlink(&link_target, &linked);
    #[cfg(windows)]
    let symlink_res = std::os::windows::fs::symlink_file(&link_target, &linked);
    if symlink_res.is_ok() {
        std::fs::write(
            &cfg_path,
            serde_json::to_string(&json!({
                "version": 1,
                "agents": linked,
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
        let linked_loaded = LoadedConfig::load(&cfg_path).unwrap();
        let cat_err = catalog(&linked_loaded)
            .err()
            .expect("catalog must fail on symlinked agents")
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(cat_err.kind, "agents");
        let search_out = run_search(&linked_loaded, "active").unwrap();
        let (search_json, _) = render_output_pair(&search_out, true);
        let parsed: Value = serde_json::from_str(&search_json).unwrap();
        assert!(parsed.get("agents").is_none());
    }

    // Syntactically invalid agents config values still fail LoadedConfig::load with kind: "configuration".
    for invalid_agents in [json!(""), json!([]), json!("dir/"), json!("a\0b")] {
        std::fs::write(
            &cfg_path,
            serde_json::to_string(&json!({
                "version": 1,
                "agents": invalid_agents,
                "servers": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let cli = Cli::try_parse_from([
            "mcpcli",
            "--config",
            cfg_path.to_str().unwrap(),
            "search",
            "x",
        ])
        .unwrap();
        let err = load_cli_config(&cli)
            .err()
            .expect("invalid agents config must fail LoadedConfig::load")
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "configuration");
    }
}
