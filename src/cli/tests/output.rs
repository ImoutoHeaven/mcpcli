use super::*;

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
fn tool_filter_reserves_the_needle_and_one_field_together() {
    let filter = "A".repeat(64);
    let pages = || json!({"pages":[{"tools":[{"name":"x"}]}]});
    let peak = 4 * (filter.len() + 1);
    for limit in [4, peak - 1] {
        let budget = ByteBudget::new(limit);
        let error = project_tools(pages(), Some(&filter), false, &budget).unwrap_err();
        let failure = error.downcast_ref::<Failure>().unwrap();
        assert_eq!(failure.code, 1);
        assert_eq!(failure.kind, "memory_limit_exceeded");
        assert_eq!(budget.used(), 0);
    }
    let budget = ByteBudget::new(peak);
    let output = project_tools(pages(), Some(&filter), false, &budget).unwrap();
    assert_eq!(output["tools"], json!([]));
    assert_eq!(budget.used(), 0);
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
