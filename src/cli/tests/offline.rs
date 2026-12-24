use super::*;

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
