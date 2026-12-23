use super::args::{SkillCommand, usage};
use super::output::{Output, RenderKind};
use anyhow::Result;
use mcpcli::{
    agents,
    config::LoadedConfig,
    discovery::{self, safe_text},
    skills,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub(super) const MAX_BRIEF_CHARS: usize = 240;

pub(super) fn builtin_skill() -> Output {
    Output::with_text(
        json!({
            "name": discovery::BUILTIN_SKILL_NAME,
            "version": discovery::BUILTIN_SKILL_VERSION,
            "content": discovery::BUILTIN_SKILL_MD,
        }),
        discovery::BUILTIN_SKILL_MD.to_owned(),
    )
}

// shortcut: whitespace normalization plus a 240-character cap rather than Markdown/multilingual sentence segmentation; revisit only if global AGENTS.md adopts an explicit metadata header.
pub(super) fn brief_preview(value: &str, max_chars: usize) -> (String, bool) {
    let mut out = String::new();
    let mut count = 0usize;
    let mut pending_space = false;

    for ch in value.chars() {
        if ch.is_whitespace() {
            pending_space = count > 0;
            continue;
        }
        if max_chars == 0 {
            return ("…".to_owned(), true);
        }
        if pending_space {
            if count == max_chars {
                out.push('…');
                return (out, true);
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        if count == max_chars {
            out.push('…');
            return (out, true);
        }
        out.push(ch);
        count += 1;
    }

    (out, false)
}

pub(super) fn brief(value: &str) -> String {
    brief_preview(value, MAX_BRIEF_CHARS).0
}

pub(super) fn safe_path_slot(path: &Path) -> String {
    let raw = path.display().to_string();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if discovery::is_terminal_hazard(ch) || matches!(ch, '\u{2028}' | '\u{2029}') {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

struct OfflineInventory {
    servers: Vec<Value>,
    skills: Vec<skills::Skill>,
    warnings: Vec<String>,
    lines: Vec<String>,
}

fn collect_servers_and_skills(
    loaded: &LoadedConfig,
    query: Option<&str>,
) -> Result<OfflineInventory> {
    let skill_catalog = skills::discover(&loaded.config.skills)
        .map_err(|error| usage("skills", format!("{error:#}")))?;
    for warning in &skill_catalog.warnings {
        eprintln!("mcpcli: {}", safe_text(warning));
    }
    let query = query.map(str::to_lowercase);
    let matches = |name: &str, description: &str| {
        query
            .as_ref()
            .is_none_or(|q| format!("{name} {description}").to_lowercase().contains(q))
    };
    let mut servers = Vec::new();
    let mut lines = Vec::new();
    for (name, server) in &loaded.config.servers {
        let description = server.description().unwrap_or("");
        if !matches(name, description) {
            continue;
        }
        let enabled = server.enabled();
        let desc = brief(description);
        if enabled {
            lines.push(format!("server {name}\t{desc}"));
        } else {
            lines.push(format!("server {name} [disabled]\t{desc}"));
        }
        servers.push(json!({
            "name": name,
            "transport": server.transport(),
            "enabled": enabled,
            "description": description
        }));
    }
    let selected_skills: Vec<_> = skill_catalog
        .skills
        .into_iter()
        .filter(|s| matches(&s.name, &s.description))
        .collect();
    for skill in &selected_skills {
        lines.push(format!(
            "skill {}\t{}",
            skill.name,
            brief(&skill.description)
        ));
    }
    Ok(OfflineInventory {
        servers,
        skills: selected_skills,
        warnings: skill_catalog.warnings,
        lines,
    })
}

pub(super) fn catalog(loaded: &LoadedConfig) -> Result<Output> {
    let agents_doc = agents::load(loaded.config.agents.as_deref())
        .map_err(|error| usage("agents", format!("{error:#}")))?;
    let inventory = collect_servers_and_skills(loaded, None)?;
    let mut lines = Vec::with_capacity(inventory.lines.len() + usize::from(agents_doc.is_some()));
    let agents_json = match agents_doc {
        Some(doc) => {
            let (preview, truncated) =
                brief_preview(doc.content.trim_start_matches('\u{feff}'), MAX_BRIEF_CHARS);
            let safe_path = safe_path_slot(&doc.path);
            if preview.is_empty() {
                lines.push(format!("agents {safe_path}"));
            } else {
                lines.push(format!(
                    "agents {safe_path}\t{preview}\trun 'mcpcli agents' to read full global AGENTS.md if you have not read it yet"
                ));
            }
            json!({
                "path": doc.path,
                "preview": preview,
                "truncated": truncated,
            })
        }
        None => Value::Null,
    };
    lines.extend(inventory.lines);
    Ok(Output::with_text(
        json!({
            "agents": agents_json,
            "servers": inventory.servers,
            "skills": inventory.skills,
            "warnings": inventory.warnings,
        }),
        lines.join("\n"),
    ))
}

pub(super) fn run_agents(loaded: &LoadedConfig) -> Result<Output> {
    let doc = agents::load(loaded.config.agents.as_deref())
        .map_err(|error| usage("agents", format!("{error:#}")))?;
    let text = doc
        .as_ref()
        .map(|doc| doc.content.clone())
        .unwrap_or_default();
    Ok(Output::with_text(json!({ "agents": doc }), text))
}

pub(super) fn run_search(loaded: &LoadedConfig, query: &str) -> Result<Output> {
    if query.is_empty() || query.len() > 1024 {
        return Err(usage("query", "query must contain 1-1024 bytes"));
    }
    let inventory = collect_servers_and_skills(loaded, Some(query))?;
    Ok(Output::with_render(
        json!({
            "servers": inventory.servers,
            "skills": inventory.skills,
            "warnings": inventory.warnings,
        }),
        RenderKind::Search {
            query: query.to_owned(),
            text: inventory.lines.join("\n"),
        },
    ))
}

pub(super) fn run_config_validate(loaded: &LoadedConfig) -> Result<Output> {
    if loaded.config.agents.is_some() {
        agents::load(loaded.config.agents.as_deref())
            .map_err(|error| usage("agents", format!("{error:#}")))?;
    }
    let skill_catalog = if loaded.config.skills.is_empty() {
        skills::SkillCatalog::default()
    } else {
        skills::discover(&loaded.config.skills)
            .map_err(|error| usage("skills", format!("{error:#}")))?
    };
    let servers = loaded.config.servers.len();
    let enabled_servers = loaded
        .config
        .servers
        .values()
        .filter(|server| server.enabled())
        .count();
    let skills_count = skill_catalog.skills.len();
    let mut lines = vec![
        "valid: true".to_owned(),
        format!("servers: {servers} ({enabled_servers} enabled)"),
        format!("skills: {skills_count}"),
    ];
    for warning in &skill_catalog.warnings {
        lines.push(format!("warning: {}", safe_text(warning)));
    }
    Ok(Output::with_text(
        json!({
            "valid": true,
            "servers": servers,
            "enabledServers": enabled_servers,
            "skills": skills_count,
            "warnings": skill_catalog.warnings,
        }),
        lines.join("\n"),
    ))
}

pub(super) fn run_local_skills(loaded: &LoadedConfig, command: &SkillCommand) -> Result<Output> {
    match command {
        SkillCommand::Files { dir: Some(_), .. } => {
            return Err(usage("usage", "--dir requires --server"));
        }
        SkillCommand::Read {
            inline_media: true, ..
        } => {
            return Err(usage("usage", "--inline-media requires --server"));
        }
        _ => {}
    }
    let catalog =
        skills::discover(&loaded.config.skills).map_err(|e| usage("skills", format!("{e:#}")))?;
    for warning in &catalog.warnings {
        eprintln!("mcpcli: {}", safe_text(warning));
    }
    if matches!(command, SkillCommand::List { .. }) {
        let text = catalog
            .skills
            .iter()
            .map(|s| format!("{}\t{}", s.name, brief(&s.description)))
            .collect::<Vec<_>>()
            .join("\n");
        return Ok(Output::with_text(json!(catalog), text));
    }
    let name = match command {
        SkillCommand::Show { name, .. }
        | SkillCommand::Files { name, .. }
        | SkillCommand::Read { name, .. } => name,
        _ => unreachable!(),
    };
    let skill = catalog
        .skills
        .iter()
        .find(|s| s.name == *name)
        .ok_or_else(|| usage("unknown_skill", format!("unknown skill {name:?}")))?;
    match command {
        SkillCommand::Show { .. } => {
            let content = skills::show(skill).map_err(|e| usage("skill_read", format!("{e:#}")))?;
            let root = safe_path_slot(&skill.root);
            let text = format!("Base directory: {root}\n\n{content}");
            Ok(Output::with_text(
                json!({"name":name,"root":skill.root,"path":skill.path,"content":content}),
                text,
            ))
        }
        SkillCommand::Files { .. } => {
            let files = skills::files(skill).map_err(|e| usage("skill_files", format!("{e:#}")))?;
            let text = files
                .iter()
                .map(|path| safe_path_slot(Path::new(path)))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(Output::with_text(
                json!({"name":name,"root":skill.root,"files":files}),
                text,
            ))
        }
        SkillCommand::Read { path, .. } => {
            let local_path = PathBuf::from(path);
            let content = skills::read(skill, &local_path)
                .map_err(|e| usage("skill_read", format!("{e:#}")))?;
            Ok(Output::with_text(
                json!({"name":name,"root":skill.root,"path":local_path,"content":content}),
                content,
            ))
        }
        _ => unreachable!(),
    }
}
