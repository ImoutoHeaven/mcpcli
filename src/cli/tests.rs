mod arguments;
mod commands;
mod diagnostics;
mod dispatch;
mod offline;
mod output;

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
