use anyhow::Result;
use clap::{Parser, Subcommand};
use mcpcli::{
    config::{LoadedConfig, OAuthGrantType, ServerConfig},
    daemon::grep::DEFAULT_GREP_LIMIT,
    events_exec::ExecMode,
    events_stream::StreamMode,
    ipc::Failure,
    schema::SchemaMode,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser)]
#[command(
    version,
    about = "Call MCP tools and read global AGENTS.md and local Agent Skills",
    after_help = "Agent skill guide: mcpcli skills builtin",
    disable_help_subcommand = true
)]
pub(crate) struct Cli {
    #[arg(
        short,
        long,
        global = true,
        help = "[env: MCPCLI_CONFIG] [default: mcpcli.json]"
    )]
    config: Option<PathBuf>,
    #[arg(long, global = true, env = "MCPCLI_SESSION", default_value = "default")]
    pub(crate) session: String,
    #[arg(
        long,
        global = true,
        value_parser = clap::value_parser!(u64).range(1..),
        help = "Request timeout in seconds (1-3600; server default or 60); call inactivity timeout; events stream total milliseconds"
    )]
    pub(crate) timeout: Option<u64>,
    #[arg(
        long,
        global = true,
        help = "Open and close a fresh connection for this command"
    )]
    pub(crate) oneshot: bool,
    #[arg(
        long,
        global = true,
        help = "Print strict JSON instead of the default text"
    )]
    pub(crate) json: bool,
    #[command(subcommand)]
    pub(crate) command: Command,
}

impl Cli {
    // Clap's env attribute reads and displays the value even for --help.
    pub(crate) fn with_config_env(mut self) -> Result<Self, clap::Error> {
        if let Some(path) = std::env::var_os("MCPCLI_CONFIG") {
            if path.is_empty() {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    "MCPCLI_CONFIG must not be empty\n",
                ));
            }
            self.config.get_or_insert_with(|| path.into());
        }
        Ok(self)
    }

    pub(crate) fn config_path(&self) -> &Path {
        self.config
            .as_deref()
            .unwrap_or_else(|| Path::new("mcpcli.json"))
    }

    pub(crate) fn timeout_secs_for(&self, server: &ServerConfig) -> u64 {
        self.timeout
            .or_else(|| server.timeout())
            .unwrap_or(60)
            .min(3600)
    }

    pub(crate) fn validate_request_timeout(&self) -> Result<()> {
        if let Some(secs) = self.timeout
            && secs > 3600
        {
            return Err(usage(
                "invalid_timeout",
                "timeout must be between 1 and 3600 seconds",
            ));
        }
        Ok(())
    }

    pub(crate) fn has_explicit_timeout(&self) -> bool {
        self.timeout.is_some()
    }

    pub(crate) fn uses_dual_clock(&self) -> bool {
        matches!(
            self.command,
            Command::Call { detach: false, .. }
                | Command::Tasks {
                    command: TasksCommand::Get { wait: true, .. }
                }
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub(crate) enum CliOAuthGrantType {
    AuthorizationCode,
    ClientCredentials,
}

impl From<CliOAuthGrantType> for OAuthGrantType {
    fn from(grant: CliOAuthGrantType) -> Self {
        match grant {
            CliOAuthGrantType::AuthorizationCode => Self::AuthorizationCode,
            CliOAuthGrantType::ClientCredentials => Self::ClientCredentials,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub(crate) enum CliSchemaMode {
    Compatible,
    Exact,
}

impl From<CliSchemaMode> for SchemaMode {
    fn from(mode: CliSchemaMode) -> Self {
        match mode {
            CliSchemaMode::Compatible => Self::Compatible,
            CliSchemaMode::Exact => Self::Exact,
        }
    }
}

pub(crate) fn validate_call_max_timeout(
    timeout_secs: u64,
    max_timeout: Option<u64>,
) -> Result<Option<Duration>> {
    let Some(max_secs) = max_timeout else {
        return Ok(None);
    };
    if max_secs == 0 || max_secs > 86_400 {
        return Err(usage(
            "invalid_timeout",
            "max-timeout must be between 1 and 86400 seconds",
        ));
    }
    if max_secs < timeout_secs {
        return Err(usage(
            "invalid_timeout",
            "max-timeout must be greater than or equal to timeout",
        ));
    }
    Ok(Some(Duration::from_secs(max_secs)))
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct DiagnosticContext {
    pub(crate) server: Option<String>,
    pub(crate) tool: Option<String>,
    pub(crate) is_call: bool,
}

impl Command {
    pub(crate) fn diagnostic_context(&self) -> DiagnosticContext {
        match self {
            Self::Call { server, tool, .. } => DiagnosticContext {
                server: Some(server.clone()),
                tool: Some(tool.clone()),
                is_call: true,
            },
            Self::Inspect { server, tool, .. } => DiagnosticContext {
                server: Some(server.clone()),
                tool: Some(tool.clone()),
                is_call: false,
            },
            Self::Server { server } | Self::Tools { server, .. } | Self::Reset { server, .. } => {
                DiagnosticContext {
                    server: Some(server.clone()),
                    tool: None,
                    is_call: false,
                }
            }
            Self::Resources { command } => {
                let server = match command {
                    ResourcesCommand::List { server }
                    | ResourcesCommand::Templates { server }
                    | ResourcesCommand::Read { server, .. } => server,
                };
                DiagnosticContext {
                    server: Some(server.clone()),
                    tool: None,
                    is_call: false,
                }
            }
            Self::Tasks { command } => {
                let server = match command {
                    TasksCommand::Get { server, .. }
                    | TasksCommand::Update { server, .. }
                    | TasksCommand::Cancel { server, .. } => server,
                };
                DiagnosticContext {
                    server: Some(server.clone()),
                    tool: None,
                    is_call: false,
                }
            }
            Self::Events { command } => {
                let server = match command {
                    EventsCommand::List { server }
                    | EventsCommand::Poll { server, .. }
                    | EventsCommand::Stream { server, .. } => server,
                };
                DiagnosticContext {
                    server: Some(server.clone()),
                    tool: None,
                    is_call: false,
                }
            }
            Self::Skills { command } => {
                let server = match command {
                    SkillCommand::List { server }
                    | SkillCommand::Show { server, .. }
                    | SkillCommand::Files { server, .. }
                    | SkillCommand::Read { server, .. } => server.clone(),
                    SkillCommand::Builtin => None,
                };
                DiagnosticContext {
                    server,
                    tool: None,
                    is_call: false,
                }
            }
            Self::Auth { command } => {
                let server = match command {
                    AuthCommand::Login { server, .. } | AuthCommand::Logout { server } => {
                        Some(server.clone())
                    }
                    AuthCommand::Status { server } => server.clone(),
                };
                DiagnosticContext {
                    server,
                    tool: None,
                    is_call: false,
                }
            }
            Self::Catalog
            | Self::Agents
            | Self::Search { .. }
            | Self::Grep { .. }
            | Self::Config { .. }
            | Self::Daemon { .. } => DiagnosticContext::default(),
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Preview global AGENTS.md (when configured) and list configured server descriptions and skill metadata without starting servers.
    Catalog,
    /// Read the configured global AGENTS.md document without starting servers.
    Agents,
    /// Search configured server and skill metadata offline.
    Search { query: String },
    /// Search live tool names and descriptions across configured MCP servers.
    Grep {
        pattern: String,
        #[arg(
            long = "server",
            value_name = "SERVER",
            help = "Restrict search to one or more named servers (repeatable)"
        )]
        servers: Vec<String>,
        #[arg(
            long,
            help = "Search only already-connected idle servers without starting new connections"
        )]
        connected_only: bool,
        #[arg(long, help = "Use case-sensitive substring matching")]
        case_sensitive: bool,
        #[arg(
            long,
            default_value_t = DEFAULT_GREP_LIMIT,
            help = "Maximum number of matching tools to return (1-1000)"
        )]
        limit: usize,
        #[arg(
            long,
            help = "Bypass the in-memory tool catalog cache and fetch fresh definitions"
        )]
        refresh: bool,
    },
    /// Read live server information, capabilities, and instructions.
    Server { server: String },
    /// List tools for a server (names and descriptions in text mode; full definitions in --json).
    Tools {
        server: String,
        #[arg(
            long,
            help = "Filter tools by case-insensitive substring match on name or description"
        )]
        filter: Option<String>,
        #[arg(
            long,
            help = "Truncate descriptions to first line in text mode, and omit inputSchema/outputSchema in --json"
        )]
        summary: bool,
        #[arg(
            long,
            help = "Bypass the in-memory tool catalog cache and fetch fresh definitions"
        )]
        refresh: bool,
    },
    /// Read complete tool metadata and JSON schemas.
    Inspect {
        server: String,
        tool: String,
        #[arg(
            long,
            value_name = "FILE",
            help = "Verify live tool schema against expected JSON schema file"
        )]
        schema: Option<PathBuf>,
        #[arg(
            long,
            value_enum,
            default_value_t = CliSchemaMode::Compatible,
            requires = "schema",
            help = "Schema verification mode (compatible or exact)"
        )]
        schema_mode: CliSchemaMode,
        #[arg(
            long,
            help = "Bypass the in-memory tool catalog cache and fetch fresh definitions"
        )]
        refresh: bool,
    },
    /// Invoke one tool. Arguments must be a JSON object or positional KEY=VALUE / KEY:=VALUE / KEY@=- / KEY@=PATH pairs.
    Call {
        server: String,
        tool: String,
        #[arg(long, conflicts_with_all = ["args_file", "stdin", "kv_args"])]
        args: Option<String>,
        #[arg(long, conflicts_with_all = ["args", "stdin", "kv_args"])]
        args_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["args", "args_file", "kv_args"])]
        stdin: bool,
        #[arg(
            long,
            help = "Return asynchronous task handles immediately instead of waiting for completion"
        )]
        detach: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Verify live tool schema against expected JSON schema file before invoking"
        )]
        schema: Option<PathBuf>,
        #[arg(
            long,
            value_enum,
            default_value_t = CliSchemaMode::Compatible,
            requires = "schema",
            help = "Schema verification mode (compatible or exact)"
        )]
        schema_mode: CliSchemaMode,
        #[arg(
            long,
            help = "Keep base64 media inline instead of saving to the local media cache"
        )]
        inline_media: bool,
        #[arg(
            long,
            value_parser = clap::value_parser!(u64).range(1..),
            help = "Optional hard wall-clock limit in seconds (1-86400; default unbounded while progress continues)"
        )]
        max_timeout: Option<u64>,
        #[arg(long, help = "Bypass the in-memory tool catalog cache before invoking")]
        refresh: bool,
        #[arg(
            value_name = "KEY=VALUE|KEY:=JSON|KEY@=-|KEY@=PATH",
            help = "Positional argument bindings: KEY=VALUE (literal string), KEY:=VALUE (strict JSON), KEY@=- (raw UTF-8 stdin), KEY@=PATH (raw UTF-8 file)",
            conflicts_with_all = ["args", "args_file", "stdin"]
        )]
        kv_args: Vec<String>,
    },
    /// List and read MCP resources and resource templates from a server.
    #[command(alias = "resource")]
    Resources {
        #[command(subcommand)]
        command: ResourcesCommand,
    },
    /// Inspect, update, or cancel asynchronous MCP tasks.
    #[command(visible_alias = "task")]
    Tasks {
        #[command(subcommand)]
        command: TasksCommand,
    },
    /// Close a server connection and discard its session state.
    Reset {
        server: String,
        #[arg(
            long,
            help = "Discard client session state even if remote HTTP session deletion failed"
        )]
        force: bool,
    },
    /// Discover and read local or remote MCP skills, or print the built-in guide.
    #[command(alias = "skill")]
    Skills {
        #[command(subcommand)]
        command: SkillCommand,
    },
    /// List, poll, or stream MCP events from a server.
    Events {
        #[command(subcommand)]
        command: EventsCommand,
    },
    /// Manage OAuth 2.1 credentials for HTTP MCP servers.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Validate configuration, AGENTS.md, and configured skill directories offline.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Manage the daemon for the selected config and session.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
}

#[derive(Subcommand)]
pub(crate) enum ConfigCommand {
    /// Validate configuration, AGENTS.md, and skills offline without starting a daemon.
    Validate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub(crate) enum CliStreamMode {
    Auto,
    Push,
    Poll,
}

impl From<CliStreamMode> for StreamMode {
    fn from(mode: CliStreamMode) -> Self {
        match mode {
            CliStreamMode::Auto => Self::Auto,
            CliStreamMode::Push => Self::Push,
            CliStreamMode::Poll => Self::Poll,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub(crate) enum CliExecMode {
    Oneshot,
    Stream,
}

impl From<CliExecMode> for ExecMode {
    fn from(mode: CliExecMode) -> Self {
        match mode {
            CliExecMode::Oneshot => Self::Oneshot,
            CliExecMode::Stream => Self::Stream,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum EventsCommand {
    /// List available event types on a server.
    List { server: String },
    /// Poll once for new events from a server.
    Poll {
        server: String,
        event: String,
        #[arg(long, conflicts_with_all = ["args_file", "stdin"])]
        args: Option<String>,
        #[arg(long, conflicts_with_all = ["args", "stdin"])]
        args_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["args", "args_file"])]
        stdin: bool,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        max_age_ms: Option<u64>,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        max_events: Option<u64>,
    },
    /// Subscribe to events in the foreground (NDJSON stdout or callback command).
    Stream {
        server: String,
        event: String,
        #[arg(long, conflicts_with_all = ["args_file", "stdin"])]
        args: Option<String>,
        #[arg(long, conflicts_with_all = ["args", "stdin"])]
        args_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["args", "args_file"])]
        stdin: bool,
        #[arg(long, value_enum, default_value_t = CliStreamMode::Auto)]
        mode: CliStreamMode,
        #[arg(long, conflicts_with = "cursor_file")]
        cursor: Option<String>,
        #[arg(long, conflicts_with = "cursor")]
        cursor_file: Option<PathBuf>,
        #[arg(long)]
        max_age_ms: Option<u64>,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        heartbeat_ms: Option<u64>,
        #[arg(long)]
        once: bool,
        #[arg(long, value_enum, default_value_t = CliExecMode::Oneshot)]
        exec_mode: CliExecMode,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        exec_timeout: Option<u64>,
        #[arg(last = true)]
        callback: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum TasksCommand {
    /// Fetch current status or wait for completion of an MCP task.
    Get {
        server: String,
        task_id: String,
        #[arg(
            long,
            help = "Wait until the task reaches a terminal state or requires input"
        )]
        wait: bool,
        #[arg(
            long,
            help = "Keep base64 media inline instead of saving to the local media cache"
        )]
        inline_media: bool,
        #[arg(
            long,
            value_parser = clap::value_parser!(u64).range(1..),
            help = "Optional hard wall-clock limit in seconds (requires --wait)"
        )]
        max_timeout: Option<u64>,
    },
    /// Submit input responses to an input_required MCP task.
    Update {
        server: String,
        task_id: String,
        #[arg(long, conflicts_with_all = ["args_file", "stdin"])]
        args: Option<String>,
        #[arg(long, conflicts_with_all = ["args", "stdin"])]
        args_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["args", "args_file"])]
        stdin: bool,
    },
    /// Request cancellation of an MCP task.
    Cancel { server: String, task_id: String },
}

#[derive(Subcommand)]
pub(crate) enum SkillCommand {
    List {
        #[arg(long, help = "List skills exposed by a remote MCP server")]
        server: Option<String>,
    },
    Show {
        #[arg(long, help = "Read a skill from a remote MCP server")]
        server: Option<String>,
        name: String,
    },
    Files {
        #[arg(long, help = "List files of a skill on a remote MCP server")]
        server: Option<String>,
        #[arg(long, help = "Relative directory to read on a remote MCP server")]
        dir: Option<String>,
        name: String,
    },
    Read {
        #[arg(long, help = "Read a skill file from a remote MCP server")]
        server: Option<String>,
        #[arg(
            long,
            help = "Keep base64 binary media inline instead of saving to the local media cache"
        )]
        inline_media: bool,
        name: String,
        path: std::ffi::OsString,
    },
    /// Print the built-in mcpcli agent skill guide offline.
    Builtin,
}

#[derive(Subcommand)]
pub(crate) enum ResourcesCommand {
    /// List resources advertised by a server.
    List { server: String },
    /// List resource URI templates advertised by a server.
    Templates { server: String },
    /// Read a resource by URI from a server.
    Read {
        server: String,
        uri: String,
        #[arg(
            long,
            help = "Keep base64 binary blobs inline instead of saving to the local media cache"
        )]
        inline_media: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum AuthCommand {
    /// Authenticate with an HTTP MCP server via OAuth 2.1 (PKCE or client credentials).
    Login {
        server: String,
        #[arg(long, value_enum, help = "OAuth grant type")]
        grant: Option<CliOAuthGrantType>,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long, conflicts_with_all = ["client_metadata_url", "client_name"])]
        client_id: Option<String>,
        #[arg(long, conflicts_with_all = ["client_id", "client_name"])]
        client_metadata_url: Option<String>,
        #[arg(long, help = "Read OAuth client secret as a single line from stdin")]
        client_secret_stdin: bool,
        #[arg(
            long,
            help = "Direct OAuth token endpoint URL for client_credentials grant"
        )]
        token_endpoint: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=65535))]
        callback_port: Option<u16>,
        #[arg(long)]
        callback_path: Option<String>,
        #[arg(long, conflicts_with_all = ["client_id", "client_metadata_url"])]
        client_name: Option<String>,
        #[arg(long)]
        no_browser: bool,
    },
    /// Inspect stored OAuth status for one or all HTTP servers.
    Status { server: Option<String> },
    /// Revoke and delete stored OAuth credentials for an HTTP server.
    Logout { server: String },
}

#[derive(Subcommand)]
pub(crate) enum DaemonCommand {
    Start,
    /// Run in the foreground for a process supervisor.
    Run,
    Status,
    Stop,
    /// Stop, discard all session state, and start with current config/environment.
    Restart,
    /// Reload configuration from disk without disconnecting unchanged servers.
    Reload {
        #[arg(
            long,
            help = "Cancel active calls on modified/removed servers and ignore unconfirmed remote HTTP cleanup"
        )]
        force: bool,
    },
}

pub(crate) fn usage(kind: &str, error: impl std::fmt::Display) -> anyhow::Error {
    Failure::new(2, kind, error.to_string()).into()
}

pub(crate) fn load(cli: &Cli) -> Result<LoadedConfig> {
    LoadedConfig::load(cli.config_path())
        .map_err(|error| usage("configuration", format!("{error:#}")))
}
