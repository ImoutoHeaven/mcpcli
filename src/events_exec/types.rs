use std::{fmt, io, time::Duration};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecMode {
    Oneshot,
    Stream,
}

#[derive(Debug)]
pub enum ExecError {
    InvalidConfig(String),
    Spawn(io::Error),
    Io { source: io::Error, stderr: String },
    NonZeroExit { code: Option<i32>, stderr: String },
    Timeout { timeout: Duration, stderr: String },
    StreamClosed { stderr: String },
    InvalidAck { line: String, stderr: String },
    Rejected { message: String, stderr: String },
}

impl ExecError {
    pub fn stderr(&self) -> &str {
        match self {
            Self::InvalidConfig(_) | Self::Spawn(_) => "",
            Self::Io { stderr, .. }
            | Self::NonZeroExit { stderr, .. }
            | Self::Timeout { stderr, .. }
            | Self::StreamClosed { stderr }
            | Self::InvalidAck { stderr, .. }
            | Self::Rejected { stderr, .. } => stderr,
        }
    }
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid callback config: {msg}"),
            Self::Spawn(err) => write!(f, "failed to spawn callback: {err}"),
            Self::Io { source, stderr } => {
                write!(f, "callback I/O error: {source}")?;
                fmt_stderr(f, stderr)
            }
            Self::NonZeroExit { code, stderr } => {
                match code {
                    Some(c) => write!(f, "callback exited with status {c}")?,
                    None => write!(f, "callback terminated by signal")?,
                }
                fmt_stderr(f, stderr)
            }
            Self::Timeout { timeout, stderr } => {
                write!(f, "callback timed out after {}ms", timeout.as_millis())?;
                fmt_stderr(f, stderr)
            }
            Self::StreamClosed { stderr } => {
                write!(f, "stream callback closed stdout before ack")?;
                fmt_stderr(f, stderr)
            }
            Self::InvalidAck { line, stderr } => {
                write!(f, "stream callback returned invalid ack: {line}")?;
                fmt_stderr(f, stderr)
            }
            Self::Rejected { message, stderr } => {
                write!(f, "stream callback rejected event: {message}")?;
                fmt_stderr(f, stderr)
            }
        }
    }
}

impl std::error::Error for ExecError {}

fn fmt_stderr(f: &mut fmt::Formatter<'_>, stderr: &str) -> fmt::Result {
    let trimmed = stderr.trim();
    if !trimmed.is_empty() {
        write!(f, " (stderr: {trimmed})")?;
    }
    Ok(())
}
