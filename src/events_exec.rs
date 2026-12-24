//! Cross-platform event callback executor (at-least-once) and atomic cursor persistence.
use crate::platform;
use serde::Deserialize;
use std::{
    collections::{VecDeque, hash_map::RandomState},
    fmt,
    hash::{BuildHasher, Hasher},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command},
    task::JoinHandle,
    time::timeout,
};

#[cfg(windows)]
use crate::platform::windows_job;

pub const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(30);
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_STDERR_BYTES: usize = 64 * 1024;
const MAX_CURSOR_BYTES: usize = 64 * 1024;
const MAX_ACK_LINE_BYTES: usize = 64 * 1024;
const STDERR_DRAIN_WAIT: Duration = Duration::from_millis(200);

static TMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn unique_temp_path(target: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let name = target
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "cursor path has no file name"))?
        .to_string_lossy();
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let pid = std::process::id();
    let seq = TMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut h = RandomState::new().build_hasher();
    h.write_u32(pid);
    h.write_u64(seq);
    h.write_u128(nanos);
    let rand = h.finish();
    let tmp_name = format!(".{name}.tmp-{pid}-{seq}-{rand:016x}");
    Ok((parent.clone(), parent.join(tmp_name)))
}

/// Atomic file-backed cursor storage.
#[derive(Clone, Debug)]
pub struct CursorStore {
    path: PathBuf,
}

impl CursorStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read(&self) -> io::Result<Option<String>> {
        let file = match platform::open_nofollow_file(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut buf = Vec::new();
        file.take((MAX_CURSOR_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_CURSOR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cursor file exceeds 64 KiB limit",
            ));
        }
        let text = String::from_utf8(buf)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(Some(text))
    }

    pub fn clear(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {
                let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty());
                platform::sync_directory(parent.unwrap_or(Path::new(".")))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub fn write(&self, cursor: &str) -> io::Result<()> {
        if cursor.len() > MAX_CURSOR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cursor exceeds 64 KiB limit",
            ));
        }
        let (parent, tmp_path) = unique_temp_path(&self.path)?;
        if parent != Path::new(".") {
            std::fs::create_dir_all(&parent)?;
        }
        let mut file = platform::new_private_file(&tmp_path)?;
        let outcome = (|| -> io::Result<()> {
            file.write_all(cursor.as_bytes())?;
            file.sync_all()?;
            drop(file);
            platform::replace_file_with_retry(&tmp_path, &self.path)?;
            platform::sync_directory(&parent)?;
            Ok(())
        })();
        if outcome.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        outcome
    }
}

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

#[derive(Clone, Default)]
struct BoundedStderr {
    buf: Arc<Mutex<VecDeque<u8>>>,
}

impl BoundedStderr {
    fn spawn(mut stderr: ChildStderr) -> (Self, JoinHandle<()>) {
        let store = Self::default();
        let shared = store.buf.clone();
        let handle = tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            loop {
                match stderr.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                        if n >= MAX_STDERR_BYTES {
                            guard.clear();
                            guard.extend(&chunk[n - MAX_STDERR_BYTES..n]);
                        } else {
                            let overflow = guard
                                .len()
                                .saturating_add(n)
                                .saturating_sub(MAX_STDERR_BYTES);
                            if overflow > 0 {
                                guard.drain(..overflow);
                            }
                            guard.extend(&chunk[..n]);
                        }
                    }
                }
            }
        });
        (store, handle)
    }

    fn snapshot(&self) -> String {
        let guard = self.buf.lock().unwrap_or_else(|p| p.into_inner());
        let (a, b) = guard.as_slices();
        let mut bytes = Vec::with_capacity(guard.len());
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

struct ProcessTree {
    child: Option<Child>,
    #[cfg(unix)]
    group: Option<i32>,
    #[cfg(windows)]
    job: Option<windows_job::Job>,
}

impl ProcessTree {
    async fn spawn(argv: &[String], mode: ExecMode) -> io::Result<Self> {
        let mut command = Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(match mode {
                ExecMode::Oneshot => Stdio::null(),
                ExecMode::Stream => Stdio::piped(),
            })
            .stderr(Stdio::piped())
            .kill_on_drop(false);

        #[cfg(unix)]
        platform::configure_child_process_group(&mut command);

        #[cfg(unix)]
        let child = command.spawn()?;
        #[cfg(unix)]
        let group = child.id().map(|id| id as i32);

        #[cfg(windows)]
        let (child, job) = {
            let (child, job) = windows_job::spawn_in_job(&mut command).await?;
            (child, Some(job))
        };

        Ok(Self {
            child: Some(child),
            #[cfg(unix)]
            group,
            #[cfg(windows)]
            job,
        })
    }

    fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut().and_then(|c| c.stdin.take())
    }

    fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    #[cfg(test)]
    fn id(&self) -> Option<u32> {
        self.child.as_ref().and_then(Child::id)
    }

    async fn wait_exit(
        &mut self,
        write_res: io::Result<()>,
    ) -> io::Result<std::process::ExitStatus> {
        #[cfg(unix)]
        if !platform::wait_child_success_unreaped(&mut self.group).await? || write_res.is_err() {
            // Stop helpers before a retry, while the leader still pins the PGID.
            self.signal_group(libc::SIGKILL);
        }
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("callback child already reaped"))?;
        let status = child.wait().await?;
        #[cfg(unix)]
        {
            self.group = None;
        }
        self.child = None;
        // A nonzero exit explains an early close, but exit 0 cannot confirm a failed write.
        if status.success() {
            write_res?;
        }
        Ok(status)
    }

    #[cfg(unix)]
    fn signal_group(&self, signal: i32) {
        if let Some(group) = self.group {
            platform::signal_process_group(group, signal);
        }
    }

    #[cfg(unix)]
    fn exited_unreaped(&mut self) -> io::Result<bool> {
        match platform::child_exited_unreaped(&mut self.group) {
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => Ok(true),
            other => other,
        }
    }

    #[cfg(unix)]
    async fn wait_unreaped(&mut self, wait: Duration) -> bool {
        platform::wait_child_unreaped(&mut self.group, wait)
            .await
            .unwrap_or(true)
    }

    /// Kill the process tree after timeout: SIGTERM + grace + SIGKILL on Unix, TerminateJobObject on Windows.
    #[cfg(unix)]
    async fn kill_tree(&mut self, grace: Duration) {
        if self.child.is_none() {
            return;
        }
        if !matches!(self.exited_unreaped(), Ok(true)) {
            self.signal_group(libc::SIGTERM);
            let _ = self.wait_unreaped(grace).await;
        }
        // The unreaped leader still pins the PGID until SIGKILL reaches every member.
        self.finish_group().await;
    }

    /// Close stdin, wait grace period for clean exit, then kill remaining process tree.
    #[cfg(unix)]
    async fn shutdown_graceful(&mut self, stdin: Option<ChildStdin>, grace: Duration) {
        if let Some(mut stdin) = stdin {
            let _ = timeout(Duration::from_millis(500), stdin.shutdown()).await;
            drop(stdin);
        }
        if self.child.is_none() {
            return;
        }
        if !self.wait_unreaped(grace).await {
            self.signal_group(libc::SIGTERM);
            let _ = self
                .wait_unreaped(Duration::from_millis(500).min(grace))
                .await;
        }
        self.finish_group().await;
    }

    #[cfg(unix)]
    async fn finish_group(&mut self) {
        self.signal_group(libc::SIGKILL);
        if let Some(child) = self.child.as_mut() {
            if self.group.is_some() {
                let _ = child.start_kill();
            }
            let _ = child.wait().await;
        }
        self.group = None;
        self.child = None;
    }

    #[cfg(windows)]
    async fn kill_tree(&mut self, grace: Duration) {
        if let Some(child) = self.child.as_mut()
            && timeout(grace, child.wait()).await.is_ok()
        {
            self.child = None;
        }
        let need_job_terminate = self
            .job
            .as_ref()
            .is_some_and(|job| !job.is_empty().unwrap_or(true));
        if self.child.is_some() || need_job_terminate {
            if let Some(job) = &self.job {
                let _ = job.terminate();
            }
            let _ = timeout(Duration::from_secs(3), async {
                if let Some(child) = self.child.as_mut() {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
                if let Some(job) = &self.job {
                    while !job.is_empty().unwrap_or(true) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            })
            .await;
        }
        self.child = None;
        self.job = None;
    }

    #[cfg(windows)]
    async fn shutdown_graceful(&mut self, stdin: Option<ChildStdin>, grace: Duration) {
        if let Some(mut stdin) = stdin {
            let _ = timeout(Duration::from_millis(500), stdin.shutdown()).await;
            drop(stdin);
        }
        self.kill_tree(grace).await;
    }
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        #[cfg(unix)]
        self.signal_group(libc::SIGKILL);
        #[cfg(windows)]
        if let Some(job) = &self.job {
            let _ = job.terminate();
        }
        if let Some(mut child) = self.child.take() {
            #[cfg(unix)]
            if self.group.is_some() {
                let _ = child.start_kill();
            }
            #[cfg(windows)]
            let _ = child.start_kill();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let _ = child.wait().await;
                });
            }
        }
    }
}

struct StreamWorker {
    tree: ProcessTree,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr: BoundedStderr,
    stderr_task: JoinHandle<()>,
}

impl StreamWorker {
    async fn spawn(argv: &[String]) -> Result<Self, ExecError> {
        let mut tree = ProcessTree::spawn(argv, ExecMode::Stream)
            .await
            .map_err(ExecError::Spawn)?;
        let stdin = tree.take_stdin().expect("piped stdin");
        let stdout = tree.take_stdout().expect("piped stdout");
        let stderr = tree.take_stderr().expect("piped stderr");
        let (stderr, stderr_task) = BoundedStderr::spawn(stderr);
        Ok(Self {
            tree,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr,
            stderr_task,
        })
    }

    async fn shutdown(mut self, grace: Duration) -> String {
        let stdin = self.stdin.take();
        self.tree.shutdown_graceful(stdin, grace).await;
        let _ = timeout(STDERR_DRAIN_WAIT, &mut self.stderr_task).await;
        self.stderr_task.abort();
        self.stderr.snapshot()
    }
}

impl Drop for StreamWorker {
    fn drop(&mut self) {
        self.stderr_task.abort();
    }
}

#[derive(Deserialize)]
struct StreamAck {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

enum StreamReply {
    Ack(StreamAck),
    Invalid(String),
    Closed,
    Io(io::Error),
}

fn is_broken_pipe(err: &io::Error) -> bool {
    #[cfg(windows)]
    let windows_broken_pipe = matches!(err.raw_os_error(), Some(109 | 232));
    #[cfg(not(windows))]
    let windows_broken_pipe = false;
    err.kind() == io::ErrorKind::BrokenPipe || windows_broken_pipe
}

fn format_ndjson_line(event_json: &str) -> Result<std::borrow::Cow<'_, str>, ExecError> {
    if event_json.ends_with('\n') && !event_json[..event_json.len() - 1].contains(['\n', '\r']) {
        return Ok(std::borrow::Cow::Borrowed(event_json));
    }
    let trimmed = event_json.trim_end_matches(['\r', '\n']);
    if !trimmed.contains(['\n', '\r']) {
        let mut line = String::with_capacity(trimmed.len() + 1);
        line.push_str(trimmed);
        line.push('\n');
        return Ok(line.into());
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
        ExecError::InvalidConfig(format!("invalid event JSON for stream mode: {err}"))
    })?;
    let mut line = serde_json::to_string(&value).map_err(|err| {
        ExecError::InvalidConfig(format!("failed to serialize event JSON: {err}"))
    })?;
    line.push('\n');
    Ok(line.into())
}

async fn read_bounded_line(reader: &mut BufReader<ChildStdout>) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.map_or(available.len(), |idx| idx + 1);
        if buf.len().saturating_add(take) > MAX_ACK_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stream callback ack line exceeds 64 KiB limit",
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            break;
        }
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Orthogonal at-least-once callback executor (oneshot or persistent stream).
pub struct CallbackExecutor {
    argv: Vec<String>,
    mode: ExecMode,
    exec_timeout: Duration,
    shutdown_grace: Duration,
    worker: Option<StreamWorker>,
}

impl CallbackExecutor {
    pub fn new(
        argv: Vec<String>,
        mode: ExecMode,
        exec_timeout: Duration,
    ) -> Result<Self, ExecError> {
        if argv.is_empty() || argv[0].is_empty() {
            return Err(ExecError::InvalidConfig(
                "callback command argv must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            argv,
            mode,
            exec_timeout,
            shutdown_grace: GRACEFUL_SHUTDOWN_TIMEOUT,
            worker: None,
        })
    }

    pub fn mode(&self) -> ExecMode {
        self.mode
    }

    pub fn exec_timeout(&self) -> Duration {
        self.exec_timeout
    }

    #[cfg(test)]
    fn with_shutdown_grace(mut self, grace: Duration) -> Self {
        self.shutdown_grace = grace;
        self
    }

    #[cfg(test)]
    fn worker_pid(&self) -> Option<u32> {
        self.worker.as_ref().and_then(|w| w.tree.id())
    }

    pub async fn deliver(&mut self, event_json: &str) -> Result<(), ExecError> {
        match self.mode {
            ExecMode::Oneshot => self.deliver_oneshot(event_json).await,
            ExecMode::Stream => self.deliver_stream(event_json).await,
        }
    }

    pub async fn shutdown(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.shutdown(self.shutdown_grace).await;
        }
    }

    async fn deliver_oneshot(&self, event_json: &str) -> Result<(), ExecError> {
        let mut tree = ProcessTree::spawn(&self.argv, ExecMode::Oneshot)
            .await
            .map_err(ExecError::Spawn)?;
        let mut stdin = tree.take_stdin().expect("piped stdin");
        let stderr = tree.take_stderr().expect("piped stderr");
        let (stderr_store, mut stderr_task) = BoundedStderr::spawn(stderr);

        let payload = if event_json.ends_with('\n') {
            std::borrow::Cow::Borrowed(event_json.as_bytes())
        } else {
            let mut owned = Vec::with_capacity(event_json.len() + 1);
            owned.extend_from_slice(event_json.as_bytes());
            owned.push(b'\n');
            std::borrow::Cow::Owned(owned)
        };

        let run = timeout(self.exec_timeout, async {
            let write_res = async {
                stdin.write_all(&payload).await?;
                // On Windows the final write runs in the background until flushed.
                stdin.flush().await?;
                stdin.shutdown().await
            }
            .await;
            drop(stdin);
            match write_res {
                Err(err) if !is_broken_pipe(&err) => Err(err),
                result => tree.wait_exit(result).await,
            }
        })
        .await;

        match run {
            Ok(Ok(status)) => {
                let _ = timeout(STDERR_DRAIN_WAIT, &mut stderr_task).await;
                stderr_task.abort();
                if status.success() {
                    Ok(())
                } else {
                    Err(ExecError::NonZeroExit {
                        code: status.code(),
                        stderr: stderr_store.snapshot(),
                    })
                }
            }
            Ok(Err(source)) => {
                tree.kill_tree(self.shutdown_grace).await;
                let _ = timeout(STDERR_DRAIN_WAIT, &mut stderr_task).await;
                stderr_task.abort();
                Err(ExecError::Io {
                    source,
                    stderr: stderr_store.snapshot(),
                })
            }
            Err(_) => {
                tree.kill_tree(self.shutdown_grace).await;
                let _ = timeout(STDERR_DRAIN_WAIT, &mut stderr_task).await;
                stderr_task.abort();
                Err(ExecError::Timeout {
                    timeout: self.exec_timeout,
                    stderr: stderr_store.snapshot(),
                })
            }
        }
    }

    async fn deliver_stream(&mut self, event_json: &str) -> Result<(), ExecError> {
        let line = format_ndjson_line(event_json)?;
        if self.worker.is_none() {
            self.worker = Some(StreamWorker::spawn(&self.argv).await?);
        }

        let worker = self.worker.as_mut().expect("worker spawned");
        let (stdin, stdout) = (&mut worker.stdin, &mut worker.stdout);
        let exchange = timeout(self.exec_timeout, async {
            let write_fut = async {
                let stdin = stdin
                    .as_mut()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "stdin closed"))?;
                stdin.write_all(line.as_bytes()).await?;
                stdin.flush().await
            };
            let read_fut = async {
                match read_bounded_line(stdout).await {
                    Ok(Some(line)) => match serde_json::from_str::<StreamAck>(&line) {
                        Ok(ack) => StreamReply::Ack(ack),
                        Err(_) => StreamReply::Invalid(line),
                    },
                    Ok(None) => StreamReply::Closed,
                    Err(source) => StreamReply::Io(source),
                }
            };
            tokio::pin!(write_fut, read_fut);
            // Poll stdin first so an already-ready write error keeps its precedence.
            tokio::select! {
                biased;
                write_res = &mut write_fut => (Some(write_res), read_fut.await),
                read_res = &mut read_fut => {
                    let write_res = if matches!(&read_res, StreamReply::Ack(ack) if ack.ok) {
                        Some(write_fut.await)
                    } else {
                        None
                    };
                    (write_res, read_res)
                }
            }
        })
        .await;

        match exchange {
            Ok((write_res, read_res)) => {
                let write_broken_pipe =
                    matches!(&write_res, Some(Err(error)) if is_broken_pipe(error));
                if let Some(Err(source)) = write_res
                    && !(write_broken_pipe
                        && matches!(&read_res, StreamReply::Ack(_) | StreamReply::Invalid(_)))
                {
                    let worker = self.worker.take().expect("worker present");
                    let stderr = worker.shutdown(self.shutdown_grace).await;
                    return Err(ExecError::Io { source, stderr });
                }
                match read_res {
                    StreamReply::Ack(ack) if ack.ok => {
                        if write_broken_pipe {
                            let worker = self.worker.take().expect("worker present");
                            let _ = worker.shutdown(self.shutdown_grace).await;
                        }
                        Ok(())
                    }
                    StreamReply::Ack(ack) => {
                        let worker = self.worker.take().expect("worker present");
                        let stderr = worker.shutdown(self.shutdown_grace).await;
                        Err(ExecError::Rejected {
                            message: ack.error.unwrap_or_else(|| "ok=false".to_owned()),
                            stderr,
                        })
                    }
                    StreamReply::Invalid(line) => {
                        let worker = self.worker.take().expect("worker present");
                        let stderr = worker.shutdown(self.shutdown_grace).await;
                        Err(ExecError::InvalidAck { line, stderr })
                    }
                    StreamReply::Closed => {
                        let worker = self.worker.take().expect("worker present");
                        let stderr = worker.shutdown(self.shutdown_grace).await;
                        Err(ExecError::StreamClosed { stderr })
                    }
                    StreamReply::Io(source) => {
                        let worker = self.worker.take().expect("worker present");
                        let stderr = worker.shutdown(self.shutdown_grace).await;
                        Err(ExecError::Io { source, stderr })
                    }
                }
            }
            Err(_) => {
                let worker = self.worker.take().expect("worker present");
                let stderr = worker.shutdown(self.shutdown_grace).await;
                Err(ExecError::Timeout {
                    timeout: self.exec_timeout,
                    stderr,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests;
