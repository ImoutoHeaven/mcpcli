use super::types::ExecMode;
#[cfg(unix)]
use crate::platform;
#[cfg(windows)]
use crate::platform::windows_job;
use std::{
    collections::VecDeque,
    io,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command},
    task::JoinHandle,
    time::{Instant, timeout},
};

pub const MAX_STDERR_BYTES: usize = 64 * 1024;
const STDERR_DRAIN_WAIT: Duration = Duration::from_millis(200);

pub(super) struct Attempt {
    start: Instant,
    limit: Duration,
}

impl Attempt {
    pub(super) fn new(limit: Duration) -> Self {
        Self {
            start: Instant::now(),
            limit,
        }
    }

    pub(super) async fn wait<T>(&self, operation: impl Future<Output = T>) -> Option<T> {
        let remaining = self.limit.saturating_sub(self.start.elapsed());
        if remaining.is_zero() {
            return None;
        }
        // Tokio polls the operation first when it and the timer are both ready.
        timeout(remaining, operation)
            .await
            .ok()
            .filter(|_| self.start.elapsed() < self.limit)
    }
}

pub(super) fn is_broken_pipe(err: &io::Error) -> bool {
    #[cfg(windows)]
    let windows_broken_pipe = matches!(err.raw_os_error(), Some(109 | 232));
    #[cfg(not(windows))]
    let windows_broken_pipe = false;
    err.kind() == io::ErrorKind::BrokenPipe || windows_broken_pipe
}

pub(super) struct BoundedStderr {
    buf: Arc<Mutex<VecDeque<u8>>>,
    task: JoinHandle<()>,
}

impl BoundedStderr {
    pub(super) fn spawn(mut stderr: ChildStderr) -> Self {
        let buf = Arc::new(Mutex::new(VecDeque::new()));
        let shared = buf.clone();
        let task = tokio::spawn(async move {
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
        Self { buf, task }
    }

    pub(super) async fn drain(&mut self) {
        let _ = timeout(STDERR_DRAIN_WAIT, &mut self.task).await;
        self.task.abort();
    }

    pub(super) fn snapshot(&self) -> String {
        let guard = self.buf.lock().unwrap_or_else(|p| p.into_inner());
        let (a, b) = guard.as_slices();
        let mut bytes = Vec::with_capacity(guard.len());
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Drop for BoundedStderr {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct ProcessTree {
    child: Option<Child>,
    #[cfg(unix)]
    group: Option<i32>,
    #[cfg(windows)]
    job: Option<windows_job::Job>,
}

impl ProcessTree {
    pub(super) async fn spawn(argv: &[String], mode: ExecMode) -> io::Result<Self> {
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

    pub(super) fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut().and_then(|c| c.stdin.take())
    }

    pub(super) fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    pub(super) fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    #[cfg(test)]
    pub(super) fn child(&mut self) -> &mut Child {
        self.child.as_mut().unwrap()
    }

    #[cfg(all(test, unix))]
    pub(super) fn group(&self) -> Option<i32> {
        self.group
    }

    #[cfg(test)]
    pub(super) fn id(&self) -> Option<u32> {
        self.child.as_ref().and_then(Child::id)
    }

    pub(super) async fn wait_exit(
        &mut self,
        write_failed: bool,
        attempt: &Attempt,
    ) -> io::Result<Option<std::process::ExitStatus>> {
        #[cfg(unix)]
        {
            // Decide timeout while the unreaped leader still pins its helpers' PGID.
            let Some(success) = attempt
                .wait(platform::wait_child_success_unreaped(&mut self.group))
                .await
                .transpose()?
            else {
                return Ok(None);
            };
            if !success || write_failed {
                self.signal_group(libc::SIGKILL);
            }
        }
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("callback child already reaped"))?;
        #[cfg(unix)]
        let status = {
            let status = child.wait().await?;
            self.group = None;
            status
        };
        #[cfg(windows)]
        let status = {
            let _ = write_failed;
            let Some(status) = attempt.wait(child.wait()).await.transpose()? else {
                return Ok(None);
            };
            status
        };
        self.child = None;
        Ok(Some(status))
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
    pub(super) async fn kill_tree(&mut self, grace: Duration) {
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
    pub(super) async fn shutdown_graceful(&mut self, stdin: Option<ChildStdin>, grace: Duration) {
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
    pub(super) async fn kill_tree(&mut self, grace: Duration) {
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
    pub(super) async fn shutdown_graceful(&mut self, stdin: Option<ChildStdin>, grace: Duration) {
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
