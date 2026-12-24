//! Cross-platform event callback executor (at-least-once) and atomic cursor persistence.
mod cursor;
mod oneshot;
mod process;
mod stream;
mod types;

pub use cursor::CursorStore;
pub use process::MAX_STDERR_BYTES;
pub use types::{ExecError, ExecMode};

use std::time::Duration;
use stream::StreamWorker;

pub const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(30);
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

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
        self.worker.as_ref().and_then(StreamWorker::pid)
    }

    pub async fn deliver(&mut self, event_json: &str) -> Result<(), ExecError> {
        match self.mode {
            ExecMode::Oneshot => {
                oneshot::deliver(
                    &self.argv,
                    event_json,
                    self.exec_timeout,
                    self.shutdown_grace,
                )
                .await
            }
            ExecMode::Stream => {
                stream::deliver(
                    &mut self.worker,
                    &self.argv,
                    event_json,
                    self.exec_timeout,
                    self.shutdown_grace,
                )
                .await
            }
        }
    }

    pub async fn shutdown(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.shutdown(self.shutdown_grace).await;
        }
    }
}

#[cfg(test)]
mod tests;
