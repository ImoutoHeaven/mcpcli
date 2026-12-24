use super::*;
use crate::events_exec::process::is_broken_pipe;
#[cfg(windows)]
use std::io::{Read, Write};

#[test]
fn executor_rejects_empty_argv() {
    assert!(matches!(
        CallbackExecutor::new(vec![], ExecMode::Oneshot, DEFAULT_EXEC_TIMEOUT),
        Err(ExecError::InvalidConfig(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn oneshot_succeeds_and_delivers_json_over_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("event.json");
    let script = format!("cat > '{}'", out.display());
    let mut exec =
        CallbackExecutor::new(sh(&script), ExecMode::Oneshot, Duration::from_secs(5)).unwrap();

    let payload = r#"{"eventId":"evt-1","data":{"ok":true}}"#;
    exec.deliver(payload).await.unwrap();
    let saved = std::fs::read_to_string(&out).unwrap();
    assert_eq!(saved.trim(), payload);
}

#[cfg(unix)]
#[tokio::test]
async fn oneshot_non_zero_exit_captures_exit_code_and_bounded_stderr() {
    let script = "cat >/dev/null; printf 'fatal error\\n' >&2; exit 7";
    let mut exec =
        CallbackExecutor::new(sh(script), ExecMode::Oneshot, Duration::from_secs(5)).unwrap();

    let err = exec.deliver(r#"{"id":1}"#).await.unwrap_err();
    match err {
        ExecError::NonZeroExit { code, stderr } => {
            assert_eq!(code, Some(7));
            assert!(stderr.contains("fatal error"), "stderr={stderr:?}");
        }
        other => panic!("expected NonZeroExit, got {other:?}"),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn oneshot_catches_broken_pipe_and_reaps_real_exit_code() {
    // Exit immediately without reading stdin while writing >128 KiB payload to force EPIPE.
    let script = "printf 'early exit\\n' >&2; exit 42";
    let mut exec =
        CallbackExecutor::new(sh(script), ExecMode::Oneshot, Duration::from_secs(5)).unwrap();

    let big = format!(r#"{{"pad":"{}"}}"#, "x".repeat(256 * 1024));
    let err = exec.deliver(&big).await.unwrap_err();
    match err {
        ExecError::NonZeroExit { code, stderr } => {
            assert_eq!(code, Some(42));
            assert!(stderr.contains("early exit"), "stderr={stderr:?}");
        }
        other => panic!("expected NonZeroExit after BrokenPipe, got {other:?}"),
    }
}

#[tokio::test]
async fn oneshot_rejects_early_success_after_broken_pipe() {
    #[cfg(unix)]
    let argv = sh("exit 0");
    #[cfg(windows)]
    let argv = native_callback_argv(ONESHOT_EARLY_EXIT_HELPER);
    let mut exec = CallbackExecutor::new(argv, ExecMode::Oneshot, Duration::from_secs(15)).unwrap();
    let event = format!(r#"{{"data":"{}"}}"#, "x".repeat(256 * 1024));
    let err = exec.deliver(&event).await.unwrap_err();
    assert!(
        matches!(&err, ExecError::Io { source, .. } if is_broken_pipe(source)),
        "got {err:?}"
    );
    #[cfg(windows)]
    assert!(err.stderr().contains("exiting without reading stdin"));
}

#[cfg(windows)]
const ONESHOT_STDIN_HELPER: &str =
    "events_exec::tests::oneshot::windows_oneshot_stdin_helper_entry";
#[cfg(windows)]
const ONESHOT_FAILURE_HELPER: &str =
    "events_exec::tests::oneshot::windows_oneshot_failure_helper_entry";
#[cfg(windows)]
const ONESHOT_EARLY_EXIT_HELPER: &str =
    "events_exec::tests::oneshot::windows_oneshot_early_exit_helper_entry";

#[cfg(windows)]
#[test]
fn windows_oneshot_stdin_helper_entry() {
    if !selected_helper(ONESHOT_STDIN_HELPER) {
        return;
    }
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    assert_eq!(
        input,
        concat!(r#"{"eventId":"win-1","data":{"ok":true}}"#, "\n")
    );
}

#[cfg(windows)]
#[test]
fn windows_oneshot_failure_helper_entry() {
    if !selected_helper(ONESHOT_FAILURE_HELPER) {
        return;
    }
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    assert_eq!(input, concat!(r#"{"id":1}"#, "\n"));
    let mut stderr = std::io::stderr().lock();
    writeln!(stderr, "win fatal").unwrap();
    stderr.flush().unwrap();
    std::process::exit(7);
}

#[cfg(windows)]
#[test]
fn windows_oneshot_early_exit_helper_entry() {
    // A shell may consume redirected input before executing its exit command.
    if selected_helper(ONESHOT_EARLY_EXIT_HELPER) {
        eprintln!("exiting without reading stdin");
    }
}

#[cfg(windows)]
#[tokio::test]
async fn windows_oneshot_succeeds_and_delivers_json_over_stdin() {
    let mut exec = CallbackExecutor::new(
        native_callback_argv(ONESHOT_STDIN_HELPER),
        ExecMode::Oneshot,
        Duration::from_secs(15),
    )
    .unwrap();

    let payload = r#"{"eventId":"win-1","data":{"ok":true}}"#;
    exec.deliver(payload).await.unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn windows_oneshot_non_zero_exit_captures_exit_code_and_stderr() {
    let mut exec = CallbackExecutor::new(
        native_callback_argv(ONESHOT_FAILURE_HELPER),
        ExecMode::Oneshot,
        Duration::from_secs(15),
    )
    .unwrap();

    let err = exec.deliver(r#"{"id":1}"#).await.unwrap_err();
    match err {
        ExecError::NonZeroExit { code, stderr } => {
            assert_eq!(code, Some(7));
            assert!(stderr.contains("win fatal"), "stderr={stderr:?}");
        }
        other => panic!("expected NonZeroExit, got {other:?}"),
    }
}

#[cfg(windows)]
#[tokio::test]
async fn windows_oneshot_timeout_reaps_job() {
    let script = "Start-Sleep -Seconds 60";
    let mut exec = CallbackExecutor::new(ps(script), ExecMode::Oneshot, Duration::from_millis(500))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(200));

    let err = exec.deliver(r#"{"id":1}"#).await.unwrap_err();
    assert!(matches!(err, ExecError::Timeout { .. }), "got {err:?}");
}
