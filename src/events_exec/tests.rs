mod cursor;
mod oneshot;
mod process;
mod stream;

use super::*;

#[cfg(unix)]
fn sh(script: &str) -> Vec<String> {
    vec![
        crate::platform::TEST_SH.to_owned(),
        "-c".to_owned(),
        script.to_owned(),
    ]
}

#[cfg(windows)]
fn selected_helper(name: &str) -> bool {
    std::env::args_os().any(|arg| arg == "--exact") && std::env::args_os().any(|arg| arg == name)
}

#[cfg(windows)]
fn native_callback_argv(name: &str) -> Vec<String> {
    vec![
        std::env::current_exe()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned(),
        "--exact".to_owned(),
        name.to_owned(),
        "--nocapture".to_owned(),
        "--test-threads=1".to_owned(),
    ]
}

#[cfg(windows)]
fn ps(script: &str) -> Vec<String> {
    vec![
        "powershell.exe".to_owned(),
        "-NoProfile".to_owned(),
        "-NonInteractive".to_owned(),
        "-Command".to_owned(),
        script.to_owned(),
    ]
}
