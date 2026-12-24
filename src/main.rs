mod cli;
#[cfg(all(windows, target_env = "msvc", feature = "legacy-windows"))]
mod win7_ole32_thunk {
    include!("platform/win7_ole32_thunk.rs");
}

use clap::Parser;
use cli::args::Cli;
use std::time::Duration;

fn main() -> std::process::ExitCode {
    if let Err(error) = mcpcli::platform::initialize_standard_handles() {
        eprintln!("mcpcli: cannot initialize standard handles: {error}");
        return std::process::ExitCode::FAILURE;
    }
    let cli = match Cli::try_parse().and_then(Cli::with_config_env) {
        Ok(cli) => cli,
        Err(error) => {
            if error.print().is_err() {
                return std::process::ExitCode::FAILURE;
            }
            return std::process::ExitCode::from(error.exit_code() as u8);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("mcpcli: cannot start async runtime: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(Box::pin(cli::entry(cli)));
    // Drop async transports before exit, while bounding an interrupted stdin blocking reader.
    runtime.shutdown_timeout(Duration::from_secs(3));
    std::process::ExitCode::from(code as u8)
}
