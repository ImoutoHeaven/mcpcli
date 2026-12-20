//! Native runtime isolation, local IPC, and filesystem operations.
pub mod local;
#[cfg(unix)]
mod unix;
#[cfg(all(test, windows, target_env = "msvc", feature = "legacy-windows"))]
mod win7_ole32_thunk;
#[cfg(windows)]
mod windows;
#[cfg(any(test, all(windows, feature = "legacy-windows")))]
mod windows_ancestry;
#[cfg(windows)]
pub(crate) mod windows_job;
#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "android", test))]
use std::ffi::OsStr;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Once;

static RING_PROVIDER: Once = Once::new();

pub(crate) fn install_crypto_provider() {
    RING_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn read_limited(reader: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(max as u64 + 1).read_to_end(&mut out)?;
    if out.len() > max {
        bail!("input exceeds the {max} byte limit");
    }
    Ok(out)
}

pub fn read_file(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = open_input(path).with_context(|| format!("cannot read {}", path.display()))?;
    if !file.metadata()?.is_file() {
        bail!("input must be a regular file");
    }
    read_limited(file, max)
}

/// Use the mapped executable on Linux and Android even if its pathname was replaced.
pub fn image_path() -> io::Result<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return Ok(PathBuf::from("/proc/self/exe"));
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    std::env::current_exe()
}

/// Incoming standard handles belong to this CLI, not to its detached descendants.
/// Rust duplicates explicitly configured child stdio with inheritance enabled when spawning.
pub fn initialize_standard_handles() -> io::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{
            HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
        };
        use windows_sys::Win32::System::Console::{
            GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        for stream in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // SAFETY: these process-owned handles stay open; only their inheritance flag changes.
            let handle = unsafe { GetStdHandle(stream) };
            if !handle.is_null()
                && handle != INVALID_HANDLE_VALUE
                && unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0
            {
                let err = io::Error::last_os_error();
                #[cfg(feature = "legacy-windows")]
                if err.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER as i32)
                {
                    continue;
                }
                return Err(err);
            }
        }
    }
    Ok(())
}

pub async fn interrupted() -> io::Result<i32> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(windows)]
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => { result?; Ok(130) },
        _ = terminate.recv() => Ok(143),
    }
}

#[cfg(any(windows, test))]
pub(crate) fn windows_app_dir_name_for(elevated: bool) -> &'static str {
    if elevated {
        "mcpcli-elevated"
    } else {
        "mcpcli"
    }
}

#[cfg(windows)]
pub(crate) fn windows_app_dir_name() -> io::Result<&'static str> {
    Ok(windows_app_dir_name_for(local::is_elevated()?))
}

pub fn default_runtime() -> io::Result<PathBuf> {
    #[cfg(windows)]
    let parent = std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("LOCALAPPDATA is not set"))?;
    #[cfg(unix)]
    let parent = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if cfg!(target_os = "android") {
                std::env::temp_dir()
            } else {
                PathBuf::from("/tmp")
            }
        });
    // The OS temporary directory can contain system aliases such as macOS /var.
    let parent = parent.canonicalize()?;
    #[cfg(windows)]
    let name = windows_app_dir_name()?.to_owned();
    #[cfg(unix)]
    let name = format!("mcpcli-{}", uid());
    Ok(parent.join(name))
}

#[cfg(any(windows, test))]
pub(crate) fn windows_endpoint_for(
    sid: &str,
    directory: &Path,
    control: bool,
    elevated: bool,
) -> PathBuf {
    let mut identity = sid.as_bytes().to_vec();
    identity.push(0);
    identity.extend_from_slice(directory.as_os_str().as_encoded_bytes());
    let hash = digest(&identity);
    let kind = if control { "control" } else { "data" };
    if elevated {
        PathBuf::from(format!(r"\\.\pipe\mcpcli-{}-e-{kind}", &hash[..32]))
    } else {
        PathBuf::from(format!(r"\\.\pipe\mcpcli-{}-{kind}", &hash[..32]))
    }
}

#[cfg(unix)]
pub(crate) fn unix_sun_path_len() -> usize {
    let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_path.len()
}

pub fn endpoint(directory: &Path, control: bool) -> io::Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = directory.join(if control { "control.sock" } else { "sock" });
        // Leave room for the terminating NUL on every supported Unix.
        if path.as_os_str().as_bytes().len() >= unix_sun_path_len() {
            return Err(io::Error::other(
                "runtime socket path is too long; choose a shorter MCPCLI_RUNTIME_DIR",
            ));
        }
        Ok(path)
    }
    #[cfg(windows)]
    {
        Ok(windows_endpoint_for(
            &local::user_sid()?,
            directory,
            control,
            local::is_elevated()?,
        ))
    }
}

pub(crate) struct RuntimeEndpoints {
    pub socket: PathBuf,
    pub control_socket: PathBuf,
    #[cfg(unix)]
    pub fallback_dirs: Vec<PathBuf>,
}

#[cfg(unix)]
pub(crate) fn resolve_runtime_endpoints_with_limit(
    canonical_root: &Path,
    namespace: &str,
    short_base: &Path,
    sun_path_len: usize,
) -> io::Result<RuntimeEndpoints> {
    use std::os::unix::ffi::OsStrExt;
    let directory = canonical_root.join(namespace);
    let direct_socket = directory.join("sock");
    let direct_control = directory.join("control.sock");
    if direct_control.as_os_str().as_bytes().len() < sun_path_len {
        return Ok(RuntimeEndpoints {
            socket: direct_socket,
            control_socket: direct_control,
            fallback_dirs: Vec::new(),
        });
    }
    if !short_base.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fallback temporary directory must be absolute",
        ));
    }
    let canonical_short_base = short_base.canonicalize()?;
    let short_dir = canonical_short_base.join(format!("mcpcli-{}", uid()));
    let mut key = canonical_root.as_os_str().as_encoded_bytes().to_vec();
    key.push(0);
    key.extend_from_slice(namespace.as_bytes());
    let hash16 = &digest(&key)[..16];
    #[cfg(target_os = "freebsd")]
    let (socket, control_socket, fallback_dirs) = {
        let leaf = short_dir.join(hash16);
        (
            leaf.join("sock"),
            leaf.join("control.sock"),
            vec![short_dir, leaf],
        )
    };
    #[cfg(not(target_os = "freebsd"))]
    let (socket, control_socket, fallback_dirs) = (
        short_dir.join(format!("{hash16}.sock")),
        short_dir.join(format!("{hash16}.control.sock")),
        vec![short_dir],
    );
    if control_socket.as_os_str().as_bytes().len() >= sun_path_len {
        return Err(io::Error::other(
            "runtime socket path is too long; choose a shorter MCPCLI_RUNTIME_DIR",
        ));
    }
    Ok(RuntimeEndpoints {
        socket,
        control_socket,
        fallback_dirs,
    })
}

pub(crate) fn resolve_runtime_endpoints(
    canonical_root: &Path,
    namespace: &str,
) -> io::Result<RuntimeEndpoints> {
    #[cfg(unix)]
    {
        let short_base = if cfg!(target_os = "android") {
            std::env::temp_dir()
        } else {
            PathBuf::from("/tmp")
        };
        resolve_runtime_endpoints_with_limit(
            canonical_root,
            namespace,
            &short_base,
            unix_sun_path_len(),
        )
    }
    #[cfg(windows)]
    {
        let directory = canonical_root.join(namespace);
        Ok(RuntimeEndpoints {
            socket: endpoint(&directory, false)?,
            control_socket: endpoint(&directory, true)?,
        })
    }
}

#[cfg(any(target_os = "android", test))]
fn load_pem_certs_from_file(path: &Path, out: &mut Vec<reqwest::Certificate>) {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    if !std::fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
        return;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(&bytes).flatten() {
        if let Ok(cert) = reqwest::Certificate::from_der(der.as_ref())
            && roots.add(der).is_ok()
        {
            roots.roots.clear();
            out.push(cert);
        }
    }
}

#[cfg(any(target_os = "android", test))]
fn load_pem_certs_from_dir(dir: &Path, out: &mut Vec<reqwest::Certificate>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        load_pem_certs_from_file(&entry.path(), out);
    }
}

#[cfg(any(target_os = "android", test))]
pub(crate) fn load_android_ca_certs_from(
    ssl_cert_file: Option<&OsStr>,
    ssl_cert_dir: Option<&OsStr>,
    prefix: Option<&OsStr>,
    system_dirs: &[&Path],
) -> io::Result<Vec<reqwest::Certificate>> {
    let cert_file = ssl_cert_file.filter(|value| !value.is_empty());
    let cert_dir = ssl_cert_dir.filter(|value| !value.is_empty());
    if cert_file.is_some() || cert_dir.is_some() {
        let mut certs = Vec::new();
        if let Some(file) = cert_file {
            load_pem_certs_from_file(Path::new(file), &mut certs);
        }
        if let Some(dirs) = cert_dir {
            for dir in std::env::split_paths(dirs) {
                if !dir.as_os_str().is_empty() {
                    load_pem_certs_from_dir(&dir, &mut certs);
                }
            }
        }
        if certs.is_empty() {
            return Err(io::Error::other(
                "no valid CA certificates found in SSL_CERT_FILE/SSL_CERT_DIR",
            ));
        }
        return Ok(certs);
    }
    let mut certs = Vec::new();
    if let Some(prefix) = prefix.filter(|value| !value.is_empty()) {
        load_pem_certs_from_file(&PathBuf::from(prefix).join("etc/tls/cert.pem"), &mut certs);
        if !certs.is_empty() {
            return Ok(certs);
        }
    }
    for dir in system_dirs {
        load_pem_certs_from_dir(dir, &mut certs);
        if !certs.is_empty() {
            return Ok(certs);
        }
    }
    Err(io::Error::other("no valid Android CA certificates found"))
}

#[cfg(target_os = "android")]
fn load_android_ca_certs() -> io::Result<Vec<reqwest::Certificate>> {
    let ssl_cert_file = std::env::var_os("SSL_CERT_FILE");
    let ssl_cert_dir = std::env::var_os("SSL_CERT_DIR");
    let prefix = std::env::var_os("PREFIX");
    load_android_ca_certs_from(
        ssl_cert_file.as_deref(),
        ssl_cert_dir.as_deref(),
        prefix.as_deref(),
        &[
            Path::new("/apex/com.android.conscrypt/cacerts"),
            Path::new("/system/etc/security/cacerts"),
        ],
    )
}

pub(crate) fn build_http_client(
    target_url: &str,
    allow_plain_http: bool,
    configure: impl Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
) -> io::Result<reqwest::Client> {
    install_crypto_provider();
    let is_plain_http =
        allow_plain_http && reqwest::Url::parse(target_url).is_ok_and(|u| u.scheme() == "http");
    #[cfg(target_os = "android")]
    {
        match load_android_ca_certs() {
            Ok(certs) => configure(reqwest::Client::builder())
                .tls_certs_only(certs)
                .build()
                .map_err(io::Error::other),
            Err(_) if is_plain_http => configure(reqwest::Client::builder())
                .tls_certs_only(std::iter::empty())
                .build()
                .map_err(io::Error::other),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        configure(reqwest::Client::builder())
            .build()
            .or_else(|error| {
                if is_plain_http {
                    configure(reqwest::Client::builder())
                        .tls_certs_only(std::iter::empty())
                        .build()
                } else {
                    Err(error)
                }
            })
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
pub(crate) fn test_http_client() -> reqwest::Client {
    install_crypto_provider();
    reqwest::Client::builder()
        .tls_certs_only(std::iter::empty())
        .build()
        .expect("test HTTP client")
}

#[cfg(test)]
pub(crate) fn test_tempdir() -> io::Result<tempfile::TempDir> {
    if cfg!(any(target_os = "android", windows)) {
        tempfile::tempdir()
    } else {
        tempfile::tempdir_in("/tmp")
    }
}

#[cfg(all(test, unix))]
pub(crate) const TEST_SH: &str = if cfg!(target_os = "android") {
    "/system/bin/sh"
} else {
    "/bin/sh"
};

pub use local::{DirectoryEntry, FileKind};

#[cfg(test)]
mod tests;

pub(crate) fn canonical_skill_root(path: &Path) -> io::Result<PathBuf> {
    canonical_skill_root_with(path, |path| path.canonicalize())
}

pub(crate) fn canonical_directory(path: &Path) -> io::Result<PathBuf> {
    canonical_directory_with(path, "configured directory", |path| path.canonicalize())
}

fn canonical_skill_root_with(
    path: &Path,
    canonicalize: impl FnOnce(&Path) -> io::Result<PathBuf>,
) -> io::Result<PathBuf> {
    canonical_directory_with(path, "skill root", canonicalize)
}

#[cfg(windows)]
fn normalize_directory_path(path: &Path) -> io::Result<PathBuf> {
    use std::path::Component;
    if !path.is_absolute()
        && (path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory path must not be drive-relative",
        ));
    }
    let is_verbatim = matches!(
        path.components().next(),
        Some(Component::Prefix(prefix)) if prefix.kind().is_verbatim()
    );
    if !is_verbatim {
        return Ok(path.components().collect());
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = normalized.pop();
            }
            Component::Normal(part) if part == "." => {}
            Component::Normal(part) if part == ".." => {
                let _ = normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

fn canonical_directory_with(
    path: &Path,
    label: &str,
    canonicalize: impl FnOnce(&Path) -> io::Result<PathBuf>,
) -> io::Result<PathBuf> {
    // Trailing separators or '/.' must not turn a symlink leaf into an ancestor.
    #[cfg(windows)]
    let path = normalize_directory_path(path)?;
    #[cfg(not(windows))]
    let path: PathBuf = path.components().collect();
    // Pin the configured leaf before canonicalization can follow a replacement link.
    let original = open_skill_root(&path)?;
    let resolved = canonicalize(&path)?;
    let verified = open_skill_root(&resolved)?;
    if !same_file(&original, &verified)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{label} changed during canonicalization"),
        ));
    }
    Ok(resolved)
}
