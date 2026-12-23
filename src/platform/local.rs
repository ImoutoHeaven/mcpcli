//! The local byte streams the daemon listens on and a client connects to: a named pipe whose
//! access is the current user's alone on Windows, a Unix socket elsewhere.

use std::ffi::{OsStr, OsString};
use std::io;

#[derive(Clone, Copy)]
pub enum FileKind {
    File,
    Directory,
    Link,
    Other,
}

impl FileKind {
    pub fn is_file(self) -> bool {
        matches!(self, Self::File)
    }
    pub fn is_dir(self) -> bool {
        matches!(self, Self::Directory)
    }
    pub fn is_symlink(self) -> bool {
        matches!(self, Self::Link)
    }
}

pub struct DirectoryEntry {
    pub name: OsString,
    pub kind: FileKind,
}

/// The server side of one accepted connection.
#[cfg(windows)]
pub type Conn = tokio::net::windows::named_pipe::NamedPipeServer;
/// The server side of one accepted connection.
#[cfg(unix)]
pub type Conn = tokio::net::UnixStream;

/// The client side of one connection.
#[cfg(windows)]
pub type Client = tokio::net::windows::named_pipe::NamedPipeClient;
/// The client side of one connection.
#[cfg(unix)]
pub type Client = tokio::net::UnixStream;

/// How long a client waits between attempts on a busy pipe.
#[cfg(windows)]
const CONNECT_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);
/// Maximum time a client waits for a busy pipe instance to become available.
#[cfg(windows)]
const CONNECT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// A listening endpoint: the daemon's side of every connection it will accept.
pub struct Listener {
    #[cfg(windows)]
    name: std::ffi::OsString,
    #[cfg(windows)]
    attributes: SecurityAttributes,
    #[cfg(windows)]
    current: Conn,
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
}

impl Listener {
    /// Listens on `name`: a pipe name on Windows, a socket path on Unix, whose parent directory
    /// the caller made private.
    pub fn bind(name: &OsStr) -> io::Result<Listener> {
        #[cfg(windows)]
        {
            let attributes = SecurityAttributes::owner_only(false, is_elevated()?)?;
            // Only the first instance creates the name, so a second listener on a live name
            // fails instead of joining it.
            let options = server_options(true);
            let current = attributes.with_raw(|raw| {
                // SAFETY: `raw` points at valid attributes for the length of this call.
                unsafe { options.create_with_security_attributes_raw(name, raw) }
            })?;
            Ok(Listener {
                name: name.to_os_string(),
                attributes,
                current,
            })
        }
        #[cfg(unix)]
        {
            Ok(Listener {
                inner: tokio::net::UnixListener::bind(name)?,
            })
        }
    }

    /// Waits for the next connection.
    pub async fn accept(&mut self) -> io::Result<Conn> {
        #[cfg(windows)]
        {
            if let Err(error) = self.current.connect().await {
                if is_pipe_disconnect(&error) {
                    // Replace the broken pipe instance so subsequent accept() calls do not
                    // keep polling a disconnected handle.
                    self.current = self.next_instance()?;
                }
                return Err(error);
            }
            // The next instance exists before the accepted one is handed out: a client that
            // connects the moment this returns finds a pipe to open rather than a busy name.
            let next = self.next_instance()?;
            Ok(std::mem::replace(&mut self.current, next))
        }
        #[cfg(unix)]
        {
            let (stream, _address) = self.inner.accept().await?;
            Ok(stream)
        }
    }
}

#[cfg(windows)]
impl Listener {
    fn next_instance(&self) -> io::Result<Conn> {
        let options = server_options(false);
        self.attributes.with_raw(|raw| {
            // SAFETY: `raw` points at valid attributes for the length of this call.
            unsafe { options.create_with_security_attributes_raw(&self.name, raw) }
        })
    }
}

#[cfg(windows)]
pub(crate) fn is_pipe_disconnect(error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED};

    error.kind() == io::ErrorKind::BrokenPipe
        || matches!(
            error.raw_os_error(),
            Some(code)
                if code == ERROR_NO_DATA as i32 || code == ERROR_PIPE_NOT_CONNECTED as i32
        )
}

/// Connects to the listener on `name`.
pub async fn connect(name: &OsStr) -> io::Result<Client> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT};
        let deadline = std::time::Instant::now() + CONNECT_WAIT;
        loop {
            let mut options = tokio::net::windows::named_pipe::ClientOptions::new();
            options.security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS);
            match options.open(name) {
                Ok(client) => return Ok(client),
                // Every instance is serving someone else: wait for one to come free.
                Err(error)
                    if error.raw_os_error()
                        == Some(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32)
                        && std::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(CONNECT_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
    #[cfg(unix)]
    {
        tokio::net::UnixStream::connect(name).await
    }
}

#[cfg(windows)]
fn server_options(first: bool) -> tokio::net::windows::named_pipe::ServerOptions {
    let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
    // A pipe name is machine-wide, so it refuses remote clients: only this machine reaches it,
    // and the DACL below limits it to this user.
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    options
}

/// A security descriptor with a protected DACL that grants full access to the current user and to
/// nobody else. A pipe and a directory both use one, with different inheritance.
///
/// The descriptor is held as an address rather than a pointer, so a listener stays `Send`: it is
/// read only while an object is created, and this value owns it until it is freed.
#[cfg(windows)]
pub(crate) struct SecurityAttributes {
    descriptor: usize,
}

#[cfg(any(windows, test))]
pub(crate) fn owner_only_sddl(sid: &str, inherit: bool, high_integrity: bool) -> String {
    let ace = if inherit { "OICI" } else { "" };
    if high_integrity {
        format!("D:P(A;{ace};GA;;;{sid})S:(ML;{ace};NWNR;;;HI)")
    } else {
        format!("D:P(A;{ace};GA;;;{sid})")
    }
}

#[cfg(windows)]
impl SecurityAttributes {
    /// The owner-only descriptor. `inherit` also applies the ACE to children, which a directory
    /// needs and a pipe does not. `high_integrity` attaches a High Mandatory Integrity Label so
    /// non-elevated processes of the same user cannot access elevated objects.
    pub(crate) fn owner_only(inherit: bool, high_integrity: bool) -> io::Result<Self> {
        let sddl = owner_only_sddl(&user_sid()?, inherit, high_integrity);
        let wide = wide(&sddl);
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated, and the call writes the descriptor it allocates.
        let converted = unsafe {
            windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::other(format!(
                "cannot build the security descriptor {sddl:?}: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self {
            descriptor: descriptor as usize,
        })
    }

    /// Calls `create` with the raw attributes, which are valid for the length of the call.
    pub(crate) fn with_raw<T>(&self, create: impl FnOnce(*mut std::ffi::c_void) -> T) -> T {
        let mut raw = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: self.descriptor
                as windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
            bInheritHandle: 0,
        };
        create((&mut raw as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast())
    }
}

#[cfg(windows)]
impl Drop for SecurityAttributes {
    fn drop(&mut self) {
        // SAFETY: the descriptor came from the SDDL conversion above and is freed once.
        unsafe {
            windows_sys::Win32::Foundation::LocalFree(
                self.descriptor as windows_sys::Win32::Foundation::HLOCAL,
            );
        }
    }
}

#[cfg(windows)]
const SDDL_REVISION_1: u32 = 1;

/// The current user's SID as `S-1-5-...`, which is what the pipe's DACL names.
#[cfg(windows)]
pub fn user_sid() -> io::Result<String> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: GetCurrentProcess returns the current-process pseudo-handle.
    with_process_token(unsafe { GetCurrentProcess() }, token_user_sid)
}

/// Reports whether the current process token is UAC-elevated.
#[cfg(windows)]
pub fn is_elevated() -> io::Result<bool> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: GetCurrentProcess returns the current-process pseudo-handle.
    with_process_token(unsafe { GetCurrentProcess() }, token_is_elevated)
}

#[cfg(windows)]
fn with_process_token<T>(
    process: windows_sys::Win32::Foundation::HANDLE,
    f: impl FnOnce(windows_sys::Win32::Foundation::HANDLE) -> io::Result<T>,
) -> io::Result<T> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::OpenProcessToken;

    let mut raw_token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is a valid process handle; the opened token handle is wrapped below.
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw_token) };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded and returned an owned kernel handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
    f(token.as_raw_handle())
}

#[cfg(windows)]
fn token_is_elevated(token: windows_sys::Win32::Foundation::HANDLE) -> io::Result<bool> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TokenElevation};

    let mut elevation = TOKEN_ELEVATION::default();
    let mut needed = 0u32;
    // SAFETY: `elevation` is a writable TOKEN_ELEVATION matching the passed byte size.
    let filled = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            std::ptr::addr_of_mut!(elevation).cast::<std::ffi::c_void>(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut needed,
        )
    };
    if filled == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(elevation.TokenIsElevated != 0)
}

#[cfg(windows)]
#[derive(PartialEq, Eq)]
pub(super) struct ProcessIdentity {
    sid: String,
    elevated: bool,
}

#[cfg(windows)]
impl ProcessIdentity {
    pub(super) fn current() -> io::Result<Self> {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        // SAFETY: GetCurrentProcess returns the current-process pseudo-handle.
        with_process_token(unsafe { GetCurrentProcess() }, Self::from_token)
    }

    fn from_token(token: windows_sys::Win32::Foundation::HANDLE) -> io::Result<Self> {
        Ok(Self {
            sid: token_user_sid(token)?,
            elevated: token_is_elevated(token)?,
        })
    }

    pub(super) fn verify_peer(
        &self,
        pipe: windows_sys::Win32::Foundation::HANDLE,
        process_id: unsafe extern "system" fn(
            windows_sys::Win32::Foundation::HANDLE,
            *mut u32,
        ) -> windows_sys::core::BOOL,
    ) -> io::Result<()> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        };

        let denied = |message: String| io::Error::new(io::ErrorKind::PermissionDenied, message);
        let mut pid = 0;
        // SAFETY: the caller owns a live pipe handle and pid is writable.
        if unsafe { process_id(pipe, &mut pid) } == 0 {
            return Err(denied(format!(
                "cannot query pipe peer process: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: OpenProcess takes a numeric PID; the returned handle is wrapped below.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if raw.is_null() {
            return Err(denied(format!(
                "cannot open pipe peer process {pid}: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: OpenProcess succeeded and returned an owned non-null kernel handle.
        let process = unsafe { OwnedHandle::from_raw_handle(raw) };
        let peer = with_process_token(process.as_raw_handle(), Self::from_token)
            .map_err(|error| denied(format!("cannot query pipe peer token: {error}")))?;
        // SAFETY: process is live as a handle and was opened with PROCESS_SYNCHRONIZE.
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            return Err(denied("cannot verify pipe peer process is running".into()));
        }
        if peer != *self {
            return Err(denied(
                "pipe peer has a different account or elevation".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(all(windows, test))]
#[tokio::test]
async fn named_pipe_requires_the_same_user_and_elevation() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

    let name =
        std::ffi::OsString::from(format!(r"\\.\pipe\mcpcli-peer-test-{}", std::process::id()));
    let mut listener = Listener::bind(&name).unwrap();
    let client = connect(&name).await.unwrap();
    let _server = listener.accept().await.unwrap();
    let check = |identity: &ProcessIdentity| {
        identity.verify_peer(client.as_raw_handle(), GetNamedPipeServerProcessId)
    };
    let mut expected = ProcessIdentity::current().unwrap();
    check(&expected).unwrap();
    expected.elevated = !expected.elevated;
    let elevation = check(&expected).unwrap_err();
    expected.elevated = !expected.elevated;
    expected.sid.push_str("-1");
    let account = check(&expected).unwrap_err();
    for error in [elevation, account] {
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "pipe peer has a different account or elevation"
        );
    }
}

#[cfg(all(windows, test))]
#[test]
fn pipe_disconnect_error_classification() {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED,
    };

    assert!(is_pipe_disconnect(&io::Error::new(
        io::ErrorKind::BrokenPipe,
        "broken"
    )));
    assert!(is_pipe_disconnect(&io::Error::from_raw_os_error(
        ERROR_NO_DATA as i32
    )));
    assert!(is_pipe_disconnect(&io::Error::from_raw_os_error(
        ERROR_PIPE_NOT_CONNECTED as i32
    )));
    assert!(!is_pipe_disconnect(&io::Error::from_raw_os_error(
        ERROR_ACCESS_DENIED as i32
    )));
}

#[cfg(windows)]
fn token_user_sid(token: windows_sys::Win32::Foundation::HANDLE) -> io::Result<String> {
    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};

    let mut needed = 0u32;
    // SAFETY: a null buffer with no length is the documented size query; its error is expected.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    // The buffer is word-sized, so the TOKEN_USER the call writes into it is aligned.
    let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    let length = (buffer.len() * std::mem::size_of::<usize>()) as u32;
    // SAFETY: the buffer holds `length` bytes, and the call writes at most `needed` of them.
    let filled = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast::<std::ffi::c_void>(),
            length,
            &mut needed,
        )
    };
    if filled == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call filled the buffer with a TOKEN_USER whose SID points inside it.
    let user: &TOKEN_USER = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `user.User.Sid` is a valid SID, and the string it returns is freed on drop.
    let converted = unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    struct LocalFreeGuard(*mut u16);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            // SAFETY: the string came from ConvertSidToStringSidW and is freed once.
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
    let _guard = LocalFreeGuard(text);
    // SAFETY: `text` is a NUL-terminated string the call allocated and `_guard` keeps it live.
    Ok(unsafe { wide_to_string(text) })
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
///
/// `text` must point at a NUL-terminated UTF-16 string.
#[cfg(windows)]
unsafe fn wide_to_string(text: *const u16) -> String {
    let mut length = 0;
    // SAFETY: the caller promises a terminated string, so this stops at its terminator.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: the string is `length` units long and the loop above reached its terminator.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}
