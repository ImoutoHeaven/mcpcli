//! A child starts suspended so it cannot create descendants before joining its job.
#[cfg(feature = "legacy-windows")]
use super::windows_ancestry::verified;
#[cfg(feature = "legacy-windows")]
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use tokio::process::{Child, Command};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, GetProcessIdOfThread, OpenThread, ResumeThread,
            THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
        },
    },
};

enum JobInner {
    Job(OwnedHandle),
    #[cfg(feature = "legacy-windows")]
    ToolHelpFallback {
        root: OwnedHandle,
        root_pid: u32,
        root_creation_time: u64,
    },
}

pub(crate) struct Job(JobInner);

#[cfg(feature = "legacy-windows")]
impl Drop for Job {
    fn drop(&mut self) {
        if matches!(self.0, JobInner::ToolHelpFallback { .. }) {
            let _ = self.terminate();
        }
    }
}

const SUSPENDED: u32 = CREATE_NO_WINDOW | CREATE_SUSPENDED;

pub(crate) async fn spawn_in_job(command: &mut Command) -> io::Result<(Child, Job)> {
    spawn_and_resume(command, Job::assign, resume).await
}

async fn spawn_and_resume(
    command: &mut Command,
    mut assign: impl FnMut(&OwnedHandle, &Child) -> io::Result<()>,
    resume: impl FnOnce(u32) -> io::Result<()>,
) -> io::Result<(Child, Job)> {
    let handle = Job::create_kill_on_close()?;
    let mut child = command.creation_flags(SUSPENDED).spawn()?;
    let (mut child, job) = match assign(&handle, &child) {
        Ok(()) => (child, Job(JobInner::Job(handle))),
        Err(error) => {
            // Tokio's kill waits for exit. Never retry if the suspended child may still exist.
            child.kill().await?;
            #[cfg(not(feature = "legacy-windows"))]
            return Err(error);
            #[cfg(feature = "legacy-windows")]
            {
                if !access_denied(&error) {
                    return Err(error);
                }
                try_breakaway(command, handle, assign).await?
            }
        }
    };
    if let Err(error) = child_pid(&child).and_then(resume) {
        child.kill().await?;
        return Err(error);
    }
    Ok((child, job))
}

fn child_pid(child: &Child) -> io::Result<u32> {
    child
        .id()
        .ok_or_else(|| io::Error::other("MCP child has no PID"))
}

#[cfg(feature = "legacy-windows")]
fn access_denied(error: &io::Error) -> bool {
    error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32)
}

#[cfg(feature = "legacy-windows")]
async fn try_breakaway(
    command: &mut Command,
    handle: OwnedHandle,
    assign: impl FnOnce(&OwnedHandle, &Child) -> io::Result<()>,
) -> io::Result<(Child, Job)> {
    use windows_sys::Win32::System::Threading::CREATE_BREAKAWAY_FROM_JOB;

    match command
        .creation_flags(SUSPENDED | CREATE_BREAKAWAY_FROM_JOB)
        .spawn()
    {
        Ok(mut child) => match assign(&handle, &child) {
            Ok(()) => return Ok((child, Job(JobInner::Job(handle)))),
            Err(error) => {
                child.kill().await?;
                if !access_denied(&error) {
                    return Err(error);
                }
            }
        },
        Err(error) if !access_denied(&error) => return Err(error),
        Err(_) => {}
    }

    // shortcut: under a breakaway-forbidding Win7 parent Job, nested Jobs are unavailable;
    // a grandchild whose intermediate parent already exited cannot be guaranteed killed.
    let mut child = command.creation_flags(SUSPENDED).spawn()?;
    match Job::pin_root(&child) {
        Ok(job) => Ok((child, job)),
        Err(error) => {
            child.kill().await?;
            Err(error)
        }
    }
}

impl Job {
    fn create_kill_on_close() -> io::Result<OwnedHandle> {
        // SAFETY: null arguments create a new unnamed, non-inheritable job.
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: this is the newly created handle, owned exactly once.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the handle and correctly sized information buffer are live.
        if unsafe {
            SetInformationJobObject(
                handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(handle)
    }

    fn assign(handle: &OwnedHandle, child: &Child) -> io::Result<()> {
        let process = child
            .raw_handle()
            .ok_or_else(|| io::Error::other("MCP child has no process handle"))?;
        // SAFETY: the suspended child and job handles remain live through assignment.
        if unsafe { AssignProcessToJobObject(handle.as_raw_handle(), process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(feature = "legacy-windows")]
    fn pin_root(child: &Child) -> io::Result<Self> {
        use windows_sys::Win32::System::Threading::{
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        };
        let root_pid = child_pid(child)?;
        let root = open_process(
            root_pid,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
        )?;
        let root_creation_time = creation_time(&root)?;
        Ok(Self(JobInner::ToolHelpFallback {
            root,
            root_pid,
            root_creation_time,
        }))
    }

    pub(crate) fn terminate(&self) -> io::Result<()> {
        match &self.0 {
            JobInner::Job(handle) => {
                // SAFETY: this owned handle has JOB_OBJECT_TERMINATE access.
                if unsafe { TerminateJobObject(handle.as_raw_handle(), 1) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }
            #[cfg(feature = "legacy-windows")]
            JobInner::ToolHelpFallback {
                root,
                root_pid,
                root_creation_time,
            } => toolhelp_kill(root, *root_pid, *root_creation_time),
        }
    }

    pub(crate) fn is_empty(&self) -> io::Result<bool> {
        match &self.0 {
            JobInner::Job(handle) => {
                let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                // SAFETY: the information class matches the live output buffer.
                if unsafe {
                    QueryInformationJobObject(
                        handle.as_raw_handle(),
                        JobObjectBasicAccountingInformation,
                        (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                        std::mem::size_of_val(&info) as u32,
                        std::ptr::null_mut(),
                    )
                } == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(info.ActiveProcesses == 0)
            }
            #[cfg(feature = "legacy-windows")]
            JobInner::ToolHelpFallback {
                root,
                root_pid,
                root_creation_time,
            } => toolhelp_is_empty(root, *root_pid, *root_creation_time),
        }
    }
}

fn resume(pid: u32) -> io::Result<()> {
    // SAFETY: TH32CS_SNAPTHREAD ignores the process ID argument.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the newly created snapshot is owned here.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut found = false;
    // SAFETY: the live snapshot and output structure have the expected types.
    let mut more = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == pid {
            resume_owned_thread(pid, entry.th32ThreadID)?;
            found = true;
        }
        // SAFETY: the snapshot and output buffer remain live.
        more = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) } != 0;
    }
    if !found {
        return Err(io::Error::other(
            "cannot find the suspended MCP child thread",
        ));
    }
    Ok(())
}

fn resume_owned_thread(pid: u32, tid: u32) -> io::Result<()> {
    // A snapshot is only a hint: an exited thread's ID may already have been reused.
    let raw = unsafe {
        OpenThread(
            THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
            0,
            tid,
        )
    };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenThread returned a new owned handle.
    let thread = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: the live handle has THREAD_QUERY_LIMITED_INFORMATION access.
    if unsafe { GetProcessIdOfThread(thread.as_raw_handle()) } != pid {
        return Err(io::Error::other("MCP child thread ownership changed"));
    }
    // SAFETY: the verified child thread handle has THREAD_SUSPEND_RESUME access.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(feature = "legacy-windows")]
fn open_process(pid: u32, rights: u32) -> io::Result<OwnedHandle> {
    // SAFETY: Windows checks the requested access; a non-null result is a new owned handle.
    let raw = unsafe { windows_sys::Win32::System::Threading::OpenProcess(rights, 0, pid) };
    if raw.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
}

#[cfg(feature = "legacy-windows")]
fn creation_time(process: &OwnedHandle) -> io::Result<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: all four output structs are writable and the process handle stays live.
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

#[cfg(feature = "legacy-windows")]
fn gone(error: &io::Error) -> bool {
    error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER as i32)
}

#[cfg(feature = "legacy-windows")]
fn signaled(process: &OwnedHandle) -> bool {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    // SAFETY: nonblocking wait on a live handle with SYNCHRONIZE access.
    unsafe { WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
}

#[cfg(feature = "legacy-windows")]
fn gone_or_exited(pid: u32) -> bool {
    match open_process(
        pid,
        windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE,
    ) {
        Ok(process) => signaled(&process),
        Err(error) => gone(&error),
    }
}

#[cfg(feature = "legacy-windows")]
struct Pin {
    process: OwnedHandle,
    can_wait: bool,
    born: u64,
}

#[cfg(feature = "legacy-windows")]
impl Pin {
    fn open(pid: u32) -> io::Result<Self> {
        use windows_sys::Win32::System::Threading::{
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        };
        let (process, can_wait) =
            match open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE) {
                Ok(process) => (process, true),
                Err(error) if !gone(&error) => {
                    (open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?, false)
                }
                Err(error) => return Err(error),
            };
        let born = creation_time(&process)?;
        Ok(Self {
            process,
            can_wait,
            born,
        })
    }

    fn exited(&self) -> bool {
        use windows_sys::Win32::Foundation::STILL_ACTIVE;
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;
        if self.can_wait {
            return signaled(&self.process);
        }
        let mut code = 0;
        // SAFETY: the query handle is live and code is writable.
        unsafe {
            GetExitCodeProcess(self.process.as_raw_handle(), &mut code) != 0
                && code != STILL_ACTIVE as u32
        }
    }
}

#[cfg(feature = "legacy-windows")]
fn has_entry(ok: i32) -> io::Result<bool> {
    if ok != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES as i32) {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(feature = "legacy-windows")]
fn descendants(root: u32) -> io::Result<Vec<(u32, u32)>> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    // SAFETY: TH32CS_SNAPPROCESS ignores the PID argument.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: newly created snapshot handle owned here.
    let snap = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    // SAFETY: live snapshot and properly sized entry buffer.
    let mut more = has_entry(unsafe { Process32FirstW(snap.as_raw_handle(), &mut entry) })?;
    while more {
        if entry.th32ProcessID != 0 {
            children
                .entry(entry.th32ParentProcessID)
                .or_default()
                .push(entry.th32ProcessID);
        }
        // SAFETY: as for Process32FirstW.
        more = has_entry(unsafe { Process32NextW(snap.as_raw_handle(), &mut entry) })?;
    }
    let mut visited = HashSet::from([root]);
    let mut queue = VecDeque::from([root]);
    let mut edges = Vec::new();
    while let Some(parent) = queue.pop_front() {
        if let Some(ids) = children.remove(&parent) {
            for child in ids {
                if visited.insert(child) {
                    edges.push((parent, child));
                    queue.push_back(child);
                }
            }
        }
    }
    Ok(edges)
}

#[cfg(feature = "legacy-windows")]
fn candidates(root: u32, born: u64) -> io::Result<Vec<(u32, io::Result<Pin>)>> {
    let pins = descendants(root)?
        .into_iter()
        .map(|(_, pid)| (pid, Pin::open(pid)))
        .collect();
    Ok(verified((root, born), descendants(root)?, pins, |p| p.born))
}

#[cfg(feature = "legacy-windows")]
fn terminate_process(handle: &OwnedHandle) -> io::Result<()> {
    // SAFETY: handle grants termination access and stays live.
    if unsafe { windows_sys::Win32::System::Threading::TerminateProcess(handle.as_raw_handle(), 1) }
        != 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(feature = "legacy-windows")]
fn toolhelp_is_empty(root: &OwnedHandle, pid: u32, born: u64) -> io::Result<bool> {
    if !signaled(root) {
        return Ok(false);
    }
    for (child, candidate) in candidates(pid, born)? {
        match candidate {
            Ok(pin) if !pin.exited() => return Ok(false),
            Err(_) if !gone_or_exited(child) => return Ok(false),
            _ => {}
        }
    }
    Ok(true)
}

#[cfg(feature = "legacy-windows")]
fn toolhelp_kill(root: &OwnedHandle, pid: u32, born: u64) -> io::Result<()> {
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Threading::PROCESS_TERMINATE;
    if let Err(error) = terminate_process(root)
        && !signaled(root)
    {
        return Err(error);
    }
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        let mut remaining = !signaled(root);
        let mut failure = None;
        for (child, candidate) in candidates(pid, born)? {
            match candidate {
                Ok(pin) if !pin.exited() => {
                    let result =
                        open_process(child, PROCESS_TERMINATE).and_then(|h| terminate_process(&h));
                    if let Err(error) = result
                        && !gone(&error)
                        && !pin.exited()
                    {
                        failure = Some(error);
                    }
                    remaining = true;
                }
                Err(error) if !gone_or_exited(child) => {
                    failure = Some(error);
                    remaining = true;
                }
                _ => {}
            }
        }
        if !remaining {
            return Ok(());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(failure.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "descendants remain after TerminateProcess",
                )
            }));
        }
        std::thread::sleep(left.min(Duration::from_millis(10)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "legacy-windows")]
    #[tokio::test]
    async fn retries_only_assignment_denials_after_reaping_the_suspended_child() {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

        let denied = || io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32);
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "no_such_test"]).kill_on_drop(true);
        for deny_assignment in [false, true] {
            let mut attempts = Vec::new();
            let mut resumed = None;
            let result = spawn_and_resume(
                &mut command,
                |_, child| {
                    assert!(attempts.iter().all(Pin::exited));
                    attempts.push(Pin::open(child_pid(child)?)?);
                    if deny_assignment {
                        Err(denied())
                    } else {
                        Ok(())
                    }
                },
                |pid| {
                    resumed = Some(Pin::open(pid)?);
                    Err(denied())
                },
            )
            .await;
            assert_eq!(
                result.err().unwrap().raw_os_error(),
                denied().raw_os_error()
            );
            if deny_assignment {
                assert!((1..=2).contains(&attempts.len()));
            } else {
                assert_eq!(attempts.len(), 1, "resume errors cannot trigger breakaway");
            }
            assert!(attempts.iter().all(Pin::exited));
            assert!(resumed.unwrap().exited());
        }
    }

    #[test]
    fn refuses_thread_outside_owned_child_before_resuming() {
        // SAFETY: GetCurrentThreadId has no preconditions; PID zero cannot own this thread.
        let tid = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
        assert!(resume_owned_thread(0, tid).is_err());
    }
}
