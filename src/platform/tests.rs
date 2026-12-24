use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(target_os = "linux")]
#[test]
fn https_client_uses_platform_roots() {
    build_http_client("https://localhost/", false, |builder| builder).unwrap();
}

#[test]
fn caps_input() {
    assert!(read_limited(&b"abcd"[..], 3).is_err());
    assert_eq!(read_limited(&b"abc"[..], 3).unwrap(), b"abc");
}

#[tokio::test]
async fn local_streams_serve_concurrent_clients_and_authenticate_peers() {
    let base = crate::platform::test_tempdir().unwrap();
    let directory = base.path().canonicalize().unwrap().join("private");
    private_dir(&directory).unwrap();
    let endpoint = endpoint(&directory, false).unwrap();
    let mut listener = local::Listener::bind(endpoint.as_os_str()).unwrap();
    secure_endpoint(&endpoint).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let clients: Vec<_> = (0..3)
            .map(|_| {
                let endpoint = endpoint.clone();
                tokio::spawn(async move {
                    let mut client = local::connect(endpoint.as_os_str()).await.unwrap();
                    validate_server(&client).unwrap();
                    client.write_all(b"ping").await.unwrap();
                    let mut reply = [0u8; 4];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"pong");
                })
            })
            .collect();
        for _ in 0..3 {
            let mut connection = listener.accept().await.unwrap();
            validate_client(&connection).unwrap();
            let mut request = [0u8; 4];
            connection.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
            connection.write_all(b"pong").await.unwrap();
        }
        for client in clients {
            client.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[test]
fn monotonic_deadlines_advance() {
    let before = monotonic_millis().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let after = monotonic_millis().unwrap();
    assert!(after >= before + 10);
}

#[test]
fn open_beneath_enforces_root_and_relative_invariants_directly() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().canonicalize().unwrap();
    std::fs::write(root.join("ok.txt"), "ok").unwrap();
    std::fs::write(base.path().join("outside.txt"), "outside").unwrap();
    assert!(open_beneath(&root, Path::new("ok.txt"), false).is_ok());
    assert!(open_beneath(&root, Path::new(""), true).is_ok());
    assert!(open_beneath(&root, Path::new(""), false).is_err());
    assert!(open_beneath(&root, Path::new("ok.txt/"), false).is_err());
    assert!(open_beneath(&root, Path::new("../outside.txt"), false).is_err());
    assert!(open_beneath(&root, Path::new("./ok.txt"), false).is_err());
    assert!(open_beneath(&root, &root.join("ok.txt"), false).is_err());
    assert!(open_beneath(Path::new("relative-root"), Path::new("ok.txt"), false).is_err());
    std::fs::create_dir(root.join("sub")).unwrap();
    let unnormalized = base.path().join("sub").join("..");
    assert!(open_beneath(&unnormalized, Path::new("ok.txt"), false).is_err());
    let mut raw_unnormalized = root.as_os_str().to_os_string();
    raw_unnormalized.push(if cfg!(windows) { r"\sub\.." } else { "/sub/.." });
    assert!(open_beneath(&PathBuf::from(raw_unnormalized), Path::new("ok.txt"), false).is_err());
    #[cfg(windows)]
    {
        for invalid in ["C:ok.txt", r"\ok.txt", r"ok.txt\"] {
            assert!(
                open_beneath(&root, Path::new(invalid), false).is_err(),
                "{invalid:?}"
            );
        }
        assert!(canonical_directory(Path::new("C:sub")).is_err());
        assert!(canonical_directory(Path::new(r"\sub")).is_err());
    }
}

#[cfg(windows)]
#[test]
fn runtime_dacls_and_reparse_points_are_checked() {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, READ_CONTROL, WRITE_DAC,
    };
    let base = tempfile::tempdir().unwrap();
    let directory = base.path().canonicalize().unwrap().join("private");
    private_dir(&directory).unwrap();
    let path = directory.join("private-file");
    let file = secure_file(&path).unwrap();
    drop(file);
    let alias = directory.join("linked-file");
    std::os::windows::fs::symlink_file(&path, &alias).unwrap();
    assert!(secure_file(&alias).is_err());
    let link = base.path().join("linked-dir");
    std::os::windows::fs::symlink_dir(&directory, &link).unwrap();
    assert!(private_dir(&link).is_err());
    for target in [&path, &directory] {
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(target)
            .unwrap();
        assert_eq!(
            unsafe {
                SetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        drop(file);
        if target == &path {
            assert!(secure_file(target).is_err());
        } else {
            assert!(private_dir(target).is_err());
        }
    }
}

#[cfg(windows)]
fn convert_to_junction(path: &Path, access: u32, target: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;

    let target = target.to_str().unwrap().strip_prefix(r"\\?\").unwrap();
    let substitute: Vec<u16> = format!(r"\??\{target}").encode_utf16().collect();
    let print: Vec<u16> = target.encode_utf16().collect();
    let data_length = 8 + (substitute.len() + print.len() + 2) * 2;
    let mut junction = Vec::with_capacity(data_length + 8);
    junction.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    for field in [
        data_length as u16,
        0,
        0,
        (substitute.len() * 2) as u16,
        ((substitute.len() + 1) * 2) as u16,
        (print.len() * 2) as u16,
    ] {
        junction.extend_from_slice(&field.to_le_bytes());
    }
    for unit in substitute
        .iter()
        .chain([0].iter())
        .chain(&print)
        .chain([0].iter())
    {
        junction.extend_from_slice(&unit.to_le_bytes());
    }
    let writer = std::fs::OpenOptions::new()
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut returned = 0;
    if unsafe {
        DeviceIoControl(
            writer.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            junction.as_ptr().cast(),
            junction.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_ancestor_reparse_permissions_are_rejected() {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_APPEND_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    };

    let temporary = tempfile::tempdir().unwrap();
    let base = temporary.path().canonicalize().unwrap();
    let target = base.join("target");
    std::fs::create_dir(&target).unwrap();
    for (right, mask, safe) in [
        ("AD", FILE_APPEND_DATA, true),
        ("WD", FILE_WRITE_DATA, false),
        ("WA", FILE_WRITE_ATTRIBUTES, false),
    ] {
        let parent = base.join(right);
        private_dir(&parent).unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(&parent)
            .args(["/grant", &format!("*S-1-1-0:({right})")])
            .output()
            .unwrap();
        assert!(
            grant.status.success(),
            "{}",
            String::from_utf8_lossy(&grant.stderr)
        );
        let child = parent.join("private");
        let result = private_dir(&child);
        if safe {
            result.unwrap();
            std::fs::remove_dir(&child).unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(
                format!("{error:#}").contains("unsafe runtime ancestor"),
                "{error:#}"
            );
            assert!(!child.exists());
        }

        if !safe {
            let guard = open_skill_root(&parent).unwrap();
            convert_to_junction(&parent, mask, &target).unwrap();
            assert_eq!(parent.canonicalize().unwrap(), target);
            drop(guard);
        }
        // Child-creation rights are accepted; runtime creation no longer relies on
        // those rights being insufficient to change the parent's path semantics.
        std::fs::remove_dir(parent).unwrap();
    }
}

#[cfg(windows)]
#[test]
fn private_runtime_creation_uses_the_opened_parent() {
    use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
    let temporary = tempfile::tempdir().unwrap();
    let base = temporary.path().canonicalize().unwrap();
    let parent = base.join("parent");
    let outside = base.join("other");
    private_dir(&parent).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let result = windows::private_dir_with(&parent.join("private"), |_, _| {
        convert_to_junction(&parent, FILE_WRITE_ATTRIBUTES, &outside)
    });
    assert!(
        result.is_err(),
        "a changed parent must not redirect runtime creation"
    );
    assert!(!outside.join("private").exists());
    std::fs::remove_dir(parent).unwrap();
}

#[cfg(windows)]
#[test]
fn skill_traversal_and_enumeration_stay_pinned_during_junction_conversion() {
    use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;

    let temporary = tempfile::tempdir().unwrap();
    let base = temporary.path().canonicalize().unwrap();
    let root = base.join("skills");
    let outside = base.join("outside");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::create_dir(outside.join("nested")).unwrap();
    std::fs::write(outside.join("secret.txt"), b"outside secret").unwrap();
    std::fs::write(outside.join("nested/secret.txt"), b"outside secret").unwrap();
    for (name, resource, directory) in [
        ("read", "read/secret.txt", false),
        ("list", "list/nested", true),
        ("opened", "opened", true),
    ] {
        let parent = root.join(name);
        std::fs::create_dir(&parent).unwrap();
        let mut converted = false;
        let result =
            windows::open_beneath_with(&root, Path::new(resource), directory, |path, _file| {
                if path == parent {
                    convert_to_junction(path, FILE_WRITE_ATTRIBUTES, &outside).unwrap();
                    converted = true;
                }
            });
        assert!(
            converted,
            "the race hook must run after opening its directory"
        );
        if name == "opened" {
            let file = result.unwrap();
            if let Ok(entries) = directory_entries(&file, 10) {
                assert!(
                    entries.is_empty(),
                    "enumeration followed the replacement junction"
                );
            }
        } else {
            assert!(
                result.is_err(),
                "traversal followed the replacement junction"
            );
        }
        std::fs::remove_dir(parent).unwrap();
    }
}

#[cfg(windows)]
#[test]
fn skill_resources_refuse_alternate_data_streams() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().canonicalize().unwrap();
    std::fs::write(root.join("file"), "ordinary").unwrap();
    std::fs::write(root.join("file:secret"), "hidden").unwrap();
    assert!(open_beneath(&root, Path::new("file:secret"), false).is_err());
}

#[cfg(unix)]
#[test]
fn canonical_skill_root_detects_replacement_during_resolution() {
    let base = tempfile::tempdir().unwrap();
    let original = base.path().join("original");
    let outside = base.path().join("outside");
    std::fs::create_dir(&original).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let error = canonical_skill_root_with(&original, |path| {
        std::fs::rename(path, base.path().join("old")).unwrap();
        std::os::unix::fs::symlink(&outside, path).unwrap();
        path.canonicalize()
    })
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[cfg(windows)]
#[test]
fn canonical_skill_root_pins_the_leaf_against_replacement() {
    let base = tempfile::tempdir().unwrap();
    let original = base.path().join("original");
    std::fs::create_dir(&original).unwrap();
    canonical_skill_root_with(&original, |path| {
        assert!(std::fs::rename(path, base.path().join("old")).is_err());
        path.canonicalize()
    })
    .unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn macos_ancestor_acl_mutation_is_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let base = crate::platform::test_tempdir().unwrap();
    let parent = base.path().canonicalize().unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let chmod = |rule: &str| {
        let output = std::process::Command::new("/bin/chmod")
            .args(["+a", rule])
            .arg(&parent)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    chmod("user:nobody allow readattr,readsecurity");
    private_dir(&parent.join("read-only-parent")).unwrap();
    chmod("group:everyone deny delete");
    private_dir(&parent.join("deny-parent")).unwrap();
    chmod("user:nobody allow delete_child");
    let mode = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
    let rejected = private_dir(&parent.join("must-not-exist"));
    let cleared = std::process::Command::new("/bin/chmod")
        .arg("-N")
        .arg(&parent)
        .status()
        .unwrap();
    assert!(cleared.success());
    assert_eq!(mode, 0o755);
    let error = rejected.unwrap_err();
    assert!(format!("{error:#}").contains("ancestor ACL"), "{error:#}");
    assert!(!parent.join("must-not-exist").exists());
}

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_ancestor_acl_mutation_is_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let base = tempfile::tempdir().unwrap();
    let parent = base.path().canonicalize().unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let acl = |rule: &str| {
        std::process::Command::new("setfacl")
            .args(["-m", rule])
            .arg(&parent)
            .output()
            .unwrap()
    };
    let read = acl("u:65534:raRc::allow");
    if !read.status.success() {
        assert_ne!(
            std::env::var("MCPCLI_REQUIRE_NFS4_ACL").as_deref(),
            Ok("1"),
            "required NFSv4 ACL fixture is unavailable: {}",
            String::from_utf8_lossy(&read.stderr)
        );
        eprintln!(
            "NFSv4 ancestor ACL regression runs in the required disposable-filesystem CI lane"
        );
        return;
    }
    private_dir(&parent.join("read-only-parent")).unwrap();
    let added = acl("u:65534:D::allow");
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    assert_eq!(
        std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let error = private_dir(&parent.join("must-not-exist")).unwrap_err();
    assert!(format!("{error:#}").contains("ancestor ACL"), "{error:#}");
    assert!(!parent.join("must-not-exist").exists());
}

#[cfg(windows)]
#[test]
fn daemon_spawn_respects_job_breakaway_policy() {
    use std::io::{Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    if let Ok(mode) = std::env::var("MCPCLI_TEST_JOB_PROBE") {
        std::io::stdin().read_exact(&mut [0u8; 1]).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "no_such_test"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let nested = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "platform::tests::daemon_spawn_respects_job_breakaway_policy",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        assert!(
            windows::verify_daemon_job(nested, false)
                .unwrap_err()
                .to_string()
                .contains("did not escape")
        );
        let result = spawn_daemon(&mut command);
        if mode == "allow" {
            assert!(result.unwrap().wait().unwrap().success());
        } else {
            #[cfg(not(feature = "legacy-windows"))]
            assert!(result.unwrap_err().to_string().contains("Job"));
            #[cfg(feature = "legacy-windows")]
            assert!(result.unwrap().wait().unwrap().success());
        }
        return;
    }
    for allow in [false, true] {
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        assert!(!raw.is_null());
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | if allow {
                JOB_OBJECT_LIMIT_BREAKAWAY_OK
            } else {
                0
            };
        assert_ne!(
            unsafe {
                SetInformationJobObject(
                    job.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of_val(&limits) as u32,
                )
            },
            0
        );
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "platform::tests::daemon_spawn_respects_job_breakaway_policy",
                "--nocapture",
            ])
            .env(
                "MCPCLI_TEST_JOB_PROBE",
                if allow { "allow" } else { "deny" },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        assert_ne!(
            unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) },
            0
        );
        child.stdin.take().unwrap().write_all(b"x").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("job breakaway probe did not finish");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        assert_eq!(
            stderr.contains("could not leave the starter's Job"),
            !allow && cfg!(feature = "legacy-windows"),
            "unexpected daemon warning policy: {stderr}"
        );
    }
}

#[cfg(windows)]
#[test]
fn default_runtime_parent_accepts_private_user_files() {
    let profile =
        PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("Windows user local app data"))
            .canonicalize()
            .unwrap();
    assert_eq!(default_runtime().unwrap().parent(), Some(profile.as_path()));
    let base = tempfile::tempdir_in(&profile).unwrap();
    let private = base.path().join("runtime");
    private_dir(&private).unwrap();
    secure_file(&private.join("state")).unwrap();
    eprintln!(
        "Windows native temp: {}; local app data: {}",
        std::env::temp_dir().display(),
        profile.display()
    );
}

#[test]
fn android_ca_discovery_priority_and_fail_closed_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let pem = include_str!("../../tests/fixtures/untrusted-test-cert.pem");
    let pem_with_metadata = format!(
        "{pem}
Certificate:
    Data:
        Version: 3
"
    );

    let prefix = dir.path().join("prefix");
    let prefix_cert = prefix.join("etc/tls/cert.pem");
    std::fs::create_dir_all(prefix_cert.parent().unwrap()).unwrap();
    std::fs::write(&prefix_cert, pem).unwrap();

    let apex = dir.path().join("apex");
    let system = dir.path().join("system");
    std::fs::create_dir_all(&apex).unwrap();
    std::fs::create_dir_all(&system).unwrap();
    std::fs::write(apex.join("00000001.0"), &pem_with_metadata).unwrap();
    std::fs::write(apex.join("corrupt.0"), "not a pem").unwrap();
    std::fs::write(system.join("00000002.0"), &pem_with_metadata).unwrap();

    // 1. Authoritative SSL_CERT_FILE fails closed even when Termux/Android stores have certs.
    let missing_file = dir.path().join("missing.pem");
    assert!(
        load_android_ca_certs_from(
            Some(missing_file.as_os_str()),
            None,
            Some(prefix.as_os_str()),
            &[&apex, &system],
        )
        .is_err()
    );

    // 2. Authoritative SSL_CERT_DIR fails closed when empty.
    let empty_dir = dir.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();
    assert!(
        load_android_ca_certs_from(
            None,
            Some(empty_dir.as_os_str()),
            Some(prefix.as_os_str()),
            &[&apex, &system],
        )
        .is_err()
    );

    // 3. Valid SSL_CERT_FILE succeeds.
    assert_eq!(
        load_android_ca_certs_from(Some(prefix_cert.as_os_str()), None, None, &[])
            .unwrap()
            .len(),
        1
    );

    // 4. Default discovery prefers $PREFIX/etc/tls/cert.pem, then apex (skipping corrupt entries), then system.
    assert_eq!(
        load_android_ca_certs_from(None, None, Some(prefix.as_os_str()), &[&apex, &system])
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        load_android_ca_certs_from(None, None, None, &[&apex, &system])
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        load_android_ca_certs_from(None, None, None, &[&empty_dir, &system])
            .unwrap()
            .len(),
        1
    );
    assert!(load_android_ca_certs_from(None, None, None, &[&empty_dir]).is_err());
}

#[test]
fn android_ca_discovery_skips_invalid_der_before_selecting_a_source() {
    const INVALID: &str = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
    let dir = tempfile::tempdir().unwrap();
    let prefix = dir.path().join("termux");
    let primary = prefix.join("etc/tls/cert.pem");
    std::fs::create_dir_all(primary.parent().unwrap()).unwrap();
    let system = dir.path().join("system");
    std::fs::create_dir(&system).unwrap();
    let pem = include_str!("../../tests/fixtures/untrusted-test-cert.pem");
    std::fs::write(system.join("root.0"), pem).unwrap();
    std::fs::write(&primary, INVALID).unwrap();

    assert!(load_android_ca_certs_from(Some(primary.as_os_str()), None, None, &[&system]).is_err());
    let fallback =
        load_android_ca_certs_from(None, None, Some(prefix.as_os_str()), &[&system]).unwrap();
    assert_eq!(fallback.len(), 1);

    std::fs::write(&primary, format!("{INVALID}{pem}{INVALID}")).unwrap();
    let mixed = load_android_ca_certs_from(Some(primary.as_os_str()), None, None, &[]).unwrap();
    assert_eq!(mixed.len(), 1);

    install_crypto_provider();
    for certs in [fallback, mixed] {
        reqwest::Client::builder()
            .tls_certs_only(certs)
            .build()
            .unwrap();
    }
}

#[cfg(unix)]
#[test]
fn android_ancestor_policy_accepts_system_and_own_sandbox_only() {
    use super::unix::{android_ancestor_allowed, skip_android_ancestor_error};

    let eacces = io::Error::from_raw_os_error(libc::EACCES);
    let skip = |path| skip_android_ancestor_error(Path::new(path), &eacces);

    assert!(skip("/data"));
    assert!(skip("/data/data"));
    assert!(skip("/data/user"));
    assert!(skip("/data/user/0"));
    assert!(skip("/data/user/10"));
    assert!(!skip("/data/user/0/app"));
    assert!(!skip("/data/user/abc"));
    assert!(!skip("/tmp"));

    assert!(!skip_android_ancestor_error(
        Path::new("/data/user/0"),
        &io::Error::from_raw_os_error(libc::EPERM),
    ));

    // root 0755 and sticky 1777 allowed; root world-writable non-sticky rejected.
    assert!(android_ancestor_allowed(0, 0, 0o755, 10200, 10200));
    assert!(android_ancestor_allowed(0, 0, 0o1777, 10200, 10200));
    assert!(!android_ancestor_allowed(0, 0, 0o777, 10200, 10200));
    // AID_SYSTEM (1000:1000) 0771 allowed; world-writable non-sticky rejected.
    assert!(android_ancestor_allowed(1000, 1000, 0o771, 10200, 10200));
    assert!(!android_ancestor_allowed(1000, 1000, 0o777, 10200, 10200));
    // Own app UID 0770 with matching GID allowed; mismatched group-writable GID rejected.
    assert!(android_ancestor_allowed(10200, 10200, 0o770, 10200, 10200));
    assert!(!android_ancestor_allowed(10200, 10201, 0o770, 10200, 10200));
    // Third-party UID always rejected.
    assert!(!android_ancestor_allowed(10201, 10201, 0o700, 10200, 10200));
}

#[cfg(unix)]
#[test]
fn unix_fallback_socket_prevalidation_canonicalizes_short_base_and_avoids_orphans() {
    let base = test_tempdir().unwrap();
    let real_short = base.path().join("real-short");
    std::fs::create_dir(&real_short).unwrap();
    let link_short = base.path().join("link-short");
    std::os::unix::fs::symlink(&real_short, &link_short).unwrap();

    let deep_root = base.path().join("a".repeat(80));
    let endpoints = resolve_runtime_endpoints_with_limit(
        &deep_root,
        "0123456789abcdef01234567",
        &link_short,
        104,
    )
    .unwrap();
    assert!(!endpoints.fallback_dirs.is_empty());
    assert!(
        endpoints
            .socket
            .starts_with(real_short.canonicalize().unwrap())
    );
    assert!(
        endpoints
            .control_socket
            .starts_with(real_short.canonicalize().unwrap())
    );

    // Overlong even after fallback must fail cleanly without creating any directories.
    let tiny_limit_err = resolve_runtime_endpoints_with_limit(
        &deep_root,
        "0123456789abcdef01234567",
        &link_short,
        10,
    );
    assert!(tiny_limit_err.is_err());

    // Fallback directory list stays empty when direct path fits.
    let short_root = base.path().join("r");
    let direct = resolve_runtime_endpoints_with_limit(
        &short_root,
        "0123456789abcdef01234567",
        &link_short,
        256,
    )
    .unwrap();
    assert!(direct.fallback_dirs.is_empty());
}

#[test]
fn windows_elevation_naming_and_sddl_helpers() {
    assert_eq!(windows_app_dir_name_for(false), "mcpcli");
    assert_eq!(windows_app_dir_name_for(true), "mcpcli-elevated");

    let dir = Path::new(r"C:\Users\alice\AppData\Local\mcpcli\ns");
    let normal = windows_endpoint_for("S-1-5-21-1", dir, false, false);
    let elevated = windows_endpoint_for("S-1-5-21-1", dir, false, true);
    assert_ne!(normal, elevated);
    assert!(elevated.to_string_lossy().contains("-e-data"));
    assert!(normal.to_string_lossy().ends_with("-data"));
    assert!(!normal.to_string_lossy().contains("-e-data"));

    assert_eq!(
        local::owner_only_sddl("S-1-5-21-1", true, false),
        "D:P(A;OICI;GA;;;S-1-5-21-1)"
    );
    assert_eq!(
        local::owner_only_sddl("S-1-5-21-1", true, true),
        "D:P(A;OICI;GA;;;S-1-5-21-1)S:(ML;OICI;NWNR;;;HI)"
    );
    assert_eq!(
        local::owner_only_sddl("S-1-5-21-1", false, true),
        "D:P(A;;GA;;;S-1-5-21-1)S:(ML;;NWNR;;;HI)"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn waitid_observes_exit_without_a_signal_notification() {
    use std::process::{Command, Stdio};
    let mut child = Command::new(TEST_SH)
        .args(["-c", "read line; exit 0"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pid = Some(child.id() as i32);
    let result = {
        let mut wait = std::pin::pin!(unix::wait_child_status(&mut pid, std::future::pending));
        // Start the wait with the child still blocked on stdin, then let it exit.
        tokio::select! {
            biased;
            early = &mut wait => panic!("child exited before EOF: {early:?}"),
            _ = std::future::ready(()) => {}
        }
        drop(child.stdin.take());
        tokio::time::timeout(Duration::from_secs(2), wait).await
    };
    // Observing the exit must leave the leader for its owner to reap.
    assert_eq!(pid, Some(child.id() as i32));
    assert!(child.wait().unwrap().success());
    assert!(result.expect("waitid should observe the exit").unwrap());
}
