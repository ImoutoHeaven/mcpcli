use super::*;

#[test]
fn cursor_store_reads_missing_writes_atomically_and_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested").join("github-pr.cursor");
    let store = CursorStore::new(&path);

    assert_eq!(store.read().unwrap(), None);

    store.write("1700000000:1").unwrap();
    assert_eq!(store.read().unwrap().as_deref(), Some("1700000000:1"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    store.write("1700000000:42").unwrap();
    assert_eq!(store.read().unwrap().as_deref(), Some("1700000000:42"));

    // No leftover temp files in the cursor directory.
    let entries: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["github-pr.cursor"]);
}

#[test]
fn cursor_store_preserves_opaque_bytes_and_cleans_up_on_replace_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.cursor");
    std::fs::write(&path, "boot:99\r\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let store = CursorStore::new(&path);
    assert_eq!(store.read().unwrap().as_deref(), Some("boot:99\r\n"));

    let link_path = dir.path().join("link.cursor");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&path, &link_path).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&path, &link_path).unwrap();
    assert!(CursorStore::new(&link_path).read().is_err());
    std::fs::remove_file(&link_path).unwrap();

    for cursor in ["", " ", " leading and trailing ", "\nopaque\r\n", "游标 "] {
        store.write(cursor).unwrap();
        assert_eq!(store.read().unwrap().as_deref(), Some(cursor));
    }
    store.clear().unwrap();
    assert_eq!(store.read().unwrap(), None);
    store.clear().unwrap();

    // Target is a directory so rename/replace fails and temp file must be removed.
    let target_dir = dir.path().join("occupied");
    std::fs::create_dir(&target_dir).unwrap();
    let bad_store = CursorStore::new(&target_dir);
    assert!(bad_store.read().is_err());
    assert!(bad_store.write("boot:100").is_err());

    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
}

#[test]
fn restart_reads_the_replacement_even_if_parent_sync_failed() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cursor"));
    store.write("before").unwrap();
    let error = store.write(&"x".repeat(64 * 1024 + 1)).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(std::fs::read(store.path()).unwrap(), b"before");

    let error = store
        .write_with_sync(" after ", |parent| {
            assert_eq!(parent, dir.path());
            assert_eq!(std::fs::read(store.path()).unwrap(), b" after ");
            Err(std::io::Error::other("parent sync failed"))
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "parent sync failed");
    assert_eq!(
        CursorStore::new(store.path()).read().unwrap().as_deref(),
        Some(" after ")
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}
