use crate::platform;
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_CURSOR_BYTES: usize = 64 * 1024;

static TMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn unique_temp_path(target: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let name = target
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "cursor path has no file name"))?
        .to_string_lossy();
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let pid = std::process::id();
    let seq = TMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut h = RandomState::new().build_hasher();
    h.write_u32(pid);
    h.write_u64(seq);
    h.write_u128(nanos);
    let rand = h.finish();
    let tmp_name = format!(".{name}.tmp-{pid}-{seq}-{rand:016x}");
    Ok((parent.clone(), parent.join(tmp_name)))
}

/// Atomic file-backed cursor storage.
#[derive(Clone, Debug)]
pub struct CursorStore {
    path: PathBuf,
}

impl CursorStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read(&self) -> io::Result<Option<String>> {
        let file = match platform::open_nofollow_file(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut buf = Vec::new();
        file.take((MAX_CURSOR_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_CURSOR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cursor file exceeds 64 KiB limit",
            ));
        }
        let text = String::from_utf8(buf)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(Some(text))
    }

    pub fn clear(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {
                let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty());
                platform::sync_directory(parent.unwrap_or(Path::new(".")))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn validate_write(cursor: &str) -> io::Result<()> {
        if cursor.len() > MAX_CURSOR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cursor exceeds 64 KiB limit",
            ));
        }
        Ok(())
    }

    pub fn write(&self, cursor: &str) -> io::Result<()> {
        self.write_with_sync(cursor, platform::sync_directory)
    }

    pub(super) fn write_with_sync(
        &self,
        cursor: &str,
        sync_parent: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<()> {
        Self::validate_write(cursor)?;
        let (parent, tmp_path) = unique_temp_path(&self.path)?;
        if parent != Path::new(".") {
            std::fs::create_dir_all(&parent)?;
        }
        let mut file = platform::new_private_file(&tmp_path)?;
        let outcome = (|| -> io::Result<()> {
            file.write_all(cursor.as_bytes())?;
            file.sync_all()?;
            drop(file);
            platform::replace_file_with_retry(&tmp_path, &self.path)?;
            sync_parent(&parent)
        })();
        if outcome.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        outcome
    }
}
