use super::challenge::canonical_resource_url;
use crate::{
    config::{OAuthConfig, OAuthGrantType},
    oauth_url::{validate_metadata_url_for_issuer, validate_oauth_endpoint_url},
    platform,
    runtime::Lock,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

const MAX_CREDENTIALS_BYTES: usize = 1 << 20;
const STORE_LOCK_WAIT: Duration = Duration::from_secs(10);

static WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

fn store_version() -> u32 {
    1
}

fn normalized_scopes(items: &[String]) -> BTreeSet<&str> {
    items
        .iter()
        .flat_map(|s| s.split_whitespace())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn oauth_policy_digest(cfg: Option<&OAuthConfig>) -> String {
    fn trim_nonempty(raw: Option<&str>) -> Option<&str> {
        raw.map(str::trim).filter(|s| !s.is_empty())
    }
    let scopes: Vec<&str> = cfg
        .map(|c| normalized_scopes(&c.scopes).into_iter().collect())
        .unwrap_or_default();
    let payload = serde_json::json!([
        cfg.and_then(|c| c.grant_type),
        trim_nonempty(cfg.and_then(|c| c.client_id.as_deref())),
        trim_nonempty(cfg.and_then(|c| c.client_metadata_url.as_deref())),
        trim_nonempty(cfg.and_then(|c| c.token_endpoint.as_deref())),
        trim_nonempty(cfg.and_then(|c| c.auth_server_metadata_url.as_deref())),
        scopes,
    ]);
    platform::digest(&serde_json::to_vec(&payload).expect("OAuth policy tuple is JSON-safe"))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredCredential {
    pub resource: String,
    pub issuer: String,
    pub token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_policy_digest: Option<String>,
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("resource", &self.resource)
            .field("issuer", &self.issuer)
            .field("token_endpoint", &self.token_endpoint)
            .field("revocation_endpoint", &self.revocation_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("grant_type", &self.grant_type)
            .field("oauth_policy_digest", &self.oauth_policy_digest)
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl StoredCredential {
    pub(super) fn parsed_grant_type(&self) -> Option<OAuthGrantType> {
        match self.grant_type.as_deref() {
            None | Some("authorization_code") => Some(OAuthGrantType::AuthorizationCode),
            Some("client_credentials") => Some(OAuthGrantType::ClientCredentials),
            Some(_) => None,
        }
    }

    fn has_valid_endpoints(&self, resource_url: &str, allow_loopback: bool) -> bool {
        self.parsed_grant_type().is_some()
            && validate_oauth_endpoint_url(&self.resource, "resource", allow_loopback).is_ok()
            && canonical_resource_url(&self.resource).ok().as_deref() == Some(resource_url)
            && validate_oauth_endpoint_url(&self.token_endpoint, "token_endpoint", allow_loopback)
                .is_ok()
    }

    pub(super) fn allows_session(
        &self,
        cfg: Option<&OAuthConfig>,
        resource_url: &str,
        allow_loopback: bool,
    ) -> bool {
        if !self.has_valid_endpoints(resource_url, allow_loopback) {
            return false;
        }
        match self.oauth_policy_digest {
            Some(ref saved) => saved == &oauth_policy_digest(cfg),
            None => self.matches_oauth_policy(cfg, resource_url, allow_loopback),
        }
    }

    pub(super) fn matches_oauth_policy(
        &self,
        cfg: Option<&OAuthConfig>,
        resource_url: &str,
        allow_loopback: bool,
    ) -> bool {
        let Some(cred_grant) = self.parsed_grant_type() else {
            return false;
        };
        if !self.has_valid_endpoints(resource_url, allow_loopback) {
            return false;
        }
        if let Some(ref saved) = self.oauth_policy_digest
            && saved != &oauth_policy_digest(cfg)
        {
            return false;
        }
        let Some(cfg) = cfg else {
            return true;
        };
        if let Some(cfg_grant) = cfg.grant_type
            && cred_grant != cfg_grant
        {
            return false;
        }
        if let Some(ref cfg_te) = cfg.token_endpoint
            && cfg_te.trim() != self.token_endpoint
        {
            return false;
        }
        if let Some(ref cfg_meta) = cfg.auth_server_metadata_url
            && validate_metadata_url_for_issuer(cfg_meta.trim(), &self.issuer, allow_loopback)
                .is_err()
        {
            return false;
        }
        true
    }

    pub(super) fn resolvable_client_secret<'a>(
        &self,
        cfg: Option<&'a OAuthConfig>,
        resource_url: &str,
        allow_loopback: bool,
    ) -> Option<&'a str> {
        let cfg = cfg?;
        if cfg.client_metadata_url.is_some() {
            return None;
        }
        if cfg.client_id.as_deref() != Some(self.client_id.as_str()) {
            return None;
        }
        let secret = cfg
            .client_secret
            .as_deref()
            .filter(|s| !s.is_empty() && !s.contains('\0'))?;
        if !self.matches_oauth_policy(Some(cfg), resource_url, allow_loopback) {
            return None;
        }
        Some(secret)
    }

    pub(super) fn m2m_scopes_match(&self, configured_scopes: &[String]) -> bool {
        // Callers validate the policy digest before accepting the scopes granted at login.
        if self.oauth_policy_digest.is_some() {
            return true;
        }
        let cfg_set = normalized_scopes(configured_scopes);
        cfg_set.is_empty() || cfg_set == normalized_scopes(&self.scopes)
    }
}

pub(super) fn csprng_fill(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut urandom = std::fs::File::open("/dev/urandom")?;
        urandom.read_exact(buf)
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut core::ffi::c_void,
                buffer: *mut u8,
                len: u32,
                flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        // SAFETY: `buf` points to valid writable storage of `buf.len()` bytes.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "BCryptGenRandom failed with NTSTATUS {status:#x}"
            )))
        }
    }
}

fn validate_explicit_parent_dir(parent: &Path) -> Result<PathBuf> {
    let meta = std::fs::symlink_metadata(parent)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        bail!("MCPCLI_CREDENTIALS parent must be a real directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != platform::uid() || meta.mode() & 0o022 != 0 {
            bail!("MCPCLI_CREDENTIALS parent directory has unsafe ownership or permissions");
        }
        let canon_parent = parent.canonicalize()?;
        let canon_meta = std::fs::symlink_metadata(&canon_parent)?;
        if !canon_meta.is_dir()
            || canon_meta.uid() != platform::uid()
            || canon_meta.mode() & 0o022 != 0
        {
            bail!("MCPCLI_CREDENTIALS parent directory has unsafe ownership or permissions");
        }
        Ok(canon_parent)
    }
    #[cfg(windows)]
    {
        let canon_parent = parent.canonicalize()?;
        platform::private_dir(&canon_parent)
            .context("MCPCLI_CREDENTIALS parent directory has unsafe ownership or permissions")?;
        Ok(canon_parent)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct CredentialsStoreFile {
    #[serde(default = "store_version")]
    pub(super) version: u32,
    #[serde(default)]
    pub(super) resources: BTreeMap<String, StoredCredential>,
}

impl Default for CredentialsStoreFile {
    fn default() -> Self {
        Self {
            version: 1,
            resources: BTreeMap::new(),
        }
    }
}

struct StoreLocation {
    file_path: PathBuf,
    explicit_override: bool,
}

fn non_empty_env(key: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(key).filter(|v| !v.is_empty())
}

pub(super) fn resolve_store_location_readonly() -> Result<Option<PathBuf>> {
    if let Some(override_path) = non_empty_env("MCPCLI_CREDENTIALS") {
        let raw = PathBuf::from(override_path);
        let abs = if raw.is_absolute() {
            raw
        } else {
            std::env::current_dir()?.join(raw)
        };
        if !abs.try_exists()? {
            return Ok(None);
        }
        let parent = abs
            .parent()
            .context("MCPCLI_CREDENTIALS must include a parent directory")?;
        let canon_parent = validate_explicit_parent_dir(parent)?;
        let name = abs
            .file_name()
            .context("MCPCLI_CREDENTIALS must name a file")?;
        return Ok(Some(canon_parent.join(name)));
    }
    if let Some(rt) = non_empty_env("MCPCLI_RUNTIME_DIR") {
        let root = PathBuf::from(rt);
        let candidate = root.join("credentials.json");
        if !candidate.try_exists()? {
            return Ok(None);
        }
        return Ok(Some(root.canonicalize()?.join("credentials.json")));
    }
    #[cfg(unix)]
    {
        if let Some(xdg) = non_empty_env("XDG_STATE_HOME")
            && Path::new(&xdg).is_absolute()
        {
            let candidate = PathBuf::from(&xdg).join("mcpcli").join("credentials.json");
            if candidate.try_exists().unwrap_or(false) {
                let dir = PathBuf::from(xdg).join("mcpcli").canonicalize()?;
                return Ok(Some(dir.join("credentials.json")));
            }
            return Ok(None);
        }
        if let Some(home) = non_empty_env("HOME")
            && Path::new(&home).is_absolute()
        {
            let candidate = PathBuf::from(&home)
                .join(".local")
                .join("state")
                .join("mcpcli")
                .join("credentials.json");
            if candidate.try_exists().unwrap_or(false) {
                let dir = PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("mcpcli")
                    .canonicalize()?;
                return Ok(Some(dir.join("credentials.json")));
            }
            return Ok(None);
        }
        let rt = platform::default_runtime()?;
        let candidate = rt.join("credentials.json");
        if candidate.try_exists().unwrap_or(false) {
            return Ok(Some(rt.canonicalize()?.join("credentials.json")));
        }
        Ok(None)
    }
    #[cfg(windows)]
    {
        if let Some(local) = non_empty_env("LOCALAPPDATA") {
            let app_name = platform::windows_app_dir_name()?;
            let candidate = PathBuf::from(&local)
                .join(app_name)
                .join("state")
                .join("credentials.json");
            if candidate.try_exists().unwrap_or(false) {
                let dir = PathBuf::from(local)
                    .join(app_name)
                    .join("state")
                    .canonicalize()?;
                return Ok(Some(dir.join("credentials.json")));
            }
        }
        Ok(None)
    }
}

#[cfg(unix)]
fn ensure_state_base_unix(state_base: &Path) -> Result<PathBuf> {
    if !state_base.is_absolute() {
        bail!("state directory must be absolute");
    }
    let mut existing = state_base;
    let mut missing: Vec<&OsStr> = Vec::new();
    while !existing.exists() {
        let name = existing
            .file_name()
            .context("state directory ancestor is missing")?;
        missing.push(name);
        existing = existing
            .parent()
            .context("state directory ancestor is missing")?;
    }
    let mut cur = existing.canonicalize()?;
    for part in missing.into_iter().rev() {
        cur = cur.join(part);
        platform::private_dir(&cur)?;
        cur = cur.canonicalize()?;
    }
    let app = cur.join("mcpcli");
    platform::private_dir(&app)?;
    Ok(app.canonicalize()?)
}

fn prepare_store_location_writable() -> Result<StoreLocation> {
    if let Some(override_path) = non_empty_env("MCPCLI_CREDENTIALS") {
        let raw = PathBuf::from(override_path);
        let abs = if raw.is_absolute() {
            raw
        } else {
            std::env::current_dir()?.join(raw)
        };
        let parent = abs
            .parent()
            .context("MCPCLI_CREDENTIALS must include a parent directory")?;
        let file_name = abs
            .file_name()
            .context("MCPCLI_CREDENTIALS must name a file")?
            .to_owned();
        if !parent.exists() {
            let mut existing = parent;
            let mut missing: Vec<&OsStr> = Vec::new();
            while !existing.exists() {
                missing.push(
                    existing
                        .file_name()
                        .context("credentials parent path is invalid")?,
                );
                existing = existing
                    .parent()
                    .context("credentials parent path is invalid")?;
            }
            let mut cur = existing.canonicalize()?;
            for part in missing.into_iter().rev() {
                cur = cur.join(part);
                platform::private_dir(&cur)?;
                cur = cur.canonicalize()?;
            }
            return Ok(StoreLocation {
                file_path: cur.join(file_name),
                explicit_override: true,
            });
        }
        let canon_parent = validate_explicit_parent_dir(parent)?;
        return Ok(StoreLocation {
            file_path: canon_parent.join(file_name),
            explicit_override: true,
        });
    }
    if let Some(rt) = non_empty_env("MCPCLI_RUNTIME_DIR") {
        let root = PathBuf::from(rt);
        if !root.is_absolute() {
            bail!("runtime directory must be absolute");
        }
        let parent = root
            .parent()
            .context("runtime directory must have a parent")?
            .canonicalize()?;
        let resolved = parent.join(
            root.file_name()
                .context("runtime directory must have a name")?,
        );
        platform::private_dir(&resolved)?;
        let canon = resolved.canonicalize()?;
        return Ok(StoreLocation {
            file_path: canon.join("credentials.json"),
            explicit_override: false,
        });
    }
    #[cfg(unix)]
    {
        if let Some(xdg) = non_empty_env("XDG_STATE_HOME")
            && Path::new(&xdg).is_absolute()
        {
            let dir = ensure_state_base_unix(Path::new(&xdg))?;
            return Ok(StoreLocation {
                file_path: dir.join("credentials.json"),
                explicit_override: false,
            });
        }
        if let Some(home) = non_empty_env("HOME")
            && Path::new(&home).is_absolute()
        {
            let dir = ensure_state_base_unix(&PathBuf::from(home).join(".local").join("state"))?;
            return Ok(StoreLocation {
                file_path: dir.join("credentials.json"),
                explicit_override: false,
            });
        }
        let rt = platform::default_runtime()?;
        platform::private_dir(&rt)?;
        Ok(StoreLocation {
            file_path: rt.canonicalize()?.join("credentials.json"),
            explicit_override: false,
        })
    }
    #[cfg(windows)]
    {
        let local = non_empty_env("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
        let parent = PathBuf::from(local).canonicalize()?;
        let app = parent.join(platform::windows_app_dir_name()?);
        platform::private_dir(&app)?;
        let state_dir = app.canonicalize()?.join("state");
        platform::private_dir(&state_dir)?;
        Ok(StoreLocation {
            file_path: state_dir.canonicalize()?.join("credentials.json"),
            explicit_override: false,
        })
    }
}

pub(super) fn read_store_at(path: &Path) -> Result<CredentialsStoreFile> {
    let file = match platform::open_private_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CredentialsStoreFile::default());
        }
        Err(error) => return Err(error).context("cannot open OAuth credentials store"),
    };
    let bytes = crate::platform::read_limited(file, MAX_CREDENTIALS_BYTES)
        .context("cannot read OAuth credentials store")?;
    if bytes.is_empty() {
        return Ok(CredentialsStoreFile::default());
    }
    let parsed: CredentialsStoreFile =
        serde_json::from_slice(&bytes).context("invalid OAuth credentials store JSON")?;
    if parsed.version != 1 {
        bail!(
            "unsupported OAuth credentials store version {}",
            parsed.version
        );
    }
    Ok(parsed)
}

pub(super) fn read_store_readonly() -> Result<CredentialsStoreFile> {
    match resolve_store_location_readonly()? {
        Some(path) => read_store_at(&path),
        None => Ok(CredentialsStoreFile::default()),
    }
}

pub(super) async fn mutate_store<R>(
    mutate: impl FnOnce(&mut CredentialsStoreFile) -> Result<R>,
) -> Result<R> {
    let loc = prepare_store_location_writable()?;
    let parent = loc
        .file_path
        .parent()
        .context("credentials path has no parent")?;
    if !loc.explicit_override {
        platform::private_dir(parent)?;
    }
    let file_name = loc
        .file_path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("credentials.json");
    let lock_path = parent.join(format!(".{file_name}.lock"));
    let _guard = Lock::acquire(&lock_path, STORE_LOCK_WAIT).await?;
    let mut store = read_store_at(&loc.file_path)?;
    let out = mutate(&mut store)?;
    let encoded = serde_json::to_vec(&store)?;
    if encoded.len() > MAX_CREDENTIALS_BYTES {
        bail!("OAuth credentials store exceeds the 1 MiB limit");
    }
    let seq = WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 8];
    csprng_fill(&mut rand_bytes).context("CSPRNG failure while creating credentials temp file")?;
    let rand_hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{seq}-{rand_hex}",
        std::process::id()
    ));
    let mut tmp = platform::new_private_file(&tmp_path)?;
    let write_res = (|| -> Result<()> {
        tmp.write_all(&encoded)?;
        tmp.sync_all()?;
        drop(tmp);
        platform::replace_file_with_retry(&tmp_path, &loc.file_path)?;
        platform::sync_directory(parent)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(out)
}

pub(super) async fn credential_lock(storage_key: &str) -> Result<Lock> {
    let location = prepare_store_location_writable()?;
    let parent = location
        .file_path
        .parent()
        .context("credentials path has no parent")?;
    // Keep one lock across filename aliases and the first store creation.
    let path = parent.join(format!(
        ".oauth-{}.lock",
        crate::platform::digest(storage_key.as_bytes())
    ));
    // A refresh may take 15 seconds before committing its rotated token.
    Lock::acquire(&path, Duration::from_secs(30)).await
}
