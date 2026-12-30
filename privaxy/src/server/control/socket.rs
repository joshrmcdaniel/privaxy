//! The socket grants administrative access. Its directory must be controlled
//! by this service, including on platforms that ignore socket mode bits.
use std::{
    env,
    fs::{self, File, Metadata, Permissions},
    io,
    os::unix::fs::{chown, DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::{UnixListener, UnixStream};

pub(super) struct Socket {
    // Unlink before closing the listener, while its name is still live.
    _guard: BoundPath,
    pub listener: UnixListener,
}

struct BoundPath {
    path: PathBuf,
    identity: Metadata,
}

impl BoundPath {
    fn remove(&self) -> io::Result<()> {
        let current = fs::symlink_metadata(&self.path)?;
        if !current.file_type().is_socket()
            || (current.dev(), current.ino()) != (self.identity.dev(), self.identity.ino())
        {
            return Err(io::Error::other("control socket path changed"));
        }
        fs::remove_file(&self.path)
    }
}

impl Drop for BoundPath {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// Resolve the daemon's socket name without opening or creating anything.
pub fn socket_path() -> PathBuf {
    if let Some(path) = env::var_os("PRIVAXY_CONTROL_SOCKET") {
        return path.into();
    }
    // Isolate manual instances using different config roots. The service and
    // container explicitly select a volatile directory outside the config.
    match env::var_os("PRIVAXY_BASE_PATH") {
        Some(base) => PathBuf::from(base).join("run/control.sock"),
        None => "/run/privaxy/control.sock".into(),
    }
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    unsafe { libc::geteuid() }
}

fn directory(path: &Path, group: Option<u32>) -> io::Result<File> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing socket directory"))?;
    match fs::DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => {
            if let Some(gid) = group {
                chown(parent, None, Some(gid))?;
                fs::set_permissions(parent, Permissions::from_mode(0o710))?;
            }
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    let metadata = fs::symlink_metadata(parent)?;
    let allowed = match group {
        Some(gid) => {
            metadata.gid() == gid && metadata.mode() & 0o027 == 0 && metadata.mode() & 0o010 != 0
        }
        None => metadata.mode() & 0o077 == 0,
    };
    if !metadata.is_dir() || metadata.uid() != uid() || !allowed {
        return Err(io::Error::other(
            "control directory must be private and owned by the service user",
        ));
    }
    File::open(parent)
}

impl Socket {
    pub async fn open(headless: bool) -> Result<Option<Self>, String> {
        let path = socket_path();
        let group = env::var_os("PRIVAXY_CONTROL_GID")
            .map(|value| {
                value
                    .to_str()
                    .and_then(|value| value.parse::<u32>().ok())
                    .filter(|gid| *gid != u32::MAX)
                    .ok_or("PRIVAXY_CONTROL_GID must be a numeric group ID")
            })
            .transpose()?;
        let describe =
            |error: &dyn std::fmt::Display| format!("Control socket {}: {error}", path.display());
        let dir = match directory(&path, group) {
            Ok(dir) => dir,
            // An administrator may have enabled group access on another
            // instance. A mismatched policy must not hide its live socket.
            Err(error) if !headless && fs::symlink_metadata(&path).is_err() => {
                log::warn!("{}. Continuing without local control.", describe(&error));
                return Ok(None);
            }
            Err(error) => return Err(describe(&error)),
        };
        match Self::bind(path.clone(), dir, group).await {
            Ok(socket) => {
                log::info!("Local control socket available at {}", path.display());
                Ok(Some(socket))
            }
            Err(error)
                if !headless
                    && env::var_os("PRIVAXY_CONTROL_SOCKET").is_none()
                    && error.kind() == io::ErrorKind::InvalidInput =>
            {
                log::warn!("{}. Continuing without local control. Set PRIVAXY_CONTROL_SOCKET to a shorter path.", describe(&error));
                Ok(None)
            }
            Err(error)
                if !headless
                    && matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
                    ) =>
            {
                log::warn!("{}. Continuing without local control.", describe(&error));
                Ok(None)
            }
            Err(error) => Err(describe(&error)),
        }
    }

    async fn bind(path: PathBuf, dir: File, group: Option<u32>) -> io::Result<Self> {
        // Serialize stale detection and bind across competing starts. A live
        // socket, foreign file, symlink or inconclusive probe is never removed.
        dir.try_lock()
            .map_err(|_| io::Error::new(io::ErrorKind::AddrInUse, "control directory busy"))?;
        match fs::symlink_metadata(&path) {
            Ok(old) if old.file_type().is_socket() && old.uid() == uid() => {
                let probe =
                    tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(&path)).await;
                if !matches!(probe, Ok(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionRefused)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "control socket already in use",
                    ));
                }
                let current = fs::symlink_metadata(&path)?;
                if !current.file_type().is_socket()
                    || (old.dev(), old.ino()) != (current.dev(), current.ino())
                {
                    return Err(io::Error::other("control socket changed while checking it"));
                }
                fs::remove_file(&path)?;
            }
            Ok(_) => return Err(io::Error::other("refusing to replace an existing path")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        let guard = BoundPath {
            identity: fs::symlink_metadata(&path)?,
            path,
        };
        if let Some(gid) = group {
            chown(&guard.path, None, Some(gid))?;
        }
        fs::set_permissions(
            &guard.path,
            Permissions::from_mode(if group.is_some() { 0o660 } else { 0o600 }),
        )?;
        Ok(Self {
            listener,
            _guard: guard,
        })
    }
}
