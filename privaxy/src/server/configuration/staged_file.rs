use std::{io, path::PathBuf};
use tokio::fs;

/// A complete replacement in the target directory. Dropping an abandoned
/// edit leaves the original file intact.
pub(crate) struct StagedFile {
    temporary: PathBuf,
    target: PathBuf,
}

impl StagedFile {
    pub async fn write(target: PathBuf, contents: impl Into<String>) -> io::Result<Self> {
        Self::stage(target, contents.into(), false).await
    }

    /// CA keys and configuration must be private from the first write.
    pub async fn private(target: PathBuf, contents: String) -> io::Result<Self> {
        Self::stage(target, contents, true).await
    }

    async fn stage(target: PathBuf, contents: String, private: bool) -> io::Result<Self> {
        let mut temporary = target.as_os_str().to_owned();
        temporary.push(format!(".{}.tmp", super::generate_random_hex(8)));
        // Keep ownership in the blocking task through the final write, even
        // if the caller is cancelled. Never follow a pre-existing temporary path.
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            if private {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let temporary = PathBuf::from(temporary);
            let mut writer = options.open(&temporary)?;
            let file = Self { temporary, target };
            writer.write_all(contents.as_bytes())?;
            Ok(file)
        })
        .await
        .map_err(io::Error::other)?
    }

    pub async fn read(&self) -> io::Result<String> {
        fs::read_to_string(&self.temporary).await
    }

    /// Install a newly generated key without replacing an existing file.
    #[cfg(feature = "web")]
    pub async fn publish_new(self) -> io::Result<()> {
        fs::hard_link(&self.temporary, &self.target).await
    }

    /// A web certificate may also be managed by an external service. Detect
    /// a replacement made while we were preparing a new signing identity.
    #[cfg(feature = "web")]
    pub async fn publish_if_unchanged(self, previous: Option<&[u8]>) -> io::Result<()> {
        let Some(previous) = previous else {
            return self.publish_new().await;
        };
        if fs::read(&self.target).await? != previous {
            return Err(io::Error::other(
                "The web certificate changed during rotation",
            ));
        }
        self.publish().await
    }

    pub async fn publish(mut self) -> io::Result<()> {
        fs::rename(&self.temporary, &self.target).await?;
        self.temporary.clear();
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.temporary.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.temporary);
        }
    }
}
