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
        let mut temporary = target.as_os_str().to_owned();
        temporary.push(format!(".{}.tmp", super::generate_random_hex(8)));
        let file = Self {
            temporary: temporary.into(),
            target,
        };
        // Keep ownership in the blocking task. If its caller is cancelled,
        // cleanup must happen after the writer has finished creating the file.
        let contents = contents.into();
        tokio::task::spawn_blocking(move || {
            std::fs::write(&file.temporary, contents)?;
            Ok(file)
        })
        .await
        .map_err(io::Error::other)?
    }

    pub async fn read(&self) -> io::Result<String> {
        fs::read_to_string(&self.temporary).await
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
