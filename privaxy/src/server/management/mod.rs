//! Transport-independent operations on a running Privaxy instance.
//! Authorization belongs to the caller. Never hand this capability to a client.
use crate::{
    configuration::{Configuration, ConfigurationError},
    runtime::Runtime,
};
use std::sync::Arc;
use tokio::sync::MutexGuard;

mod account;
mod ca;
mod catalog;
mod filters;
pub(crate) mod pac;
mod policy;
mod settings;
mod statistics;
mod streams;
mod userscripts;
mod version;

#[cfg(feature = "web")]
pub(crate) use account::Account;
pub use filters::{FilterRefresh, PendingRebuild};
pub use settings::SettingsChange;
pub(crate) use version::UpdateChecker;

/// Cloning the handle shares the running services, including the save lock.
#[derive(Clone)]
pub struct PrivaxyHandle(Arc<Runtime>);

#[derive(Debug, thiserror::Error)]
pub enum ManagementError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("Could not read configuration: {0}")]
    Read(ConfigurationError),
    #[error("Could not save configuration: {0}")]
    Save(ConfigurationError),
    #[error("{0}")]
    Apply(String),
    #[error("{0}")]
    Upstream(String),
}

type Result<T> = std::result::Result<T, ManagementError>;

/// Keep the lock from the initial read through persistence and publication.
/// Never fall back to old data for an edit.
struct Edit<'a> {
    config: Configuration,
    _guard: MutexGuard<'a, ()>,
}

impl Edit<'_> {
    async fn save(&self) -> Result<()> {
        self.config.save().await.map_err(ManagementError::Save)
    }
}

impl PrivaxyHandle {
    pub(crate) fn new(runtime: Arc<Runtime>) -> Self {
        Self(runtime)
    }

    pub fn status(&self) -> privaxy_types::control::Status {
        let proxy_address = self.0.proxy_address.get();
        privaxy_types::control::Status {
            headless: self.0.headless,
            proxy_ready: proxy_address.is_some(),
            proxy_address,
            failed_lists: self.0.server.filter_failure_store.entries().len(),
            blocking_enabled: self.blocking_enabled(),
        }
    }

    async fn edit(&self) -> Result<Edit<'_>> {
        let guard = self.0.server.configuration_save_lock.lock().await;
        let config = Configuration::read_from_home()
            .await
            .map_err(ManagementError::Read)?;
        Ok(Edit {
            config,
            _guard: guard,
        })
    }

    async fn read(&self) -> Result<Configuration> {
        Ok(self.edit().await?.config)
    }
}
