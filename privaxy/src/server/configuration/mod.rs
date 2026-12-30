use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, time::Duration};
use thiserror::Error;
use tokio::fs;
mod auth;
mod ca;
mod filter;
mod filter_failures;
mod network;
mod staged_file;
mod statistics;
mod updater;
mod userscript;
pub use auth::*;
pub use ca::*;
pub use filter::*;
pub use filter_failures::*;
use futures::future::join_all;
pub use network::*;
pub(crate) use staged_file::StagedFile;
pub use statistics::*;
use std::env;
use std::path::{Path, PathBuf};
pub use updater::*;
pub use userscript::*;

use crate::proxy::exclusions::recommended_exclusions;
use crate::proxy::tls_failures::TlsFailureStore;
pub(crate) type ConfigurationResult<T> = Result<T, ConfigurationError>;
pub(crate) const FILTERS_UPDATE_AFTER: Duration = Duration::from_secs(60 * 60 * 24); // 24h

/// Filename of the configuration file.
pub(crate) const CONFIGURATION_FILE_NAME: &str = "config";

/// Default configuration directory name.
const CONFIGURATION_DIRECTORY_NAME: &str = "/etc/privaxy";

#[derive(Error, Debug)]
pub enum ConfigurationError {
    #[error("NetworkConfigError error: {0}")]
    NetworkConfigError(#[from] NetworkConfigError),
    #[error("CaError error: {0}")]
    CaError(#[from] CaError),
    #[error("an error occured while trying to deserialize configuration file")]
    DeserializeError(#[from] toml::de::Error),
    #[error("an error occured while trying to serialize configuration")]
    SerializeError(#[from] toml::ser::Error),
    #[error("this directory was not found")]
    DirectoryNotFound,
    #[error("file system error: {0}")]
    FileSystemError(#[from] std::io::Error),
    #[error("HTTP request failed: {0}")]
    UnableToRetrieveDefaultFilters(#[source] reqwest::Error),
    #[error("unable to decode filter bytes, bad utf8 data")]
    UnableToDecodeFilterbytes(#[from] std::str::Utf8Error),
    #[error("unable to decode pem data")]
    UnableToDecodePem(#[from] openssl::error::ErrorStack),
    #[error("filter error: {0}")]
    FilterError(String),
    #[error("filter validation error: {0}")]
    FilterValidationError(String),
    #[error("Duplicate filter filename in configuration")]
    DuplicateFilterFileName,
    #[error("userscript error: {0}")]
    UserScript(#[from] UserScriptError),
    #[error("unable to fetch userscript: {0}")]
    UserScriptFetchError(String),
    #[error("no userscript with file name {0}")]
    UserScriptNotFound(String),
    #[error("Duplicate userscript filename in configuration")]
    DuplicateUserscriptFileName,
}

// Subscription URLs can carry access tokens. Strip them before an error
// reaches logs, refresh outcomes or a management client.
impl From<reqwest::Error> for ConfigurationError {
    fn from(error: reqwest::Error) -> Self {
        Self::UnableToRetrieveDefaultFilters(error.without_url())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Configuration {
    pub exclusions: BTreeSet<String>,
    /// Intercept only hosts matching `inclusions`. Existing configurations
    /// retain the default of intercepting everything except exclusions.
    #[serde(default)]
    pub include_only: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub inclusions: BTreeSet<String>,
    /// Hosts the operator chose to hide from the TLS-failure report in the
    /// web UI. Absent from configuration files written before this feature
    /// existed, hence the serde default.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ignored_tls_failures: BTreeSet<String>,
    pub custom_filters: Vec<String>,
    pub ca: Ca,
    pub network: NetworkConfig,
    pub filters: Vec<Filter>,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub debug: DebugConfig,
    #[serde(default)]
    pub statistics: StatisticsConfig,
    /// Userscripts and the master switch governing them. Absent from
    /// configuration files written before the feature existed, hence the serde
    /// default.
    #[serde(default)]
    pub userscripts: UserScriptsConfig,
}

/// Scriptlet diagnostics and persistent server logging preferences.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct DebugConfig {
    /// Surface errors thrown by injected uBO scriptlets to the page console
    /// (`console.error('[privaxy scriptlet]', e)`) instead of swallowing them.
    /// Useful for spotting a silently-failing scriptlet; noisy and reveals
    /// Privaxy is in the path, so default off.
    #[serde(default)]
    pub scriptlet_console_logging: bool,
    /// Verbosity of Privaxy's own logs, applied live (no restart). Dependency
    /// logs remain governed by `RUST_LOG`. Defaults to `info`.
    #[serde(default)]
    pub log_level: crate::logging::LogLevel,
    /// Case-insensitive hostname patterns omitted from all server log outputs.
    #[serde(default)]
    pub log_excluded_domains: Vec<String>,
    /// Case-insensitive literal message substrings omitted from server logs.
    #[serde(default)]
    pub log_excluded_messages: Vec<String>,
}

impl DebugConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.log_excluded_domains.len() > 1000
            || self.log_excluded_domains.iter().any(|pattern| {
                let pattern = pattern.trim();
                pattern.trim_end_matches('.').is_empty()
                    || pattern.len() > 253
                    || !pattern
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-*?".contains(&b))
            })
        {
            return Err("Use at most 1,000 log domain patterns, without schemes, ports, or paths (for example example.com or *.example.com)".into());
        }
        if self.log_excluded_messages.len() > 1000
            || self.log_excluded_messages.iter().any(|message| {
                message.trim().is_empty()
                    || message.len() > 1024
                    || message.chars().any(char::is_control)
            })
        {
            return Err("Use at most 1,000 log message exclusions, each 1–1,024 bytes without control characters".into());
        }
        Ok(())
    }
}

pub use privaxy_types::filters::RefreshFiltersResponse as FilterRefreshResult;

#[derive(Error, Debug)]
pub enum PrivaxyError {
    #[error("ConfigurationError: {0}")]
    ConfigurationError(#[from] ConfigurationError),
}

// Include disabled entries. They still own their on-disk cache or script body.
fn duplicate_names<'a>(names: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    names
        .filter(|name| !seen.insert(*name))
        .map(str::to_owned)
        .collect()
}

impl Configuration {
    pub(crate) fn duplicate_filter_names(&self) -> BTreeSet<String> {
        duplicate_names(self.filters.iter().map(|f| f.file_name.as_str()))
    }

    fn decode(bytes: &[u8]) -> ConfigurationResult<Self> {
        Ok(toml::from_str(std::str::from_utf8(bytes)?)?)
    }

    /// Inspect the saved configuration without first-run initialization, key
    /// generation, migrations, downloads or opening the history database.
    pub async fn check() -> Result<(), String> {
        let path = get_base_directory()
            .map_err(|err| err.to_string())?
            .join(CONFIGURATION_FILE_NAME);
        let bytes = fs::read(path)
            .await
            .map_err(|err| format!("Cannot read config: {err}"))?;
        // TOML's Display includes the source line, which may contain credentials.
        let config = Self::decode(&bytes).map_err(|err| match err {
            ConfigurationError::DeserializeError(err) => match err.span() {
                Some(span) => {
                    let line = 1 + bytes[..span.start.min(bytes.len())]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count();
                    format!("Invalid configuration at line {line}")
                }
                None => "Invalid configuration".into(),
            },
            _ => "Expected a UTF-8 configuration".into(),
        })?;
        config.network.validate().await.map_err(|err| match err {
            ConfigurationError::NetworkConfigError(NetworkConfigError::BindAddressError(_)) => {
                "Invalid network bind address".into()
            }
            _ => err.to_string(),
        })?;
        config.debug.validate()?;
        config.statistics.validate()?;
        if config.auth.username.is_some() != config.auth.password_hash.is_some() {
            return Err("Account needs both username and password hash".into());
        }
        if config.filters.iter().any(|filter| {
            Path::new(&filter.file_name).file_name() != Some(filter.file_name.as_ref())
        }) {
            return Err("Invalid filter filename".into());
        }
        if !config.duplicate_filter_names().is_empty() {
            return Err(ConfigurationError::DuplicateFilterFileName.to_string());
        }
        if config
            .userscripts
            .scripts
            .iter()
            .any(|script| !userscript::is_valid_userscript_file_name(&script.file_name))
        {
            return Err("Invalid userscript filename".into());
        }
        if !config.userscripts.duplicate_names().is_empty() {
            return Err(ConfigurationError::DuplicateUserscriptFileName.to_string());
        }
        config.ca.validate().await.map_err(|err| err.to_string())?;
        crate::management::pac::PacStore::validate(&config, crate::runtime::bind_override()?)
            .map_err(|err| err.to_string())
    }

    pub async fn read_from_home() -> ConfigurationResult<Self> {
        let configuration_directory = get_base_directory()?;
        let configuration_file_path = configuration_directory.join(CONFIGURATION_FILE_NAME);

        if let Err(err) = fs::metadata(&configuration_directory).await {
            if err.kind() == std::io::ErrorKind::NotFound {
                log::debug!("Configuration directory not found, creating one");

                fs::create_dir(&configuration_directory).await?;

                let configuration = Self::new_default().await?;
                configuration.save().await?;

                return Ok(configuration);
            } else {
                return Err(ConfigurationError::FileSystemError(err));
            }
        };

        match fs::read(&configuration_file_path).await {
            Ok(bytes) => {
                let mut configuration = Self::decode(&bytes)?;
                let migrated_filters = migrate_ublock_sources(&mut configuration.filters);
                if configuration.ensure_auth_keys() || migrated_filters {
                    configuration.save().await?;
                }
                Ok(configuration)
            }
            Err(err) => {
                log::debug!("Configuration file not found, creating one");

                if err.kind() == std::io::ErrorKind::NotFound {
                    let configuration = Self::new_default().await?;
                    configuration.save().await?;

                    Ok(configuration)
                } else {
                    Err(ConfigurationError::FileSystemError(err))
                }
            }
        }
    }

    /// Populate `auth.api_key` and `auth.session_signing_key` if missing
    /// (e.g. legacy config from before auth was added). Returns true if any
    /// change was made and the caller should persist the configuration.
    fn ensure_auth_keys(&mut self) -> bool {
        let mut changed = false;
        if self.auth.api_key.is_empty() {
            self.auth.api_key = generate_random_hex(32);
            changed = true;
        }
        if self.auth.session_signing_key.is_empty() {
            self.auth.session_signing_key = generate_random_hex(64);
            changed = true;
        }
        changed
    }

    pub async fn save(&self) -> ConfigurationResult<()> {
        self.stage().await?.publish().await?;
        Ok(())
    }

    pub(crate) async fn stage(&self) -> ConfigurationResult<StagedFile> {
        let path = get_base_directory()?.join(CONFIGURATION_FILE_NAME);
        Ok(StagedFile::private(path, toml::to_string_pretty(self)?).await?)
    }

    pub async fn set_custom_filters(&mut self, custom_filters: &str) -> ConfigurationResult<()> {
        self.custom_filters = Self::deserialize_lines(custom_filters);

        self.save().await?;

        Ok(())
    }

    pub(crate) fn deserialize_lines<T>(lines: &str) -> T
    where
        T: FromIterator<String>,
    {
        lines
            .lines()
            .filter_map(|s_| {
                let s_ = s_.trim();

                // Removing empty lines
                if s_.is_empty() {
                    None
                } else {
                    Some(s_.to_string())
                }
            })
            .collect::<T>()
    }

    pub async fn set_exclusions(
        &mut self,
        exclusions: &str,
        local_exclusion_store: crate::proxy::exclusions::LocalExclusionStore,
    ) -> ConfigurationResult<()> {
        self.exclusions = Self::deserialize_lines(exclusions);

        self.save().await?;

        local_exclusion_store.replace_configuration(self);

        Ok(())
    }

    /// Persist `host` into the ignored TLS-failure list and update the
    /// in-memory store immediately, so the report reflects the change without
    /// a reload.
    pub async fn ignore_tls_failure(
        &mut self,
        host: &str,
        tls_failure_store: TlsFailureStore,
    ) -> ConfigurationResult<()> {
        let host = host.trim();

        self.ignored_tls_failures.insert(host.to_string());

        self.save().await?;

        tls_failure_store.ignore(host);

        Ok(())
    }

    pub async fn set_filter_enabled_status(
        &mut self,
        filter_file_name: &str,
        enabled: bool,
    ) -> ConfigurationResult<()> {
        if self.duplicate_filter_names().contains(filter_file_name) {
            return Err(ConfigurationError::DuplicateFilterFileName);
        }
        let filter = self
            .filters
            .iter_mut()
            .find(|filter| filter.file_name == filter_file_name);

        if let Some(filter) = filter {
            filter.enabled = enabled;
        }

        self.save().await?;
        Ok(())
    }

    pub fn get_enabled_filters(&mut self) -> impl Iterator<Item = &mut Filter> {
        self.filters.iter_mut().filter(|f| f.enabled)
    }

    /// Refresh every enabled filter from its URL. Per-filter failures are
    /// expected here (remote lists go stale or move); they are recorded in
    /// `filter_failure_store` for the web UI and logged, while the remaining
    /// filters keep updating.
    pub async fn update_filters(
        &mut self,
        http_client: reqwest::Client,
        filter_failure_store: &FilterFailureStore,
    ) -> FilterRefreshResult {
        filter_failure_store.begin_load(&self.filters);
        let (mut summary, downloads) = self.stage_filters(&http_client, filter_failure_store).await;
        for download in downloads {
            if let Err(err) = download.publish(filter_failure_store).await {
                log::error!("{err}");
                summary.updated -= 1;
                summary.failed += 1;
            }
        }
        summary
    }

    pub(crate) async fn stage_filters(
        &mut self,
        http_client: &reqwest::Client,
        failures: &FilterFailureStore,
    ) -> (FilterRefreshResult, Vec<FilterDownload>) {
        let mut summary = FilterRefreshResult::default();
        let mut downloads = Vec::new();
        let duplicates = &self.duplicate_filter_names();
        let futures = self.get_enabled_filters().map(|filter| async move {
            if duplicates.contains(&filter.file_name) {
                return (filter, Err(ConfigurationError::DuplicateFilterFileName));
            }
            let result = match get_filter(filter, http_client).await {
                Ok(contents) => filter.stage_download(contents).await,
                Err(err) => Err(err),
            };
            (filter, result)
        });
        for (filter, result) in join_all(futures).await {
            match result {
                Ok(download) => {
                    summary.updated += 1;
                    downloads.push(download);
                }
                // Conflicts are tracked once per enabled entry at load time.
                Err(ConfigurationError::DuplicateFilterFileName) => summary.failed += 1,
                Err(err) => {
                    summary.failed += 1;
                    log::error!(
                        "Failed to update filter '{}': {err}",
                        filter.diagnostic_title()
                    );
                    failures.record(filter, &err.to_string());
                }
            }
        }
        (summary, downloads)
    }

    pub async fn add_filter(
        &mut self,
        filter: &mut Filter,
        http_client: &reqwest::Client,
    ) -> ConfigurationResult<()> {
        if self.filters.iter().any(|f| f.file_name == filter.file_name) {
            return Err(ConfigurationError::DuplicateFilterFileName);
        }
        match filter.update(http_client).await {
            Ok(_) => {
                self.filters.push(filter.clone());
                Ok(())
            }
            Err(err @ ConfigurationError::FilterValidationError(_)) => {
                log::warn!("Rejected invalid filter: {err}");
                filter.enabled = false;
                Err(err)
            }
            Err(err) => {
                log::error!("Failed to add filter: {err}");
                filter.enabled = false;
                Err(ConfigurationError::FilterError(
                    "Unable to add filter".to_string(),
                ))
            }
        }
    }

    /// Replace the filter identified by `old_file_name` with `filter`,
    /// keeping its enabled status. The replacement is validated the same way
    /// an added filter is: its URL must serve a parseable filter list.
    pub async fn replace_filter(
        &mut self,
        old_file_name: &str,
        filter: &mut Filter,
        http_client: &reqwest::Client,
    ) -> ConfigurationResult<()> {
        let index = self
            .filters
            .iter()
            .position(|existing| existing.file_name == old_file_name)
            .ok_or_else(|| {
                ConfigurationError::FilterError(format!("no filter with file name {old_file_name}"))
            })?;

        if self.filters.iter().enumerate().any(|(i, f)| {
            i != index && (f.file_name == old_file_name || f.file_name == filter.file_name)
        }) {
            return Err(ConfigurationError::DuplicateFilterFileName);
        }
        filter.enabled = self.filters[index].enabled;
        filter.update(http_client).await?;
        self.filters[index] = filter.clone();

        Ok(())
    }

    pub async fn set_userscript_enabled_status(
        &mut self,
        file_name: &str,
        enabled: bool,
    ) -> ConfigurationResult<()> {
        let index = self.userscripts.index(file_name)?;
        self.userscripts.scripts[index].enabled = enabled;

        self.save().await
    }

    /// Install `script` with the given body, taking its title from the parsed
    /// `@name`.
    ///
    /// The body is parsed before anything is written, so a script that could
    /// never run is refused rather than stored.
    pub async fn add_userscript(
        &mut self,
        mut script: UserScript,
        body: &str,
    ) -> ConfigurationResult<UserScript> {
        if self.userscripts.find(&script.file_name).is_some() {
            return Err(ConfigurationError::DuplicateUserscriptFileName);
        }
        let metadata = UserScriptMetadata::parse(body)?;
        script.title = metadata.name;

        script.write_body(body).await?;
        self.userscripts.scripts.push(script.clone());
        self.save().await?;

        Ok(script)
    }

    /// Replace the body of the script identified by `file_name`, refreshing its
    /// title from the new `@name`. The identity (and therefore the on-disk file)
    /// is preserved, so an edit never orphans a body.
    pub async fn replace_userscript_body(
        &mut self,
        file_name: &str,
        body: &str,
    ) -> ConfigurationResult<UserScript> {
        let metadata = UserScriptMetadata::parse(body)?;

        let index = self.userscripts.index(file_name)?;
        let script = &mut self.userscripts.scripts[index];

        script.title = metadata.name;
        let script = script.clone();

        script.write_body(body).await?;
        self.save().await?;

        Ok(script)
    }

    /// Uninstall a script, removing both its configuration entry and its body.
    pub async fn remove_userscript(&mut self, file_name: &str) -> ConfigurationResult<()> {
        let index = self.userscripts.index(file_name)?;
        let script = self.userscripts.scripts.remove(index);

        self.save().await?;
        script.delete_body().await?;

        Ok(())
    }

    /// Re-fetch every enabled script that was installed from a URL.
    ///
    /// Individual failures are logged and skipped: a script whose upstream has
    /// moved keeps running from its on-disk copy. Returns one outcome per script
    /// attempted so callers can report what actually changed.
    pub async fn update_userscripts(
        &mut self,
        http_client: &reqwest::Client,
    ) -> Vec<UserScriptRefresh> {
        self.userscripts
            .stage_updates(http_client, None)
            .await
            .publish(&mut self.userscripts)
            .await
    }

    pub async fn set_network_settings(
        &mut self,
        network_config: &NetworkConfig,
    ) -> ConfigurationResult<()> {
        if let Err(err) = network_config.validate().await {
            log::error!("Failed to validate network settings: {err}");
            return Err(err);
        };
        self.network = network_config.clone();
        Ok(())
    }

    pub async fn set_ca_settings(&mut self, ca_config: &Ca) -> ConfigurationResult<()> {
        if let Err(err) = ca_config.validate().await {
            log::error!("Failed to validate ca settings: {err}");
            return Err(err);
        };
        self.ca = ca_config.clone();
        Ok(())
    }

    async fn new_default() -> ConfigurationResult<Self> {
        let (x509, private_key) = crate::ca::make_ca_certificate();

        let x509_pem = std::str::from_utf8(&x509.to_pem().unwrap())
            .unwrap()
            .to_string();

        let private_key_pem = std::str::from_utf8(&private_key.private_key_to_pem_pkcs8().unwrap())
            .unwrap()
            .to_string();

        let default_filters = DefaultFilters::new();
        Ok(Configuration {
            filters: default_filters
                .list()
                .into_iter()
                .map(|filter| filter.into())
                .collect(),
            ca: Ca {
                ca_certificate: Some(x509_pem),
                ca_certificate_path: None,
                ca_private_key: Some(private_key_pem),
                ca_private_key_path: None,
            },
            network: NetworkConfig {
                bind_addr: "0.0.0.0".to_string(),
                proxy_port: 8100,
                web_port: 8200,
                tls: false,
                tls_cert_path: None,
                tls_key_path: None,
                listen_url: None,
                gui_url: None,
                pac_enabled: false,
                pac_serve_mode: PacServeMode::Web,
                pac_allowed_clients: Vec::new(),
                pac_host_aliases: Vec::new(),
                pac_proxy_host: None,
                pac_direct_ips: Vec::new(),
                pac_direct_cidrs: std::collections::BTreeMap::new(),
                pac_direct_fqdns: Vec::new(),
                doh: DohConfig::default(),
            },
            exclusions: BTreeSet::from_iter(
                recommended_exclusions()
                    .iter()
                    .map(|entry| entry.to_string()),
            ),
            include_only: false,
            inclusions: BTreeSet::new(),
            ignored_tls_failures: BTreeSet::new(),
            custom_filters: Vec::new(),
            auth: Auth::new_initialized(),
            debug: DebugConfig::default(),
            statistics: StatisticsConfig::default(),
            userscripts: UserScriptsConfig::default(),
        })
    }
}

pub(crate) fn get_config_file() -> PathBuf {
    get_base_directory().unwrap().join(CONFIGURATION_FILE_NAME)
}

fn get_base_directory() -> ConfigurationResult<PathBuf> {
    let base_directory: PathBuf = match env::var("PRIVAXY_BASE_PATH") {
        Ok(val) => PathBuf::from(&val),
        // Assume home directory
        Err(_) => PathBuf::from(CONFIGURATION_DIRECTORY_NAME),
    };
    match Path::exists(&base_directory) {
        true => Ok(base_directory),
        false => Err(ConfigurationError::DirectoryNotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::exclusions::LocalExclusionStore;

    #[tokio::test]
    async fn public_pac_requires_explicit_clients_and_valid_bypasses() {
        use crate::management::pac::PacStore;
        let mut config = Configuration::new_default().await.unwrap();
        config.network.pac_enabled = true;
        config.network.pac_serve_mode = PacServeMode::Proxy;
        config.network.pac_proxy_host = Some("router.test:8100".into());
        let store = PacStore::new(&config, true, None);
        assert!(store.get().status.error.is_some());
        assert!(store.get().script.is_none());
        config.network.pac_allowed_clients = vec!["192.0.2.0/24".into(), "2001:db8::/64".into()];
        store.refresh(&config);
        let saved = store.get();
        assert!(saved.script.is_some());
        assert_eq!(saved.clients.len(), 2);
        config.network.pac_allowed_clients = vec!["192.0.2.0/33".into()];
        config.network.pac_serve_mode = PacServeMode::Web;
        store.refresh(&config);
        assert!(store.get().status.error.is_some());
        assert_eq!(store.get().status.configured_mode, PacServeMode::Web);
        assert_eq!(
            store.get().status.active_listener,
            Some(PacServeMode::Proxy)
        );
        assert_eq!(store.get().script, saved.script);
        config.network.pac_serve_mode = PacServeMode::Proxy;
        config.network.pac_allowed_clients = vec!["192.0.2.5".into()];
        config.network.pac_proxy_host = None;
        assert!(store.prepare(&config).is_err());
        config.network.pac_proxy_host = Some("proxy.test:8100".into());
        for mask in ["-1", "33", "255.0.255.0"] {
            config
                .network
                .pac_direct_cidrs
                .insert("192.0.2.0".into(), mask.into());
            assert!(store.prepare(&config).is_err());
        }
        config.network.pac_enabled = false;
        store.refresh(&config);
        assert!(store.get().script.is_none());
    }

    #[tokio::test]
    async fn rejected_headless_switch_keeps_only_the_same_effective_proxy_address() {
        use crate::management::pac::PacStore;
        let mut cfg = Configuration::new_default().await.unwrap();
        cfg.network.bind_addr = "127.0.0.1".into();
        cfg.network.pac_enabled = true;
        cfg.network.pac_serve_mode = PacServeMode::Proxy;
        let moved = PacStore::new(&cfg, true, None);
        let pinned = PacStore::new(&cfg, true, Some("127.0.0.1".parse().unwrap()));
        let original = moved.get();
        assert!(original.script.is_some());

        cfg.network.bind_addr = "127.0.0.2".into();
        cfg.network.pac_serve_mode = PacServeMode::Web;
        cfg.network.pac_direct_fqdns.push("invalid..test".into());
        moved.refresh(&cfg);
        pinned.refresh(&cfg);
        let inactive = moved.get();
        assert!(inactive.status.error.is_some());
        assert!(inactive.status.active_listener.is_none());
        assert!(inactive.status.advertised_proxy.is_none());
        assert!(inactive.script.is_none());
        let retained = pinned.get();
        assert!(retained.status.error.is_some());
        assert_eq!(retained.status.active_listener, Some(PacServeMode::Proxy));
        assert_eq!(retained.script, original.script);
    }

    #[tokio::test]
    async fn replacing_policy_updates_existing_handles_without_losing_exclusions() {
        let mut cfg = crate::configuration::Configuration::new_default()
            .await
            .unwrap();
        cfg.exclusions = ["excluded.test".to_string()].into();
        let store = LocalExclusionStore::from_configuration(&cfg);
        let existing_handle = store.clone();
        cfg.include_only = true;
        cfg.inclusions = ["included.test".to_string(), "excluded.test".to_string()].into();
        store.replace_configuration(&cfg);
        assert!(existing_handle.should_intercept("included.test", "included.test"));
        assert!(!existing_handle.should_intercept("other.test", "other.test"));
        assert!(!existing_handle.should_intercept("excluded.test", "excluded.test"));
    }

    #[tokio::test]
    async fn inclusion_settings_default_off_and_round_trip() {
        let mut configuration = Configuration::new_default().await.unwrap();
        let old = toml::to_string_pretty(&configuration)
            .unwrap()
            .replace("include_only = false\n", "");
        let legacy: Configuration = toml::from_str(&old).unwrap();
        assert!(!legacy.include_only);
        assert!(legacy.inclusions.is_empty());

        configuration.include_only = true;
        configuration.inclusions = ["example.com".to_string(), "*.example.com".to_string()].into();
        let saved = toml::to_string_pretty(&configuration).unwrap();
        assert_eq!(
            toml::from_str::<Configuration>(&saved).unwrap(),
            configuration
        );
    }

    /// A freshly generated default configuration must survive a
    /// `to_string_pretty` -> `from_str` round-trip unchanged. This guards the
    /// TOML (de)serialization behavior across the toml crate upgrade.
    #[tokio::test]
    async fn configuration_toml_round_trips() {
        let configuration = Configuration::new_default()
            .await
            .expect("default configuration");

        let serialized = toml::to_string_pretty(&configuration).expect("serialize");
        let deserialized: Configuration = toml::from_str(&serialized).expect("deserialize");

        assert_eq!(configuration, deserialized);
    }

    /// Configuration files written before the TLS-failure ignore list existed
    /// carry no `ignored_tls_failures` key; they must keep parsing, yielding
    /// an empty set (serde default). The empty set is also omitted on save so
    /// untouched configurations stay byte-identical.
    #[tokio::test]
    async fn configuration_without_ignored_tls_failures_parses() {
        let configuration = Configuration::new_default()
            .await
            .expect("default configuration");

        let serialized = toml::to_string_pretty(&configuration).expect("serialize");
        assert!(
            !serialized.contains("ignored_tls_failures"),
            "empty ignore set must be omitted from the serialized configuration"
        );

        let deserialized: Configuration = toml::from_str(&serialized).expect("deserialize");
        assert!(deserialized.ignored_tls_failures.is_empty());
    }

    /// A populated ignore list survives a TOML round-trip unchanged.
    #[tokio::test]
    async fn configuration_round_trips_ignored_tls_failures() {
        let mut configuration = Configuration::new_default()
            .await
            .expect("default configuration");
        configuration.ignored_tls_failures = BTreeSet::from([
            "pinned.example.com".to_string(),
            "other.example.org".to_string(),
        ]);

        let serialized = toml::to_string_pretty(&configuration).expect("serialize");
        let deserialized: Configuration = toml::from_str(&serialized).expect("deserialize");

        assert_eq!(configuration, deserialized);
    }

    /// Blank lines and surrounding whitespace are stripped when turning the
    /// textarea contents into the stored list.
    #[test]
    fn deserialize_lines_trims_and_drops_blanks() {
        let parsed: Vec<String> = Configuration::deserialize_lines("  a \n\n b\n   \nc\n");
        assert_eq!(
            parsed,
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
    }
}
