pub use privaxy_types::statistics::StatisticsPrivacy;
use privaxy_types::statistics::StatisticsSettings;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct StatisticsConfig {
    pub enabled: bool,
    pub privacy: StatisticsPrivacy,
    pub retention_days: u16,
    pub max_entries: u32,
    pub excluded_domains: Vec<String>,
    pub excluded_clients: Vec<IpAddr>,
    pub client_names: BTreeMap<IpAddr, String>,
}

impl Default for StatisticsConfig {
    fn default() -> Self {
        StatisticsSettings::default().into()
    }
}

impl From<StatisticsConfig> for StatisticsSettings {
    fn from(value: StatisticsConfig) -> Self {
        Self {
            enabled: value.enabled,
            privacy: value.privacy,
            retention_days: value.retention_days,
            max_entries: value.max_entries,
            excluded_domains: value.excluded_domains,
            excluded_clients: value.excluded_clients,
            client_names: value.client_names,
        }
    }
}

impl From<StatisticsSettings> for StatisticsConfig {
    fn from(value: StatisticsSettings) -> Self {
        Self {
            enabled: value.enabled,
            privacy: value.privacy,
            retention_days: value.retention_days,
            max_entries: value.max_entries,
            excluded_domains: value.excluded_domains,
            excluded_clients: value.excluded_clients,
            client_names: value.client_names,
        }
    }
}

impl StatisticsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.excluded_clients.len() > 1000 {
            return Err("Use at most 1,000 client IP exclusions".into());
        }
        if self.client_names.len() > 1000
            || self.client_names.values().any(|name| {
                name.trim().is_empty()
                    || name.chars().count() > 64
                    || name.chars().any(char::is_control)
            })
        {
            return Err(
                "Use at most 1,000 client names, each 1–64 characters without control characters"
                    .into(),
            );
        }
        if self.excluded_domains.len() > 1000
            || self.excluded_domains.iter().any(|pattern| {
                let pattern = pattern.trim();
                pattern.is_empty()
                    || pattern.len() > 253
                    || !pattern
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-*?".contains(&b))
            })
        {
            return Err("Use at most 1,000 domain patterns, without schemes, ports, or paths (for example example.com or *.example.com)".into());
        }
        if !(1..=365).contains(&self.retention_days) {
            return Err("Statistics retention must be between 1 and 365 days".into());
        }
        if !(100..=1_000_000).contains(&self.max_entries) {
            return Err("Request history limit must be between 100 and 1,000,000 entries".into());
        }
        Ok(())
    }

    pub fn persists(&self) -> bool {
        self.enabled && self.privacy != StatisticsPrivacy::Anonymous
    }
}
