use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

/// Live rankings are JSON objects. History rankings are arrays of pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatisticsEvent {
    pub proxied_requests: u64,
    pub blocked_requests: u64,
    pub modified_responses: u64,
    #[serde(with = "tuple_vec_map")]
    pub top_blocked_paths: Vec<(String, u64)>,
    #[serde(with = "tuple_vec_map")]
    pub top_clients: Vec<(String, u64)>,
    #[serde(default)]
    pub client_names: BTreeMap<String, String>,
}

/// Privacy levels run from least to most restrictive. Collection and redaction use this ordering.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum StatisticsPrivacy {
    Full,
    HideDomains,
    #[default]
    HideDomainsAndClients,
    Anonymous,
}

/// The body of a settings PUT and the `config` field of a settings response.
/// A PUT accepts omitted fields and rejects unknown ones.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct StatisticsSettings {
    pub enabled: bool,
    pub privacy: StatisticsPrivacy,
    pub retention_days: u16,
    pub max_entries: u32,
    pub excluded_domains: Vec<String>,
    pub excluded_clients: Vec<IpAddr>,
    pub client_names: BTreeMap<IpAddr, String>,
}

impl Default for StatisticsSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            privacy: StatisticsPrivacy::default(),
            retention_days: 7,
            max_entries: 100_000,
            excluded_domains: Vec::new(),
            excluded_clients: Vec::new(),
            client_names: BTreeMap::new(),
        }
    }
}

// Decode responses into the same type with the browser's original rules.
// New servers may add fields. Missing core settings must fail the load so
// a subsequent save cannot overwrite the user's preferences with defaults.
#[derive(Deserialize)]
#[serde(remote = "StatisticsSettings")]
struct ReportedStatisticsSettings {
    enabled: bool,
    privacy: StatisticsPrivacy,
    retention_days: u16,
    max_entries: u32,
    #[serde(default)]
    excluded_domains: Vec<String>,
    #[serde(default)]
    excluded_clients: Vec<IpAddr>,
    #[serde(default)]
    client_names: BTreeMap<IpAddr, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatisticsSettingsResponse {
    #[serde(deserialize_with = "ReportedStatisticsSettings::deserialize")]
    pub config: StatisticsSettings,
    pub status: HistoryStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryStatus {
    pub active: bool,
    pub error: Option<String>,
    pub dropped_events: u64,
    pub stored_requests: u64,
    pub database_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub proxied_requests: u64,
    pub blocked_requests: u64,
    pub modified_responses: u64,
}

/// Parameters shared by history snapshots and the live stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hours: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl HistoryQuery {
    pub fn validate(&self) -> Result<(), String> {
        if self.hours.is_some_and(|v| v == 0 || v > 365 * 24) {
            return Err("History window must be between 1 and 8760 hours".into());
        }
        if self.limit.is_some_and(|v| v == 0 || v > 200) {
            return Err("History page size must be between 1 and 200".into());
        }
        Ok(())
    }
}

/// A history row after collection and redaction by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub id: u64,
    /// Milliseconds since the Unix epoch.
    pub timestamp: u64,
    pub domain: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub client: Option<String>,
    pub blocked: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryResponse {
    pub status: HistoryStatus,
    pub totals: Counts,
    pub hourly: Vec<(u64, Counts)>,
    pub top_domains: Vec<(String, u64)>,
    pub top_blocked_domains: Vec<(String, u64)>,
    pub top_clients: Vec<(String, u64)>,
    #[serde(default)]
    pub client_names: BTreeMap<String, String>,
    pub requests: Vec<HistoryRecord>,
    pub next_before: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HistoryEvent {
    Snapshot { snapshot: Box<HistoryResponse> },
    Error { error: String },
}
