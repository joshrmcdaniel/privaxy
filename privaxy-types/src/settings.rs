use log::LevelFilter;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Policy for DNS-over-HTTPS (DoH) traffic intercepted by the proxy.
/// Privaxy still filters the subsequent HTTP requests regardless of how
/// the client resolved the hostname.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DohMode {
    /// Leave DoH requests untouched.
    Off,
    /// Refuse DoH requests so clients that support fallback can use
    /// the system resolver.
    #[default]
    Block,
    /// Forward the opaque query to [`DohConfig::upstream`].
    Redirect,
}

/// DNS-over-HTTPS interception configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct DohConfig {
    /// How intercepted DoH requests are handled.
    #[serde(default)]
    pub mode: DohMode,
    /// Upstream DoH resolver URL used when `mode = "redirect"`
    /// (e.g. `https://dns.quad9.net/dns-query`). A redirect with no usable
    /// upstream blocks the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Additional DoH endpoint hostnames to recognise, on top of the built-in
    /// list of well-known resolvers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_hosts: Vec<String>,
}

/// GET /api/settings/network retains the legacy TLS path and PAC fields.
/// Certificate and key material never belong in this response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkResponse {
    pub bind_addr: String,
    pub proxy_port: u16,
    pub web_port: u16,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gui_url: Option<String>,
    #[serde(default)]
    pub pac_enabled: bool,
    #[serde(default, skip_serializing_if = "PacServeMode::is_web")]
    pub pac_serve_mode: PacServeMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pac_allowed_clients: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pac_host_aliases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pac_proxy_host: Option<String>,
    #[serde(default)]
    pub pac_direct_ips: Vec<String>,
    #[serde(default)]
    pub pac_direct_cidrs: BTreeMap<String, String>,
    #[serde(default)]
    pub pac_direct_fqdns: Vec<String>,
    #[serde(default)]
    pub doh: DohConfig,
}

/// PUT /api/settings/network. Older clients omit the optional fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateNetworkRequest {
    pub bind_addr: String,
    pub proxy_port: u16,
    pub web_port: u16,
    pub tls: bool,
    /// None preserves the previous URL. An empty string clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gui_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh: Option<DohConfig>,
}

/// Input only, for CA validation and replacement.
#[derive(Default, Serialize, Deserialize)]
pub struct CaRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_certificate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_certificate_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_private_key_path: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PacServeMode {
    #[default]
    Web,
    Proxy,
}

impl PacServeMode {
    pub fn is_web(&self) -> bool {
        *self == Self::Web
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PacStatus {
    pub enabled: bool,
    pub configured_mode: PacServeMode,
    pub active_listener: Option<PacServeMode>,
    pub advertised_proxy: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct PacSettings {
    /// Omitted hosting fields preserve the operator's existing policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pac_serve_mode: Option<PacServeMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pac_allowed_clients: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pac_host_aliases: Option<Vec<String>>,
    pub pac_enabled: bool,
    #[serde(default)]
    pub pac_proxy_host: Option<String>,
    #[serde(default)]
    pub pac_direct_ips: Vec<String>,
    #[serde(default)]
    pub pac_direct_cidrs: BTreeMap<String, String>,
    #[serde(default)]
    pub pac_direct_fqdns: Vec<String>,
}

/// A conditional save compares the complete previous PAC settings under the
/// daemon's save lock. Legacy requests contain just the flat settings fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePacRequest {
    #[serde(flatten)]
    pub settings: PacSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<Box<PacSettings>>,
}

/// A configurable log verbosity, persisted in the configuration and selectable
/// from the web UI. Mirrors `log::LevelFilter` but owns its serialized form.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Off,
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn to_level_filter(self) -> LevelFilter {
        match self {
            Self::Off => LevelFilter::Off,
            Self::Error => LevelFilter::Error,
            Self::Warn => LevelFilter::Warn,
            Self::Info => LevelFilter::Info,
            Self::Debug => LevelFilter::Debug,
            Self::Trace => LevelFilter::Trace,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugSettings {
    pub scriptlet_console_logging: bool,
    pub log_level: LogLevel,
    pub log_excluded_domains: Vec<String>,
    pub log_excluded_messages: Vec<String>,
}
