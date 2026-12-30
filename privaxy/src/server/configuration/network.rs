use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde_as]
/// Network configuration for Privaxy
pub struct NetworkConfig {
    /// Bind address for the proxy server.
    pub bind_addr: String,
    /// Port for the proxy server.
    pub proxy_port: u16,
    /// Port for the web server.
    pub web_port: u16,
    /// Enable TLS for the web server.
    pub tls: bool,
    /// Path to user specified TLS certificate
    /// If not set, a self-signed certificate will be generated
    /// using the root CA.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<String>,
    /// Path to user specified TLS certificate key
    /// If not set, a self-signed key will be generated
    /// using the root CA.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<String>,
    /// URL to listen on. Only used when TLS is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_url: Option<String>,
    /// Full base URL of the web GUI as reachable by proxied clients
    /// (e.g. `http://proxy.example.lan` when fronted by a reverse proxy).
    /// Used verbatim for links back to the GUI on proxy error pages,
    /// winning over `listen_url` and any bound/dialed address. Include a
    /// port if the GUI is not on the URL scheme's default port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gui_url: Option<String>,
    /// Serve a proxy auto-config (PAC) file at `/proxy.pac`.
    #[serde(default)]
    pub pac_enabled: bool,
    #[serde(default, skip_serializing_if = "PacServeMode::is_web")]
    pub pac_serve_mode: PacServeMode,
    /// Trusted client IPs or CIDRs for downloads on the proxy listener.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pac_allowed_clients: Vec<String>,
    /// Additional local DNS names accepted in direct PAC requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pac_host_aliases: Vec<String>,
    /// Host:port advertised to PAC clients. Falls back to
    /// `{bind_addr}:{proxy_port}` when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pac_proxy_host: Option<String>,
    /// Local IPs that should bypass the proxy (matched against
    /// `myIpAddress()` in the PAC script).
    #[serde(default)]
    pub pac_direct_ips: Vec<String>,
    /// Subnet → netmask pairs for IP-literal hosts that bypass the
    /// proxy (rendered as `isInNet(host, subnet, netmask)`).
    #[serde(default)]
    pub pac_direct_cidrs: BTreeMap<String, String>,
    /// Domains and their subdomains that bypass the proxy. A leading
    /// `*.` or `.` limits the rule to subdomains.
    #[serde(default)]
    pub pac_direct_fqdns: Vec<String>,
    /// DNS-over-HTTPS interception policy. See [`DohConfig`].
    #[serde(default)]
    pub doh: DohConfig,
}

pub use privaxy_types::settings::{DohConfig, DohMode, PacServeMode};

#[derive(Error, Debug)]
pub enum NetworkConfigError {
    #[error("bind address error: {0}")]
    BindAddressError(String),
    #[error("proxy port error: {0}")]
    ProxyPortError(String),
    #[error("web port error: {0}")]
    WebPortError(String),
    #[error("port collision: {0}")]
    PortCollisionError(String),
    #[error("GUI URL error: {0}")]
    GuiUrlError(String),
    #[error("failed to read TLS certificate: {0}")]
    TlsCertError(String),
    #[error("failed to read TLS certificate key: {0}")]
    TlsKeyError(String),
}

impl NetworkConfig {
    pub(crate) async fn validate(&self) -> super::ConfigurationResult<()> {
        if self.proxy_port == 0 {
            return Err(
                NetworkConfigError::ProxyPortError("Proxy port cannot be 0".to_string()).into(),
            );
        };
        if self.web_port == 0 {
            return Err(
                NetworkConfigError::WebPortError("Web port cannot be 0".to_string()).into(),
            );
        };
        if self.proxy_port == self.web_port {
            return Err(NetworkConfigError::PortCollisionError(
                "Proxy and web ports cannot be the same".to_string(),
            )
            .into());
        };
        if self.bind_addr.is_empty() {
            return Err(NetworkConfigError::BindAddressError(
                "Bind address cannot be empty".to_string(),
            )
            .into());
        };
        if self.bind_addr.parse::<IpAddr>().is_err() {
            return Err(NetworkConfigError::BindAddressError(
                format!("Invalid bind address: {}", self.bind_addr).to_string(),
            )
            .into());
        };
        if let Some(gui_url) = &self.gui_url {
            let trimmed = gui_url.trim();
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                return Err(NetworkConfigError::GuiUrlError(
                    "GUI URL must start with http:// or https://".to_string(),
                )
                .into());
            }
        };
        Ok(())
    }

    pub(crate) fn parsed_ip_address(&self) -> IpAddr {
        let ip_addr = match IpAddr::from_str(self.bind_addr.as_str()) {
            Ok(ip) => ip,
            Err(_) => Ipv4Addr::new(0, 0, 0, 0).into(),
        };
        ip_addr
    }
}
