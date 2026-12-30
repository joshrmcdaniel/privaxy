use crate::configuration::NetworkConfig;
use std::net::IpAddr;

/// Bracket IPv6 addresses so they are usable as the host part of a URL.
fn format_ip_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

/// Where the web GUI can be reached from a proxied client's point of view.
/// Used to build links back to the GUI (e.g. the "Exclude this host" button on
/// proxy error pages). When the GUI listens on an unspecified address and no
/// FQDN is configured, the host is only known per connection — from the local
/// address the client dialed — hence `base_url` taking it as a parameter.
#[derive(Debug, Clone)]
pub(crate) struct WebGuiUrl {
    /// Operator-declared full base URL, used verbatim when set. This is the
    /// only variant that can express a reverse-proxied GUI (different port,
    /// or a host the server never sees, e.g. behind Docker NAT).
    override_url: Option<String>,
    scheme: &'static str,
    configured_host: Option<String>,
    web_port: u16,
}

impl WebGuiUrl {
    pub(crate) fn from_network_config(network: &NetworkConfig, ip: IpAddr) -> Self {
        let override_url = network
            .gui_url
            .as_ref()
            .map(|url| url.trim().trim_end_matches('/').to_string())
            .filter(|url| !url.is_empty());
        let scheme = if network.tls { "https" } else { "http" };
        let configured_host = match network.listen_url.clone() {
            // An operator-declared FQDN wins over any bound address.
            Some(listen_url) => Some(listen_url),
            None => {
                if ip.is_unspecified() {
                    None
                } else {
                    Some(format_ip_host(ip))
                }
            }
        };

        Self {
            override_url,
            scheme,
            configured_host,
            web_port: network.web_port,
        }
    }

    pub(crate) fn base_url(&self, dialed_ip: Option<IpAddr>) -> Option<String> {
        if let Some(url) = &self.override_url {
            return Some(url.clone());
        }
        let host = match &self.configured_host {
            Some(host) => host.clone(),
            None => format_ip_host(dialed_ip?),
        };
        let scheme = self.scheme;
        let web_port = self.web_port;

        Some(format!("{scheme}://{host}:{web_port}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gui_url(configured_host: Option<&str>, tls: bool) -> WebGuiUrl {
        WebGuiUrl {
            override_url: None,
            scheme: if tls { "https" } else { "http" },
            configured_host: configured_host.map(str::to_string),
            web_port: 8200,
        }
    }

    #[test]
    fn network_url_trims_overrides_and_respects_the_effective_bind_address() {
        let mut network: NetworkConfig = toml::from_str(
            r#"
            bind_addr = "0.0.0.0"
            proxy_port = 8100
            web_port = 8200
            tls = false
            gui_url = "  https://proxy.test/admin/  "
            "#,
        )
        .unwrap();
        let ip = "::1".parse().unwrap();
        assert_eq!(
            WebGuiUrl::from_network_config(&network, ip)
                .base_url(None)
                .as_deref(),
            Some("https://proxy.test/admin")
        );
        network.gui_url = Some("  ".into());
        assert_eq!(
            WebGuiUrl::from_network_config(&network, ip)
                .base_url(None)
                .as_deref(),
            Some("http://[::1]:8200")
        );
    }

    #[test]
    fn base_url_prefers_override_url_over_everything() {
        let mut url = gui_url(Some("privaxy.lan"), false);
        url.override_url = Some("http://proxy.lan".to_string());
        assert_eq!(
            url.base_url(Some("172.17.0.2".parse().unwrap())),
            Some("http://proxy.lan".to_string())
        );
    }

    #[test]
    fn base_url_prefers_configured_host_over_dialed_ip() {
        let url = gui_url(Some("privaxy.lan"), false);
        assert_eq!(
            url.base_url(Some("192.168.1.2".parse().unwrap())),
            Some("http://privaxy.lan:8200".to_string())
        );
    }

    #[test]
    fn base_url_falls_back_to_dialed_ip_and_brackets_ipv6() {
        let url = gui_url(None, false);
        assert_eq!(
            url.base_url(Some("192.168.1.2".parse().unwrap())),
            Some("http://192.168.1.2:8200".to_string())
        );
        assert_eq!(
            url.base_url(Some("fd00::1".parse().unwrap())),
            Some("http://[fd00::1]:8200".to_string())
        );
    }

    #[test]
    fn base_url_is_none_without_any_host() {
        assert_eq!(gui_url(None, false).base_url(None), None);
    }

    #[test]
    fn base_url_uses_https_scheme_when_tls_enabled() {
        let url = gui_url(Some("privaxy.lan"), true);
        assert_eq!(
            url.base_url(None),
            Some("https://privaxy.lan:8200".to_string())
        );
    }
}
