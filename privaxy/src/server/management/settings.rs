use super::{ManagementError, PrivaxyHandle, Result};
use crate::configuration::{Ca, DebugConfig, NetworkConfig};
use privaxy_types::settings::{
    CaRequest, DebugSettings, NetworkResponse, PacSettings, UpdateNetworkRequest,
};

/// A listener reload is asynchronous. A successful save does not guarantee
/// that the new address is already accepting connections.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SettingsChange {
    Applied,
    ReloadRequested,
}

impl From<NetworkConfig> for NetworkResponse {
    fn from(value: NetworkConfig) -> Self {
        Self {
            bind_addr: value.bind_addr,
            proxy_port: value.proxy_port,
            web_port: value.web_port,
            tls: value.tls,
            tls_cert_path: value.tls_cert_path,
            tls_key_path: value.tls_key_path,
            listen_url: value.listen_url,
            gui_url: value.gui_url,
            pac_enabled: value.pac_enabled,
            pac_proxy_host: value.pac_proxy_host,
            pac_direct_ips: value.pac_direct_ips,
            pac_direct_cidrs: value.pac_direct_cidrs,
            pac_direct_fqdns: value.pac_direct_fqdns,
            doh: value.doh,
        }
    }
}

fn apply_network_update(network: &mut NetworkConfig, update: UpdateNetworkRequest) {
    network.bind_addr = update.bind_addr;
    network.proxy_port = update.proxy_port;
    network.web_port = update.web_port;
    network.tls = update.tls;
    if let Some(doh) = update.doh {
        network.doh = doh;
    }
    if let Some(url) = update.gui_url {
        let trimmed = url.trim().trim_end_matches('/');
        network.gui_url = (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }
}

impl From<DebugConfig> for DebugSettings {
    fn from(value: DebugConfig) -> Self {
        Self {
            scriptlet_console_logging: value.scriptlet_console_logging,
            log_level: value.log_level,
            log_excluded_domains: value.log_excluded_domains,
            log_excluded_messages: value.log_excluded_messages,
        }
    }
}

impl From<DebugSettings> for DebugConfig {
    fn from(value: DebugSettings) -> Self {
        Self {
            scriptlet_console_logging: value.scriptlet_console_logging,
            log_level: value.log_level,
            log_excluded_domains: value.log_excluded_domains,
            log_excluded_messages: value.log_excluded_messages,
        }
    }
}

impl PrivaxyHandle {
    pub async fn network_settings(&self) -> Result<NetworkResponse> {
        Ok(self.read().await?.network.into())
    }

    pub async fn set_network_settings(
        &self,
        settings: UpdateNetworkRequest,
    ) -> Result<SettingsChange> {
        let mut edit = self.edit().await?;
        apply_network_update(&mut edit.config.network, settings);
        edit.config
            .network
            .validate()
            .await
            .map_err(|err| ManagementError::Invalid(err.to_string()))?;
        edit.save().await?;
        self.0.reload.send_replace(());
        Ok(SettingsChange::ReloadRequested)
    }

    pub async fn debug_settings(&self) -> Result<DebugSettings> {
        Ok(self.read().await?.debug.into())
    }

    pub async fn set_debug_settings(&self, settings: DebugSettings) -> Result<SettingsChange> {
        let debug = DebugConfig::from(settings);
        debug.validate().map_err(ManagementError::Invalid)?;
        let mut edit = self.edit().await?;
        let restart =
            edit.config.debug.scriptlet_console_logging != debug.scriptlet_console_logging;
        edit.config.debug = debug;
        edit.save().await?;
        self.0
            .log_handle
            .configure(&edit.config.debug)
            .map_err(ManagementError::Apply)?;
        // Only the scriptlet switch is captured by each listener generation.
        if restart {
            self.0.reload.send_replace(());
            Ok(SettingsChange::ReloadRequested)
        } else {
            Ok(SettingsChange::Applied)
        }
    }

    pub async fn pac_settings(&self) -> Result<PacSettings> {
        let network = self.read().await?.network;
        Ok(PacSettings {
            pac_enabled: network.pac_enabled,
            pac_proxy_host: network.pac_proxy_host,
            pac_direct_ips: network.pac_direct_ips,
            pac_direct_cidrs: network.pac_direct_cidrs,
            pac_direct_fqdns: network.pac_direct_fqdns,
        })
    }

    pub async fn set_pac_settings(&self, pac_settings: PacSettings) -> Result<()> {
        let mut edit = self.edit().await?;
        let network = &mut edit.config.network;
        let proxy_host = pac_settings
            .pac_proxy_host
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        network.pac_enabled = pac_settings.pac_enabled;
        network.pac_proxy_host = proxy_host;
        network.pac_direct_ips = pac_settings
            .pac_direct_ips
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        network.pac_direct_cidrs = pac_settings
            .pac_direct_cidrs
            .into_iter()
            .map(|(subnet, netmask)| (subnet.trim().to_string(), netmask.trim().to_string()))
            .filter(|(subnet, netmask)| !subnet.is_empty() && !netmask.is_empty())
            .collect();
        network.pac_direct_fqdns = pac_settings
            .pac_direct_fqdns
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        // Both PAC URLs render the saved settings on demand.
        edit.save().await
    }

    pub async fn ca_certificate(&self) -> Result<Vec<u8>> {
        self.read()
            .await?
            .ca
            .get_ca_certificate()
            .await
            .map_err(ManagementError::Read)?
            .to_pem()
            .map_err(|err| ManagementError::Apply(err.to_string()))
    }

    pub async fn validate_ca(&self, request: CaRequest) -> Result<()> {
        Ca::from(request)
            .validate()
            .await
            .map_err(|err| ManagementError::Invalid(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::DohMode;
    use serde_json::json;

    #[test]
    fn network_updates_preserve_fields_owned_by_other_settings() {
        let mut network: NetworkConfig = toml::from_str(
            r#"
            bind_addr = "127.0.0.1"
            proxy_port = 8100
            web_port = 8200
            tls = true
            tls_key_path = "web.key"
            tls_cert_path = "web.crt"
            listen_url = "admin.test"
            gui_url = "https://admin.test"
            pac_enabled = true
            pac_direct_ips = ["192.0.2.1"]
            [doh]
            mode = "off"
        "#,
        )
        .unwrap();
        let mut expected = network.clone();
        expected.proxy_port = 8101;
        let mut input = json!({"bind_addr":"127.0.0.1", "proxy_port":8101,"web_port":8200,"tls":true,
            "pac_enabled":false, "tls_key_path":"ignored"});
        apply_network_update(&mut network, serde_json::from_value(input.clone()).unwrap());
        assert_eq!(network, expected);

        input["gui_url"] = json!("  https://new.test/admin///  ");
        input["doh"] = json!({"mode":"block"});
        apply_network_update(&mut network, serde_json::from_value(input.clone()).unwrap());
        expected.gui_url = Some("https://new.test/admin".into());
        expected.doh.mode = DohMode::Block;
        assert_eq!(network, expected);

        input["gui_url"] = json!("");
        apply_network_update(&mut network, serde_json::from_value(input).unwrap());
        expected.gui_url = None;
        assert_eq!(network, expected);
        let response = NetworkResponse::from(network);
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }
}
