use super::{ManagementError, PrivaxyHandle, Result};
use crate::configuration::{DebugConfig, NetworkConfig};
use privaxy_types::settings::{
    DebugSettings, NetworkResponse, PacSettings, UpdateNetworkRequest, UpdatePacRequest,
};

/// A listener reload is asynchronous. A successful save does not guarantee
/// that the new address is already accepting connections.
#[derive(Debug, Copy, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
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
            pac_serve_mode: value.pac_serve_mode,
            pac_allowed_clients: value.pac_allowed_clients,
            pac_host_aliases: value.pac_host_aliases,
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
        let pac = self.0.pac.prepare(&edit.config)?;
        edit.save().await?;
        self.0.pac.publish(pac);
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
            self.0.pac.refresh(&edit.config);
            self.0.reload.send_replace(());
            Ok(SettingsChange::ReloadRequested)
        } else {
            Ok(SettingsChange::Applied)
        }
    }

    pub async fn pac_settings(&self) -> Result<PacSettings> {
        let network = self.read().await?.network;
        Ok(PacSettings {
            pac_serve_mode: (network.pac_serve_mode != crate::configuration::PacServeMode::Web)
                .then_some(network.pac_serve_mode),
            pac_allowed_clients: (!network.pac_allowed_clients.is_empty())
                .then_some(network.pac_allowed_clients),
            pac_host_aliases: (!network.pac_host_aliases.is_empty())
                .then_some(network.pac_host_aliases),
            pac_enabled: network.pac_enabled,
            pac_proxy_host: network.pac_proxy_host,
            pac_direct_ips: network.pac_direct_ips,
            pac_direct_cidrs: network.pac_direct_cidrs,
            pac_direct_fqdns: network.pac_direct_fqdns,
        })
    }

    pub async fn set_pac_settings(&self, pac_settings: PacSettings) -> Result<()> {
        self.update_pac_settings(UpdatePacRequest {
            settings: pac_settings,
            expected: None,
        })
        .await
    }

    pub async fn update_pac_settings(&self, request: UpdatePacRequest) -> Result<()> {
        let mut edit = self.edit().await?;
        let network = &mut edit.config.network;
        if let Some(expected) = request.expected {
            if !pac_settings_match(network, &expected) {
                return Err(ManagementError::Conflict(
                    "PAC settings have changed. Reload the current settings before saving.".into(),
                ));
            }
        }
        let pac_settings = request.settings;
        // Compare the merged policy with the saved one, ignoring only the
        // hosting switch. A disable (including a retry) can keep a rejected
        // rule, but must never introduce a new invalid setting.
        network.pac_enabled = pac_settings.pac_enabled;
        let disabled = (!network.pac_enabled).then(|| network.clone());

        if let Some(mode) = pac_settings.pac_serve_mode {
            network.pac_serve_mode = mode;
        }
        if let Some(clients) = pac_settings.pac_allowed_clients {
            network.pac_allowed_clients = clients;
        }
        if let Some(aliases) = pac_settings.pac_host_aliases {
            network.pac_host_aliases = aliases;
        }
        if pac_settings.pac_proxy_host != network.pac_proxy_host {
            network.pac_proxy_host = pac_settings
                .pac_proxy_host
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        if pac_settings.pac_direct_ips != network.pac_direct_ips {
            network.pac_direct_ips = trimmed_lines(pac_settings.pac_direct_ips);
        }
        // Keep an unchanged map verbatim. An incomplete pair must reach the
        // validator, never disappear from a saved or exported policy.
        if pac_settings.pac_direct_cidrs != network.pac_direct_cidrs {
            network.pac_direct_cidrs = pac_settings
                .pac_direct_cidrs
                .into_iter()
                .map(|(subnet, netmask)| (subnet.trim().to_string(), netmask.trim().to_string()))
                .collect();
        }
        if pac_settings.pac_direct_fqdns != network.pac_direct_fqdns {
            network.pac_direct_fqdns = trimmed_lines(pac_settings.pac_direct_fqdns);
        }

        let pac = if disabled.as_ref() == Some(network) {
            self.0.pac.prepare(&edit.config)?
        } else {
            self.0.pac.prepare_checked(&edit.config)?
        };
        edit.save().await?;
        self.0.pac.publish(pac);
        Ok(())
    }
}

fn pac_settings_match(network: &NetworkConfig, expected: &PacSettings) -> bool {
    network.pac_enabled == expected.pac_enabled
        && network.pac_serve_mode == expected.pac_serve_mode.unwrap_or_default()
        && network.pac_allowed_clients
            == expected.pac_allowed_clients.as_deref().unwrap_or_default()
        && network.pac_host_aliases == expected.pac_host_aliases.as_deref().unwrap_or_default()
        && network.pac_proxy_host == expected.pac_proxy_host
        && network.pac_direct_ips == expected.pac_direct_ips
        && network.pac_direct_cidrs == expected.pac_direct_cidrs
        && network.pac_direct_fqdns == expected.pac_direct_fqdns
}

fn trimmed_lines(lines: Vec<String>) -> Vec<String> {
    lines
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::DohMode;
    use serde_json::json;

    #[test]
    fn pac_save_checks_all_policy_fields_and_accepts_omitted_defaults() {
        let network: NetworkConfig = serde_json::from_value(json!({
            "bind_addr": "127.0.0.1", "proxy_port": 8100, "web_port": 8200, "tls": false
        }))
        .unwrap();
        let mut previous = json!({"pac_enabled":false});
        assert!(pac_settings_match(
            &network,
            &serde_json::from_value(previous.clone()).unwrap()
        ));
        previous["pac_serve_mode"] = json!("web");
        previous["pac_host_aliases"] = json!([]);
        previous["pac_allowed_clients"] = json!([]);
        assert!(pac_settings_match(
            &network,
            &serde_json::from_value(previous.clone()).unwrap()
        ));
        for (field, value) in [
            ("pac_enabled", json!(true)),
            ("pac_serve_mode", json!("proxy")),
            ("pac_host_aliases", json!(["alias.test"])),
            ("pac_allowed_clients", json!(["192.0.2.0/24"])),
            ("pac_proxy_host", json!("relay.test:3128")),
            ("pac_direct_ips", json!(["192.0.2.5"])),
            ("pac_direct_cidrs", json!({"192.0.2.0":"24"})),
            ("pac_direct_fqdns", json!(["*.direct.test"])),
        ] {
            let mut old = previous.clone();
            old[field] = value;
            assert!(
                !pac_settings_match(&network, &serde_json::from_value(old).unwrap()),
                "{field}"
            );
        }
    }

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
