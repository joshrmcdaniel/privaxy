use super::get_error_response;
use crate::configuration::{Configuration, NetworkConfig};
use crate::web_gui::with_configuration_save_lock;
use crate::web_gui::with_configuration_updater_sender;
use crate::web_gui::with_notify_reload;
use privaxy_types::settings::{NetworkResponse, UpdateNetworkRequest};
use tokio::sync::Notify;

use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::mpsc::Sender;
use warp::filters::BoxedFilter;
use warp::http::Response;
use warp::Filter as RouteFilter;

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

async fn get_network_settings() -> Result<Box<dyn warp::Reply>, Infallible> {
    log::debug!("Getting network settings");
    let configuration = match Configuration::read_from_home().await {
        Ok(configuration) => configuration,
        Err(err) => {
            log::error!("Failed to get network settings: {err}");
            return Ok(Box::new(get_error_response(err)));
        }
    };
    Ok(Box::new(warp::reply::json(&NetworkResponse::from(
        configuration.network,
    ))))
}

async fn put_network_settings(
    network_settings: UpdateNetworkRequest,
    configuration_updater_sender: Sender<Configuration>,
    configuration_save_lock: Arc<tokio::sync::Mutex<()>>,
    notify_reload: Arc<Notify>,
) -> Result<Box<dyn warp::Reply>, Infallible> {
    let guard = configuration_save_lock.lock().await;
    let mut configuration = match Configuration::read_from_home().await {
        Ok(configuration) => configuration,
        Err(err) => {
            log::error!("Failed to get network settings: {}", err);
            return Ok(Box::new(get_error_response(err)));
        }
    };

    // Merge and save the same snapshot under the settings lock. PAC, TLS
    // paths and any fields omitted by older clients must survive this update.
    apply_network_update(&mut configuration.network, network_settings);
    if let Err(err) = configuration.network.validate().await {
        log::error!("Invalid network settings: {err}");
        return Ok(Box::new(get_error_response(err)));
    }
    if let Err(err) = configuration.save().await {
        return Ok(Box::new(get_error_response(err)));
    }
    if configuration_updater_sender
        .send(configuration)
        .await
        .is_err()
    {
        return Ok(crate::web_gui::json_status(
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "Network settings saved but the filter updater is unavailable",
        ));
    }
    drop(guard);

    notify_reload.notify_waiters();

    Ok(Box::new(
        Response::builder()
            .status(http::StatusCode::NO_CONTENT)
            .body("".to_string()),
    ))
}

pub(super) fn create_routes(
    configuration_updater_sender: Sender<Configuration>,
    configuration_save_lock: Arc<tokio::sync::Mutex<()>>,
    notify_reload: Arc<Notify>,
) -> BoxedFilter<(impl warp::Reply,)> {
    let get_route = warp::get()
        .and(warp::path::end())
        .and_then(get_network_settings);

    let put_route = warp::put()
        .and(warp::path::end())
        .and(warp::body::json())
        .and(with_configuration_updater_sender(
            configuration_updater_sender.clone(),
        ))
        .and(with_configuration_save_lock(
            configuration_save_lock.clone(),
        ))
        .and(with_notify_reload(notify_reload.clone()))
        .and_then(put_network_settings);

    get_route.or(put_route).boxed()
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
