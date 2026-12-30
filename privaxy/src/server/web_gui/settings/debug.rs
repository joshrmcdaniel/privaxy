use super::get_error_response;
use crate::configuration::{Configuration, DebugConfig};
use crate::logging::LogHandle;
use crate::web_gui::with_configuration_save_lock;
use crate::web_gui::with_configuration_updater_sender;
use crate::web_gui::with_notify_reload;
use privaxy_types::settings::DebugSettings;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::mpsc::Sender;
use tokio::sync::Notify;
use warp::filters::BoxedFilter;
use warp::http::Response;
use warp::Filter as RouteFilter;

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

fn with_log_handle(
    log_handle: LogHandle,
) -> impl RouteFilter<Extract = (LogHandle,), Error = Infallible> + Clone {
    warp::any().map(move || log_handle.clone())
}

async fn get_debug_settings() -> Result<Box<dyn warp::Reply>, Infallible> {
    log::debug!("Getting debug settings");
    let configuration = match Configuration::read_from_home().await {
        Ok(configuration) => configuration,
        Err(err) => {
            log::error!("Failed to read debug settings: {err}");
            return Ok(Box::new(get_error_response(err)));
        }
    };
    Ok(Box::new(warp::reply::json(&DebugSettings::from(
        configuration.debug,
    ))))
}

async fn put_debug_settings(
    debug_settings: DebugSettings,
    configuration_updater_sender: Sender<Configuration>,
    configuration_save_lock: Arc<tokio::sync::Mutex<()>>,
    notify_reload: Arc<Notify>,
    log_handle: LogHandle,
) -> Result<Box<dyn warp::Reply>, Infallible> {
    let debug_settings = DebugConfig::from(debug_settings);
    if let Err(message) = debug_settings.validate() {
        return Ok(crate::web_gui::json_status(
            http::StatusCode::UNPROCESSABLE_ENTITY,
            &message,
        ));
    }
    let guard = configuration_save_lock.lock().await;
    let mut configuration = match Configuration::read_from_home().await {
        Ok(configuration) => configuration,
        Err(err) => {
            log::error!("Failed to read configuration for debug update: {err}");
            return Ok(Box::new(get_error_response(err)));
        }
    };

    // Logging preferences are applied live below, but the proxy only reads
    // `scriptlet_console_logging` when it (re)starts, so only that toggle
    // warrants the disruptive reload.
    let scriptlet_logging_changed =
        configuration.debug.scriptlet_console_logging != debug_settings.scriptlet_console_logging;

    configuration.debug = debug_settings;

    if let Err(err) = configuration.save().await {
        log::error!("Failed to save debug settings: {err}");
        drop(guard);
        return Ok(Box::new(get_error_response(err)));
    }
    // Keep application under the save lock so a concurrent save or SIGHUP
    // cannot apply stale preferences after this update.
    log_handle
        .configure(&configuration.debug)
        .expect("debug settings were validated before saving");

    // Avoid bouncing the proxy/frontend (and dropping live connections) for a
    // logging-only change, which already took effect above.
    if scriptlet_logging_changed {
        configuration_updater_sender
            .send(configuration)
            .await
            .unwrap();
        notify_reload.notify_waiters();
    }
    drop(guard);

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
    log_handle: LogHandle,
) -> BoxedFilter<(impl warp::Reply,)> {
    let get_route = warp::get()
        .and(warp::path::end())
        .and_then(get_debug_settings);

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
        .and(with_log_handle(log_handle))
        .and_then(put_debug_settings);

    get_route.or(put_route).boxed()
}
