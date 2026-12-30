//! State shared by the proxy, configuration updater and management services.
use crate::blocker::{AdblockRequester, BlockingDisabledStore};
use crate::configuration::{
    Configuration, ConfigurationUpdater, FilterFailureStore, NetworkConfig,
};
use crate::logging::{self, LogHandle};
use crate::proxy::{
    address::ProxyAddress,
    exclusions::LocalExclusionStore,
    gm::storage::GmStorageStore,
    tls_failures::TlsFailureStore,
    upstream::http_client_builder,
    userscripts::{self, PrivateNetworkAccess, UserScriptStore},
};
use crate::statistics::Statistics;
use crate::RequestEvent;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex};

#[derive(Debug, Clone)]
pub struct PrivaxyServer {
    /// Startup snapshot. Use PrivaxyHandle::ca_certificate for the live certificate.
    pub ca_certificate_pem: String,
    pub configuration_updater_sender: mpsc::Sender<Configuration>,
    pub configuration_save_lock: Arc<Mutex<()>>,
    pub blocking_disabled_store: BlockingDisabledStore,
    pub statistics: Statistics,
    pub local_exclusion_store: LocalExclusionStore,
    pub tls_failure_store: TlsFailureStore,
    pub filter_failure_store: FilterFailureStore,
    pub user_script_store: UserScriptStore,
    pub gm_storage: GmStorageStore,
    pub requests_broadcast_sender: broadcast::Sender<RequestEvent>,
}

pub(crate) struct Runtime {
    pub server: PrivaxyServer,
    pub headless: bool,
    pub pac: crate::management::pac::PacStore,
    pub proxy_address: ProxyAddress,
    #[cfg(feature = "web")]
    pub web_endpoint: RwLock<Option<WebEndpoint>>,
    pub certificates: crate::cert::CertCache,
    pub client: reqwest::Client,
    pub blocker: AdblockRequester,
    pub private_network_access: PrivateNetworkAccess,
    pub log_handle: LogHandle,
    pub reload: watch::Sender<()>,
    pub filter_updates: crate::configuration::RebuildQueue,
    pub refresh_lock: Arc<Mutex<()>>,
    pub script_lock: Arc<Mutex<()>>,
    // Preserve the management client's redirects and proxy settings. The
    // proxy's own client has deliberately different transport policies.
    pub management_client: reqwest::Client,
    pub updates: crate::management::UpdateChecker,
    last_good: std::sync::Mutex<Arc<Configuration>>,
}

#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WebEndpoint {
    pub address: SocketAddr,
    pub tls: bool,
}

/// Only the proxy task needs the one-shot readiness barrier.
pub(crate) struct Startup {
    pub runtime: Arc<Runtime>,
    pub control: Option<crate::control::Control>,
    pub initial_filters_ready: oneshot::Receiver<()>,
    pub proxy_reload: watch::Receiver<()>,
}

pub(crate) async fn initialize(headless: bool) -> Result<Startup, String> {
    crate::install_tls_provider();
    let log_handle = logging::init(logging::LogLevel::default().to_level_filter());
    let bind_override = bind_override()?;
    let control = crate::control::Control::open(headless).await?;
    let proxy_address = ProxyAddress::default();
    let client = http_client_builder(proxy_address.clone())
        .build()
        .map_err(|e| e.to_string())?;
    let config = Configuration::read_from_home()
        .await
        .map_err(|e| format!("Unable to read configuration: {e}"))?;
    validate_proxy_address(&config.network)?;
    log_handle.configure(&config.debug)?;

    let ca = config
        .ca
        .load()
        .await
        .map_err(|e| format!("Unable to load CA: {e}"))?;
    let ca_certificate_pem = String::from_utf8(ca.cert.to_pem().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let certificates = crate::cert::CertCache::new(ca)
        .await
        .map_err(|e| e.to_string())?;

    let statistics = Statistics::with_history(config.statistics.clone()).await;
    let local_exclusion_store = LocalExclusionStore::from_configuration(&config);
    let tls_failure_store = TlsFailureStore::new(config.ignored_tls_failures.clone());
    let filter_failure_store = FilterFailureStore::new();
    let user_script_store =
        UserScriptStore::new(userscripts::compile_active_userscripts(&config, &client).await);
    let gm_storage = GmStorageStore::load().await;
    let private_network_access =
        PrivateNetworkAccess::new(config.userscripts.allow_private_network_requests);
    let blocking_disabled_store = BlockingDisabledStore(Arc::new(RwLock::new(false)));
    let blocker = AdblockRequester::new(blocking_disabled_store.clone());

    let updater = ConfigurationUpdater::new();
    // Register before exposing the handle or starting either listener. An
    // early SIGHUP must still apply policy and scripts before the first bind.
    let (reload, proxy_reload) = watch::channel(());
    let server = PrivaxyServer {
        ca_certificate_pem,
        configuration_updater_sender: updater.tx.clone(),
        configuration_save_lock: Arc::new(Mutex::new(())),
        blocking_disabled_store,
        statistics,
        local_exclusion_store,
        tls_failure_store,
        filter_failure_store,
        user_script_store,
        gm_storage,
        requests_broadcast_sender: broadcast::channel(32).0,
    };
    let runtime = Arc::new(Runtime {
        server,
        headless,
        pac: crate::management::pac::PacStore::new(&config, headless, bind_override),
        proxy_address,
        #[cfg(feature = "web")]
        web_endpoint: RwLock::new(None),
        certificates,
        client,
        blocker,
        private_network_access,
        log_handle,
        reload,
        filter_updates: updater.queue.clone(),
        refresh_lock: Arc::new(Mutex::new(())),
        script_lock: Arc::new(Mutex::new(())),
        updates: Default::default(),
        management_client: reqwest::Client::builder()
            .build()
            .map_err(|e| e.to_string())?,
        last_good: std::sync::Mutex::new(Arc::new(config.clone())),
    });
    let initial_filters_ready = updater.start(&runtime, config);
    Ok(Startup {
        runtime,
        control,
        initial_filters_ready,
        proxy_reload,
    })
}

impl Runtime {
    /// Called under the save lock. Seed the fallback during startup, before
    /// either listener can encounter an incomplete hand edit.
    async fn read_configuration(&self) -> Option<Arc<Configuration>> {
        match Configuration::read_from_home().await {
            Ok(config) => {
                if let Err(error) = validate_proxy_address(&config.network) {
                    log::error!("Keeping previous proxy settings: {error}");
                    return None;
                }
                let config = Arc::new(config);
                *self.last_good.lock().unwrap() = config.clone();
                Some(config)
            }
            Err(err) => {
                log::error!("Cannot read configuration, keeping previous settings: {err}");
                None
            }
        }
    }

    pub async fn configuration(&self) -> Arc<Configuration> {
        let _guard = self.server.configuration_save_lock.lock().await;
        self.configuration_locked().await
    }

    pub async fn configuration_locked(&self) -> Arc<Configuration> {
        self.read_configuration()
            .await
            .unwrap_or_else(|| self.last_good.lock().unwrap().clone())
    }

    /// The web listener can start and rebind before the first proxy engine
    /// is ready. Publish the download policy before waking either listener.
    pub async fn request_reload(&self) {
        let _guard = self.server.configuration_save_lock.lock().await;
        if let Some(config) = self.read_configuration().await {
            self.pac.refresh(&config);
        }
        self.reload.send_replace(());
    }

    /// The API updates these stores in place. A SIGHUP must also apply file
    /// edits. Serialize the changes with settings saves, but leave downloads
    /// outside the lock. If the file is broken, leave live settings alone.
    /// They can be newer than the last listener configuration.
    pub async fn reload_proxy_settings(&self) -> Option<Arc<Configuration>> {
        // Always take the script lock before the save lock. Never hold the
        // latter while resolving @require assets.
        let _scripts = self.script_lock.lock().await;
        let server = &self.server;
        let config = {
            let _guard = server.configuration_save_lock.lock().await;
            let config = self.read_configuration().await?;
            server.local_exclusion_store.replace_configuration(&config);
            server
                .tls_failure_store
                .set_ignored(config.ignored_tls_failures.clone());
            self.private_network_access
                .set(config.userscripts.allow_private_network_requests);
            if let Err(error) = self.log_handle.configure(&config.debug) {
                log::error!("Could not apply debug settings: {error}");
            }
            if let Err(error) = server
                .statistics
                .configure_history(config.statistics.clone())
                .await
            {
                log::error!("Could not apply statistics settings: {error}");
            }
            config
        };
        userscripts::reload_userscripts(&server.user_script_store, &config, &self.client).await;
        Some(config)
    }
}

pub(crate) fn bind_override() -> Result<Option<IpAddr>, String> {
    std::env::var("PRIVAXY_IP_ADDRESS")
        .ok()
        .map(|value| value.parse::<IpAddr>())
        .transpose()
        .map_err(|_| "Invalid PRIVAXY_IP_ADDRESS".to_string())
}

fn validate_proxy_address(network: &NetworkConfig) -> Result<(), String> {
    if network.proxy_port == 0
        || (std::env::var_os("PRIVAXY_IP_ADDRESS").is_none()
            && network.bind_addr.parse::<IpAddr>().is_err())
    {
        return Err("Invalid proxy bind address or port".into());
    }
    Ok(())
}

pub(crate) fn bind_ip(network: &NetworkConfig) -> IpAddr {
    match std::env::var("PRIVAXY_IP_ADDRESS") {
        Ok(ip) => ip.parse().expect("invalid PRIVAXY_IP_ADDRESS"),
        Err(_) => network.parsed_ip_address(),
    }
}

/// A port conflict must not spin the restart loop or delay a change of port.
pub(crate) async fn bind_listener(
    service: &str,
    address: SocketAddr,
    reload: impl std::future::Future<Output = ()>,
) -> Option<TcpListener> {
    tokio::pin!(reload);
    loop {
        match TcpListener::bind(address).await {
            Ok(listener) => return Some(listener),
            Err(error) => {
                log::error!(
                    "Unable to bind {service} to {address}: {error}. Retrying in 5 seconds"
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    _ = &mut reload => return None,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reload_interrupts_a_busy_port_retry() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = occupied.local_addr().unwrap();
        let reload = tokio::sync::Notify::new();
        let binding = bind_listener("test", address, reload.notified());
        tokio::pin!(binding);
        assert!(futures::poll!(&mut binding).is_pending());
        reload.notify_waiters();
        assert!(matches!(
            futures::poll!(binding),
            std::task::Poll::Ready(None)
        ));
    }
}
