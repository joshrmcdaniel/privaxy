//! Compose the standard services and own the process signal handlers.
use crate::cert::CertCache;
use crate::configuration::Configuration;
use crate::gui_url::WebGuiUrl;
use crate::runtime::{bind_ip, initialize, Runtime, Startup};
use crate::{proxy, web_gui, PrivaxyServer};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::signal::unix::{signal, SignalKind};
use tokio::task::JoinSet;

/// Run the standard server until shutdown or a fatal service failure.
pub async fn run() -> Result<(), String> {
    supervise(initialize().await?).await
}

/// Start the services in the background for callers using the original API.
/// As before, the signal handler owns process termination in this mode.
pub async fn start_privaxy() -> PrivaxyServer {
    let startup = initialize().await.unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(1);
    });
    let server = startup.runtime.server.clone();
    tokio::spawn(async move {
        if let Err(error) = supervise(startup).await {
            log::error!("{error}");
            std::process::exit(1);
        }
        std::process::exit(0);
    });
    server
}

async fn supervise(startup: Startup) -> Result<(), String> {
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let runtime = startup.runtime.clone();
    let mut listeners = JoinSet::new();
    listeners.spawn(web_gui::listener::run(runtime.clone()));
    listeners.spawn(run_proxy(startup));

    let result = loop {
        tokio::select! {
            _ = hup.recv() => {
                log::info!("Received SIGHUP, reloading Privaxy");
                runtime.reload.notify_waiters();
                // File edits need the same filter rebuild as UI saves, but
                // neither listener should have to wait for it.
                tokio::spawn(reload_filters(runtime.clone()));
            }
            _ = term.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            stopped = listeners.join_next() => {
                break Err(format!("A listener stopped unexpectedly: {stopped:?}"));
            }
        }
    };

    log::info!("Shutting down; flushing persistent statistics...");
    listeners.shutdown().await;
    if let Some(history) = &runtime.server.statistics.history {
        match tokio::time::timeout(Duration::from_secs(8), history.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => log::error!("Could not flush statistics: {error}"),
            Err(_) => log::error!("Timed out flushing statistics"),
        }
    }
    result
}

async fn reload_filters(runtime: Arc<Runtime>) {
    let server = &runtime.server;
    let _guard = server.configuration_save_lock.lock().await;
    match Configuration::read_from_home().await {
        Ok(config) => {
            if server
                .configuration_updater_sender
                .send(config)
                .await
                .is_err()
            {
                log::error!("Filter updater unavailable on SIGHUP");
            }
        }
        Err(error) => log::error!("Keeping previous filters on SIGHUP: {error}"),
    }
}

async fn run_proxy(startup: Startup) {
    let Startup {
        runtime,
        mut ca_certificate,
        ca_private_key,
        initial_filters_ready,
    } = startup;
    log::info!("Waiting for initial filter loading before starting the proxy");
    if initial_filters_ready.await.is_err() {
        log::error!("Initial filter loading failed; the proxy has not started");
        return;
    }
    let mut cert_cache = CertCache::new(ca_certificate.clone(), ca_private_key);
    let mut reload = runtime.reload.notified();
    let mut config = runtime.configuration().await;
    loop {
        let ip = bind_ip(&config.network);
        let address = SocketAddr::new(ip, config.network.proxy_port);
        let gui = WebGuiUrl::from_network_config(&config.network, ip);
        proxy::listener::serve(&runtime, &config, &cert_cache, address, Some(gui), reload).await;

        // Register before reading so another change during a slow reload
        // will wake the next listener generation, too.
        reload = runtime.reload.notified();
        let Some(updated) = runtime.reload_proxy_settings().await else {
            continue;
        };
        config = updated;
        // A broken CA edit must not discard a working certificate cache.
        match (
            config.ca.get_ca_certificate().await,
            config.ca.get_ca_private_key().await,
        ) {
            (Ok(cert), Ok(key)) => match ca_certificate.public_key() {
                Ok(current) if key.public_eq(&current) => {}
                _ => {
                    ca_certificate = cert.clone();
                    cert_cache = CertCache::new(cert, key);
                }
            },
            _ => log::error!(
                "Keeping the previous CA: the configured certificate or key could not be read"
            ),
        }
    }
}
