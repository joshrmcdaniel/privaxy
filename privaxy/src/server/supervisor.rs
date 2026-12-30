//! Compose the standard services and own the process signal handlers.
use crate::gui_url::WebGuiUrl;
use crate::runtime::{bind_ip, initialize, Runtime, Startup};
use crate::{proxy, PrivaxyServer};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::signal::unix::{signal, SignalKind};
use tokio::task::JoinSet;

/// Run the standard server until shutdown or a fatal service failure.
pub async fn run() -> Result<(), String> {
    supervise(initialize(!cfg!(feature = "web")).await?).await
}

/// Run the proxy and local control service without starting web services.
pub async fn run_headless() -> Result<(), String> {
    supervise(initialize(true).await?).await
}

/// Start the services in the background for callers using the original API.
/// As before, the signal handler owns process termination in this mode.
pub async fn start_privaxy() -> PrivaxyServer {
    let runtime = start_background().await.unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(1);
    });
    runtime.server.clone()
}

/// Start the standard services with a typed in-process management interface.
/// As with start_privaxy, the background supervisor owns process termination.
pub async fn start_with_handle() -> Result<crate::PrivaxyHandle, String> {
    Ok(crate::PrivaxyHandle::new(start_background().await?))
}

async fn start_background() -> Result<Arc<Runtime>, String> {
    let startup = initialize(!cfg!(feature = "web")).await?;
    let runtime = startup.runtime.clone();
    tokio::spawn(async move {
        if let Err(error) = supervise(startup).await {
            log::error!("{error}");
            std::process::exit(1);
        }
        std::process::exit(0);
    });
    Ok(runtime)
}

async fn supervise(mut startup: Startup) -> Result<(), String> {
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let runtime = startup.runtime.clone();
    let mut listeners = JoinSet::new();
    #[cfg(feature = "web")]
    if !runtime.headless {
        let web = runtime.clone();
        listeners.spawn(async move {
            crate::web_gui::listener::run(web).await;
            Err("Web listener stopped unexpectedly".into())
        });
    }
    if let Some(control) = startup.control.take() {
        let handle = crate::PrivaxyHandle::new(runtime.clone());
        listeners.spawn(async move {
            control.run(handle).await;
            Err("Control listener stopped unexpectedly".into())
        });
    }
    listeners.spawn(run_proxy(startup));

    let result = loop {
        tokio::select! {
            _ = hup.recv() => {
                log::info!("Received SIGHUP, reloading Privaxy");
                let handle = crate::PrivaxyHandle::new(runtime.clone());
                tokio::spawn(async move {
                    if let Err(error) = handle.reload().await {
                        log::error!("SIGHUP reload failed: {error}");
                    }
                });
            }
            _ = term.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            stopped = listeners.join_next() => {
                break match stopped {
                    Some(Ok(Err(error))) => Err(error),
                    other => Err(format!("A listener stopped unexpectedly: {other:?}")),
                };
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

async fn run_proxy(startup: Startup) -> Result<(), String> {
    let Startup {
        runtime,
        initial_filters_ready,
        mut proxy_reload,
        ..
    } = startup;
    log::info!("Waiting for initial filter loading before starting the proxy");
    if initial_filters_ready.await.is_err() {
        return Err("Initial filter loading failed. The proxy has not started.".into());
    }
    let mut config = runtime.configuration().await;
    let mut initial = true;
    loop {
        let mut next = None;
        if proxy_reload.has_changed().unwrap_or(false) {
            // A reload arrived during startup, drain or certificate loading.
            proxy_reload.borrow_and_update();
            next = runtime.reload_proxy_settings().await;
        } else {
            let ip = bind_ip(&config.network);
            let address = SocketAddr::new(ip, config.network.proxy_port);
            let gui =
                (!runtime.headless).then(|| WebGuiUrl::from_network_config(&config.network, ip));
            // Keep accepting traffic while preparing settings. A slow script
            // compilation must not strand the proxy between two listeners.
            let prepare = async {
                let _ = proxy_reload.changed().await;
                next = runtime.reload_proxy_settings().await;
            };
            proxy::listener::serve(&runtime, &config, initial, address, gui, prepare).await?;
            initial = false;
        }
        let Some(updated) = next else { continue };
        config = updated;
    }
}
