//! TCP listener for proxied requests. Each generation drains before rebinding.
use super::{upstream::UpstreamClients, userscripts::UserScriptContext};
use crate::{
    configuration::Configuration,
    gui_url::WebGuiUrl,
    runtime::{bind_listener, Runtime},
};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use std::{net::SocketAddr, time::Duration};

pub(crate) async fn serve(
    runtime: &Runtime,
    config: &Configuration,
    initial: bool,
    proxy_server_addr: SocketAddr,
    web_gui_url: Option<WebGuiUrl>,
    reload: impl std::future::Future<Output = ()>,
) -> Result<(), String> {
    let server = &runtime.server;
    let clients = UpstreamClients::new(runtime.client.clone(), runtime.proxy_address.clone())
        .map_err(|error| format!("Failed to load native root certificates: {error}"))?;
    let scriptlet_debug_logging = config.debug.scriptlet_console_logging;
    // The key used to issue and verify userscript capabilities stays the
    // same for every request in this listener generation.
    let user_scripts = UserScriptContext {
        store: server.user_script_store.clone(),
        gm_storage: server.gm_storage.clone(),
        endpoint_signing_key: config.auth.session_signing_key.clone(),
        allow_private_network_requests: runtime.private_network_access.clone(),
    };

    // hyper 1.0 removed the high-level `Server`; we accept connections by hand
    // and drive each one with hyper-util's auto (HTTP/1+2) builder. The old
    // `Server::tcp_keepalive`/`http1_*` knobs are reproduced below.
    tokio::pin!(reload);
    let listener = if initial && runtime.headless {
        tokio::net::TcpListener::bind(proxy_server_addr)
            .await
            .map_err(|error| {
                format!("Unable to start headless proxy on {proxy_server_addr}: {error}")
            })?
    } else {
        let Some(listener) = bind_listener("proxy", proxy_server_addr, &mut reload).await else {
            return Ok(());
        };
        listener
    };
    let v6_only = proxy_server_addr.is_ipv6()
        && socket2::SockRef::from(&listener)
            .only_v6()
            .map_err(|err| format!("Cannot determine proxy socket address families: {err}"))?;
    runtime.proxy_address.set(proxy_server_addr, v6_only);
    log::info!("Proxy available at http://{}", proxy_server_addr);

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .preserve_header_case(true)
        .title_case_headers(true);
    let graceful = GracefulShutdown::new();

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        log::warn!("Failed to accept proxy connection: {}", err);
                        continue;
                    }
                };

                // Flush small TLS records and streamed response chunks promptly;
                // Nagle plus delayed ACKs otherwise introduces avoidable stalls.
                let _ = stream.set_nodelay(true);
                // Reproduce the old `Server::tcp_keepalive(600s)`: enable
                // OS-level keepalive on each accepted socket.
                let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(
                    &socket2::TcpKeepalive::new().with_time(Duration::from_secs(600)),
                );

                let client_ip_address = peer_addr.ip();
                let clients = clients.clone();
                let cert_cache = runtime.certificates.clone();
                let blocker_requester = runtime.blocker.clone();
                let broadcast_tx = server.requests_broadcast_sender.clone();
                let statistics = server.statistics.clone();
                let local_exclusion_store = server.local_exclusion_store.clone();
                let tls_failure_store = server.tls_failure_store.clone();
                let user_scripts = user_scripts.clone();
                let doh_config = config.network.doh.clone();
                // The address the client dialed to reach the proxy is the best
                // guess for a GUI host when none is configured; it must be read
                // before the stream is consumed by the connection below.
                let local_addr = stream.local_addr().ok();
                let gui_base_url = web_gui_url.as_ref().and_then(|gui| {
                    gui.base_url(local_addr.map(|addr| addr.ip()))
                });
                let pac = runtime.pac.clone();

                let service = service_fn(move |req| {
                    if let Some(response) = super::pac::direct(&req, &pac, proxy_server_addr, local_addr, client_ip_address) {
                        return futures::future::Either::Left(std::future::ready(Ok(response)));
                    }
                    futures::future::Either::Right(super::serve_mitm_session(
                        blocker_requester.clone(),
                        clients.clone(),
                        req,
                        cert_cache.clone(),
                        broadcast_tx.clone(),
                        statistics.clone(),
                        client_ip_address,
                        local_exclusion_store.clone(),
                        doh_config.clone(),
                        scriptlet_debug_logging,
                        tls_failure_store.clone(),
                        gui_base_url.clone(),
                        user_scripts.clone(),
                    ))
                });

                let connection = builder
                    .serve_connection_with_upgrades(TokioIo::new(stream), service);
                let watched = graceful.watch(connection.into_owned());
                tokio::spawn(async move {
                    let _ = watched.await;
                });
            }
            _ = &mut reload => {
                log::info!("Stopping Privaxy proxy");
                break;
            }
        }
    }

    runtime.proxy_address.clear();
    drop(listener);
    graceful.shutdown().await;
    Ok(())
}
