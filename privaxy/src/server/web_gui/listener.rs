//! Web UI and HTTP API listener, including optional TLS termination.
use crate::cert::{CertCache, PreparedWeb};
use crate::runtime::{bind_ip, bind_listener, Runtime, WebEndpoint};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use std::{net::SocketAddr, sync::Arc};

pub(crate) async fn run(runtime: Arc<Runtime>) {
    loop {
        log::info!("Starting Privaxy frontend");
        let mut changes = runtime.reload.subscribe();
        let reload = async {
            let _ = changes.changed().await;
        };
        let frontend = super::get_frontend(crate::PrivaxyHandle::new(runtime.clone()));
        let Some((addr, tls)) = configure(&runtime).await else {
            reload.await;
            continue;
        };
        // Drain this generation before attempting to bind the same port.
        serve_frontend(frontend, addr, tls, &runtime.web_endpoint, reload).await;
        log::info!("Stopping Privaxy frontend");
    }
}

async fn configure(runtime: &Runtime) -> Option<(SocketAddr, Option<CertCache>)> {
    // A listener restart must not publish stale credentials after a PUT.
    let _guard = runtime.server.configuration_save_lock.lock().await;
    let config = runtime.configuration_locked().await;
    let network = &config.network;
    let addr = SocketAddr::new(bind_ip(network), network.web_port);
    let certificates = &runtime.certificates;
    if !network.tls {
        certificates.set_web(None);
        return Some((addr, None));
    }
    let result = async {
        let tls = PreparedWeb::prepare(network.into(), &certificates.ca(), None).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(tls.publish().await?)
    }
    .await;
    match result {
        Ok(web) => certificates.set_web(Some(web)),
        Err(error) => {
            log::error!("Cannot configure web TLS: {error}");
            // Never downgrade to plaintext or reuse credentials on a new address.
            certificates.web(addr)?;
            log::warn!("Keeping the previous web TLS configuration");
        }
    }
    Some((addr, Some(certificates.clone())))
}

/// Serve the warp frontend filter, optionally over TLS. warp 0.4 dropped both
/// its built-in `.tls()` support and the high-level graceful-shutdown server,
/// so we accept connections ourselves, optionally terminate TLS with
/// `tokio-rustls`, and drive each connection with hyper-util's auto builder
/// (HTTP/1+2, with upgrade support so the WebSocket-based live feeds keep
/// working).
///
/// Returns only once `shutdown` has fired, in-flight connections have drained
/// and the listener has been dropped: the restart loop in `run`
/// depends on that ordering to re-bind the same port without racing this
/// generation for it.
async fn serve_frontend<F, S>(
    frontend: F,
    addr: SocketAddr,
    certificates: Option<CertCache>,
    endpoint: &std::sync::RwLock<Option<WebEndpoint>>,
    shutdown: S,
) where
    F: warp::Filter + Clone + Send + Sync + 'static,
    F::Extract: warp::reply::Reply,
    S: std::future::Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);

    let Some(listener) = bind_listener("web GUI", addr, &mut shutdown).await else {
        return;
    };
    *endpoint.write().unwrap() = Some(WebEndpoint {
        address: addr,
        tls: certificates.is_some(),
    });
    let scheme = if certificates.is_some() {
        "https"
    } else {
        "http"
    };
    log::info!("Web server available at {scheme}://{addr}/");
    log::info!("API server available at {scheme}://{addr}/api");

    let warp_service = warp::service(frontend);
    let graceful = GracefulShutdown::new();

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        log::warn!("Failed to accept web GUI connection: {}", err);
                        continue;
                    }
                };
                let tls_acceptor = match &certificates {
                    Some(active) => match active.web(addr) {
                        Some(tls) => Some(tls),
                        None => continue,
                    },
                    None => None,
                };
                let hyper_service =
                    hyper_util::service::TowerToHyperService::new(warp_service.clone());
                let watcher = graceful.watcher();
                tokio::spawn(async move {
                    let builder = auto::Builder::new(TokioExecutor::new());
                    match tls_acceptor {
                        Some(tls_acceptor) => {
                            let tls_stream = match tls_acceptor.accept(stream).await {
                                Ok(tls_stream) => tls_stream,
                                Err(err) => {
                                    log::debug!("Web GUI TLS handshake failed: {}", err);
                                    return;
                                }
                            };
                            let connection = builder.serve_connection_with_upgrades(
                                TokioIo::new(tls_stream),
                                hyper_service,
                            );
                            let _ = watcher.watch(connection.into_owned()).await;
                        }
                        None => {
                            let connection = builder.serve_connection_with_upgrades(
                                TokioIo::new(stream),
                                hyper_service,
                            );
                            let _ = watcher.watch(connection.into_owned()).await;
                        }
                    }
                });
            }
            _ = &mut shutdown => {
                break;
            }
        }
    }

    *endpoint.write().unwrap() = None;
    graceful.shutdown().await;
}
