//! Web UI and HTTP API listener, including optional TLS termination.
use crate::runtime::{bind_ip, bind_listener, Runtime};
use crate::tls;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use std::{net::SocketAddr, sync::Arc};
use tokio_rustls::TlsAcceptor;

pub(crate) async fn run(runtime: Arc<Runtime>) {
    let server = &runtime.server;
    let mut previous_tls = None;
    loop {
        log::info!("Starting Privaxy frontend");
        let reload = runtime.reload.notified();
        let frontend = super::get_frontend(
            server.requests_broadcast_sender.clone(),
            server.statistics.clone(),
            &runtime.blocker,
            &server.configuration_updater_sender,
            &server.configuration_save_lock,
            &server.local_exclusion_store,
            &server.tls_failure_store,
            &server.filter_failure_store,
            &server.user_script_store,
            &server.gm_storage,
            &runtime.private_network_access,
            runtime.reload.clone(),
            runtime.log_handle.clone(),
        );
        let config = runtime.configuration().await;
        let addr = SocketAddr::new(bind_ip(&config.network), config.network.web_port);
        let tls = if config.network.tls {
            match tls_config(&config).await {
                Ok(tls) => Some(tls),
                Err(error) => {
                    log::error!("Cannot configure web TLS: {error}");
                    // Never downgrade to plaintext or reuse a key on a new address.
                    match previous_tls.take() {
                        Some((bound, tls)) if bound == addr => {
                            log::warn!("Keeping the previous web TLS configuration");
                            Some(tls)
                        }
                        _ => {
                            reload.await;
                            continue;
                        }
                    }
                }
            }
        } else {
            None
        };
        previous_tls = tls.clone().map(|tls| (addr, tls));
        // Drain this generation before attempting to bind the same port.
        serve_frontend(frontend, addr, tls, reload).await;
        log::info!("Stopping Privaxy frontend");
    }
}

async fn tls_config(
    config: &crate::configuration::Configuration,
) -> Result<TlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let ca_cert = config.ca.get_ca_certificate().await?;
    let ca_key = config.ca.get_ca_private_key().await?;
    let cert = config
        .network
        .read_or_create_tls_cert(ca_cert, ca_key)
        .await?;
    let key = config.network.get_tls_key().await?;
    let certs = vec![CertificateDer::from(cert.to_der()?)];
    let key = PrivateKeyDer::try_from(key.private_key_to_der()?)?;
    let tls = tls::server_builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(tls)))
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
    tls_acceptor: Option<TlsAcceptor>,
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
    let scheme = if tls_acceptor.is_some() {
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
                let tls_acceptor = tls_acceptor.clone();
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

    graceful.shutdown().await;
}
