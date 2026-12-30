//! Keep the HTTP/TLS identity separate from an IP CONNECT's TCP destination.
use super::{address::ProxyAddress, ProxyBody, MAX_HTTP2_HEADER_LIST_SIZE};
use http::{uri::Authority, Uri};
use hyper_rustls::{ConfigBuilderExt, HttpsConnector};
use hyper_util::{
    client::legacy::{
        connect::{Connection, HttpConnector, HttpInfo},
        Client,
    },
    rt::TokioExecutor,
};
use std::{
    io,
    net::SocketAddr,
    task::{Context, Poll},
    time::Duration,
};
use tower::{BoxError, Service, ServiceBuilder};

impl ProxyAddress {
    // Reqwest exposes its connected TCP peer through Hyper's Connection
    // metadata, including for the rustls transport.
    fn check_http<T: Connection>(&self, result: Result<T, BoxError>) -> Result<T, BoxError> {
        let connection = result?;
        let mut extras = http::Extensions::new();
        connection.connected().get_extras(&mut extras);
        let info = extras
            .get::<HttpInfo>()
            .ok_or_else(|| io::Error::other("Missing upstream TCP peer"))?;
        self.check(info.remote_addr())?;
        Ok(connection)
    }
}

/// HTTP/1 client for protocol upgrades and unchanged, unfiltered responses.
pub(crate) type UpgradeClient = Client<HttpsConnector<DestinationConnector>, ProxyBody>;

/// Shared defaults for ordinary requests and clients scoped to an IP CONNECT.
/// Keep redirects disabled: each request must go through proxy policy checks.
pub(crate) fn http_client_builder(proxy: ProxyAddress) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connector_layer(ServiceBuilder::new().map_result(move |result| proxy.check_http(result)))
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .gzip(true)
        .brotli(true)
        .deflate(true)
        // Bound unreachable peers and retire stale idle connections quickly.
        .connect_timeout(Duration::from_secs(10))
        .pool_idle_timeout(Duration::from_secs(30))
        // Permit long polls/SSE while bounding a stalled response read.
        .read_timeout(Duration::from_secs(300))
        // Avoid a slow response stalling other streams on an HTTP/2 connection.
        .http2_adaptive_window(true)
        // Large CSP and Set-Cookie responses can exceed hyper's 16 KiB
        // default, which h2 reports as a generic stream PROTOCOL_ERROR. Allow
        // 64 KiB of decoded headers (including per-field overhead) while
        // retaining a finite limit for both shared and IP-pinned clients.
        .http2_max_header_list_size(MAX_HTTP2_HEADER_LIST_SIZE)
}

// Only decode a proxied representation after checking its status, ranges
// and complete encoding list. The shared client for subscriptions, GM and
// DoH still uses reqwest's automatic decoding.
fn proxy_client_builder(proxy: ProxyAddress) -> reqwest::ClientBuilder {
    http_client_builder(proxy)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
}

#[derive(Clone)]
pub(crate) struct UpstreamClients {
    pub(super) proxy: ProxyAddress,
    // Global clients remain available for policy-directed DoH redirects and
    // GM requests, whose destination checks must not inherit a CONNECT pin.
    pub http: reqwest::Client,
    pub upgrade: UpgradeClient,
    proxy_http: reqwest::Client,
    pinned: Option<(reqwest::Client, UpgradeClient)>,
    upgrade_tls: rustls::ClientConfig,
    #[cfg(test)]
    test_roots: Option<Vec<reqwest::Certificate>>,
}

impl UpstreamClients {
    pub fn new(http: reqwest::Client, proxy: ProxyAddress) -> std::io::Result<Self> {
        let tls = crate::tls::client_builder()
            .with_native_roots()?
            .with_no_client_auth();
        let proxy_http = proxy_client_builder(proxy.clone())
            .build()
            .map_err(std::io::Error::other)?;
        Ok(Self::from_config(http, proxy_http, tls, proxy))
    }

    fn from_config(
        http: reqwest::Client,
        proxy_http: reqwest::Client,
        upgrade_tls: rustls::ClientConfig,
        proxy: ProxyAddress,
    ) -> Self {
        Self {
            http,
            proxy_http,
            upgrade: upgrade_client(&upgrade_tls, None, proxy.clone()),
            proxy,
            pinned: None,
            upgrade_tls,
            #[cfg(test)]
            test_roots: None,
        }
    }

    /// A separate pool per CONNECT prevents one IP (or hostname) from reusing
    /// another tunnel's connection. The URL remains the TLS identity, so both
    /// clients send its SNI and verify its certificate using their usual roots.
    pub fn for_destination(
        &self,
        identity: &Authority,
        destination: SocketAddr,
    ) -> Result<Self, reqwest::Error> {
        // The URI carries the original port. A zero resolver port lets the
        // HTTP client use that URI port, including explicit default ports.
        let builder = proxy_client_builder(self.proxy.clone())
            .resolve(identity.host(), SocketAddr::new(destination.ip(), 0));
        #[cfg(test)]
        let builder = match &self.test_roots {
            Some(roots) => builder.tls_certs_only(roots.clone()),
            None => builder,
        };
        Ok(Self {
            pinned: Some((
                builder.build()?,
                upgrade_client(
                    &self.upgrade_tls,
                    Some((identity.clone(), destination)),
                    self.proxy.clone(),
                ),
            )),
            ..self.clone()
        })
    }

    pub fn proxy_clients(&self) -> (reqwest::Client, UpgradeClient) {
        self.pinned
            .clone()
            .unwrap_or_else(|| (self.proxy_http.clone(), self.upgrade.clone()))
    }

    #[cfg(test)]
    pub(super) fn with_test_roots(roots: &[rustls::pki_types::CertificateDer<'_>]) -> Self {
        let mut store = rustls::RootCertStore::empty();
        for root in roots {
            store.add(root.clone().into_owned()).unwrap();
        }
        let tls = crate::tls::client_builder()
            .with_root_certificates(store)
            .with_no_client_auth();
        let roots: Vec<_> = roots
            .iter()
            .map(|root| reqwest::Certificate::from_der(root).unwrap())
            .collect();
        let proxy = ProxyAddress::default();
        let http = http_client_builder(proxy.clone())
            .tls_certs_only(roots.clone())
            .build()
            .unwrap();
        let proxy_http = proxy_client_builder(proxy.clone())
            .tls_certs_only(roots.clone())
            .build()
            .unwrap();
        let mut clients = Self::from_config(http, proxy_http, tls, proxy);
        clients.test_roots = Some(roots);
        clients
    }
}

fn upgrade_client(
    tls: &rustls::ClientConfig,
    destination: Option<(Authority, SocketAddr)>,
    proxy: ProxyAddress,
) -> UpgradeClient {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(Duration::from_secs(10)));
    http.set_keepalive(Some(Duration::from_secs(60)));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls.clone())
        .https_or_http()
        .enable_http1()
        .wrap_connector(DestinationConnector {
            http,
            destination,
            proxy,
        });
    // Upgraded connections are consumed by their tunnels; do not pool them.
    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .build(https)
}

/// hyper-rustls chooses SNI/verification from the original URI before calling
/// this connector. Only TCP dialing sees the CONNECT IP. Other destinations
/// (e.g. a configured DoH redirect) keep their normal routing and verification.
#[derive(Clone)]
pub(crate) struct DestinationConnector {
    http: HttpConnector,
    destination: Option<(Authority, SocketAddr)>,
    proxy: ProxyAddress,
}

impl Service<Uri> for DestinationConnector {
    type Response = <HttpConnector as Service<Uri>>::Response;
    type Error = BoxError;
    type Future = futures::future::BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, mut uri: Uri) -> Self::Future {
        if let Some((identity, destination)) = &self.destination {
            if uri.authority() == Some(identity) {
                let mut parts = uri.into_parts();
                parts.authority = Some(destination.to_string().parse().expect("socket authority"));
                uri = Uri::from_parts(parts).expect("valid destination URI");
            }
        }
        let connect = self.http.call(uri);
        let proxy = self.proxy.clone();
        Box::pin(async move {
            let stream = connect.await?;
            proxy.check(stream.inner().peer_addr()?)?;
            Ok(stream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    #[tokio::test]
    async fn check_the_resolved_peer_before_sending_http_or_upgrade_bytes() {
        crate::install_tls_provider();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let clients = UpstreamClients::with_test_roots(&[]);
        let name: Authority = format!("origin.test:{}", address.port()).parse().unwrap();
        let url = format!("http://{name}/resource");
        let (http, upgrade) = clients
            .for_destination(&name, address)
            .unwrap()
            .proxy_clients();
        // The same port on a separate host remains a valid origin.
        clients.proxy.set(
            SocketAddr::new("127.0.0.2".parse().unwrap(), address.port()),
            false,
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            assert!(stream.read(&mut [0; 1024]).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            drop(stream);
            for _ in 0..2 {
                let (mut stream, _) = origin.accept().await.unwrap();
                assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
            }
        });
        timeout(Duration::from_secs(5), async {
            assert_eq!(http.get(&url).send().await.unwrap().status(), 204);
            // Existing clients see the new listener after a rebind. Both
            // connectors must refuse it even when the URL contains a DNS name.
            clients.proxy.set(address, false);
            assert!(http.get(&url).send().await.is_err());
            let req = http::Request::get(&url)
                .body(crate::proxy::empty_body())
                .unwrap();
            assert!(upgrade.request(req).await.is_err());
            server.await.unwrap();
        })
        .await
        .unwrap();
    }
}
