//! Handle direct PAC downloads only on the outer proxy connection. Requests
//! forwarded inside CONNECT never pass through this module.
use super::{empty_body, full_body, ProxyBody};
use crate::{
    configuration::PacServeMode,
    management::pac::{PacStore, Snapshot},
};
use http::{header, uri::Authority, Method, Request, Response, StatusCode, Version};
use std::net::{IpAddr, SocketAddr};

fn reject(status: StatusCode) -> Response<ProxyBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    response
}

fn literal(host: &str) -> Option<IpAddr> {
    if let Some(v6) = host.strip_prefix('[') {
        v6.strip_suffix(']')?.parse().ok().map(IpAddr::V6)
    } else {
        host.parse().ok().map(IpAddr::V4)
    }
}

fn local_host(host: &str, local: SocketAddr, aliases: &[String]) -> bool {
    literal(host).is_some_and(|ip| ip.to_canonical() == local.ip().to_canonical())
        || aliases.iter().any(|alias| alias.eq_ignore_ascii_case(host))
}

fn hosting(state: &Snapshot, bound: SocketAddr) -> bool {
    state.status.active_listener == Some(PacServeMode::Proxy) && state.address == bound
}

/// None continues normal forward proxy processing. Origin-form requests are
/// always consumed here, even with hosting disabled or a forged Host.
pub(super) fn direct<B>(
    request: &Request<B>,
    store: &PacStore,
    bound: SocketAddr,
    local: Option<SocketAddr>,
    peer: IpAddr,
) -> Option<Response<ProxyBody>> {
    if let Some(authority) = request.uri().authority() {
        // Reject obvious self-destinations before forwarding or upgrading.
        // Upstream connectors also check the final resolved socket address.
        let default_port = if request.method() == Method::CONNECT {
            443
        } else {
            80
        };
        if authority.port_u16().unwrap_or(default_port) == bound.port() {
            let host = authority.host();
            let state = store.get();
            // Dormant aliases can resolve to a distinct origin on this port.
            // Literal self-addresses and the connected peer are always checked.
            let aliases = if hosting(&state, bound) {
                state.aliases.as_slice()
            } else {
                &[]
            };
            if local.is_some_and(|addr| local_host(host, addr, aliases)) {
                return Some(reject(StatusCode::BAD_REQUEST));
            }
        }
        return None;
    }

    if request.method() == Method::CONNECT {
        return None;
    }

    if request.version() != Version::HTTP_11
        || request.method() != Method::GET
        || request.uri().scheme().is_some()
        || !matches!(
            request.uri().path_and_query().map(|p| p.as_str()),
            Some("/proxy.pac" | "/wpad.dat")
        )
    {
        return Some(reject(StatusCode::NOT_FOUND));
    }
    let headers = request.headers();
    if headers.contains_key(header::TRANSFER_ENCODING)
        || headers.contains_key(header::UPGRADE)
        || headers.contains_key(header::EXPECT)
        || headers
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .any(|value| value != "0")
    {
        return Some(reject(StatusCode::BAD_REQUEST));
    }
    let Some(local) = local else {
        return Some(reject(StatusCode::BAD_REQUEST));
    };
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(authority) = hosts
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|host| host.parse::<Authority>().ok())
    else {
        return Some(reject(StatusCode::BAD_REQUEST));
    };
    let state = store.get();
    let port = authority.port_u16();
    if hosts.next().is_some()
        || authority.as_str().contains('@')
        || (port != Some(local.port())
            && !(local.port() == 80 && authority.as_str() == authority.host()))
        || !local_host(authority.host(), local, &state.aliases)
    {
        return Some(reject(StatusCode::BAD_REQUEST));
    }
    if !hosting(&state, bound) {
        return Some(reject(StatusCode::NOT_FOUND));
    }
    let peer = peer.to_canonical();
    let allowed = if state.clients.is_empty() {
        bound.ip().is_loopback() && peer.is_loopback()
    } else {
        state.clients.iter().any(|net| net.contains(&peer))
    };
    if !allowed {
        return Some(reject(StatusCode::FORBIDDEN));
    }
    let Some(script) = state.script.clone() else {
        return Some(reject(StatusCode::NOT_FOUND));
    };
    Some(
        Response::builder()
            .header(header::CONTENT_TYPE, "application/x-ns-proxy-autoconfig")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(full_body(script))
            .expect("static PAC headers"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_port_names_and_other_families_reach_the_peer_check() {
        let mut cfg = toml::from_str(
            r#"
            exclusions = []
            custom_filters = []
            filters = []
            [ca]
            [network]
            bind_addr = "127.0.0.2"
            proxy_port = 8100
            web_port = 8200
            tls = false
            pac_host_aliases = ["localhost"]
        "#,
        )
        .unwrap();
        let store = PacStore::new(&cfg, false, None);
        let local = "127.0.0.2:8100".parse::<SocketAddr>().unwrap();
        for (bound, host) in [
            (local, "localhost"),
            ("0.0.0.0:8100".parse().unwrap(), "[::1]"),
        ] {
            let get = Request::get(format!("http://{host}:8100/wpad.dat"))
                .body(())
                .unwrap();
            let connect = Request::connect(format!("{host}:8100")).body(()).unwrap();
            for request in [get, connect] {
                assert!(direct(&request, &store, bound, Some(local), local.ip()).is_none());
            }
        }
        cfg.network.pac_enabled = true;
        store.refresh(&cfg);
        let connect = Request::connect("localhost:8100").body(()).unwrap();
        // A web-hosted PAC also leaves proxy-only aliases dormant.
        assert!(direct(&connect, &store, local, Some(local), local.ip()).is_none());
        cfg.network.pac_serve_mode = PacServeMode::Proxy;
        store.refresh(&cfg);
        let response = direct(&connect, &store, local, Some(local), local.ip()).unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
