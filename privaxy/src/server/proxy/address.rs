//! Identify connections back to this daemon after DNS and TCP selection.
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
};

#[derive(Clone, Copy)]
struct Listener {
    address: SocketAddr,
    v6_only: bool,
}

/// Shared across listener generations, including long-lived CONNECT sessions.
/// A connection back to our listener would acquire the proxy's own source
/// address and PAC permissions.
#[derive(Clone, Default)]
pub(crate) struct ProxyAddress(Arc<RwLock<Option<Listener>>>);

impl ProxyAddress {
    pub fn get(&self) -> Option<SocketAddr> {
        self.0.read().unwrap().map(|listener| listener.address)
    }

    pub(super) fn set(&self, address: SocketAddr, v6_only: bool) {
        *self.0.write().unwrap() = Some(Listener { address, v6_only });
    }

    pub(super) fn clear(&self) {
        *self.0.write().unwrap() = None;
    }

    pub(super) fn check(&self, peer: SocketAddr) -> io::Result<()> {
        let Some(listener) = *self.0.read().unwrap() else {
            return Ok(());
        };
        if peer.port() != listener.address.port() {
            return Ok(());
        }
        let ip = peer.ip().to_canonical();
        let listening = listener.address.ip().to_canonical();
        if (listening.is_ipv4() && ip.is_ipv6()) || (listener.v6_only && ip.is_ipv4()) {
            return Ok(());
        }
        if ip == listening || (listening.is_unspecified() && (ip.is_loopback() || assigned(ip)?)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing to forward to the proxy listener",
            ));
        }
        Ok(())
    }
}

/// Only wildcard listeners with matching ports need the current interface list.
/// The OS may permit binding a socket to an address it does not own.
fn assigned(ip: IpAddr) -> io::Result<bool> {
    let mut head = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes head on success. The list and non-null
    // socket addresses are valid until freeifaddrs, and sa_family determines
    // the concrete sockaddr layout. Only copied IP bytes escape this block.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut next = head;
        let mut found = false;
        while !next.is_null() {
            let addr = (*next).ifa_addr;
            next = (*next).ifa_next;
            if addr.is_null() {
                continue;
            }
            let candidate = match i32::from((*addr).sa_family) {
                libc::AF_INET => {
                    let addr = &*addr.cast::<libc::sockaddr_in>();
                    IpAddr::from(addr.sin_addr.s_addr.to_ne_bytes())
                }
                libc::AF_INET6 => {
                    let addr = &*addr.cast::<libc::sockaddr_in6>();
                    IpAddr::from(addr.sin6_addr.s6_addr).to_canonical()
                }
                _ => continue,
            };
            if candidate == ip {
                found = true;
                break;
            }
        }
        libc::freeifaddrs(head);
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_checks_respect_address_families_and_mapped_addresses() {
        let proxy = ProxyAddress::default();
        proxy.set("0.0.0.0:8100".parse().unwrap(), false);
        for peer in ["127.0.0.2:8100", "[::ffff:127.0.0.1]:8100"] {
            assert_eq!(
                proxy.check(peer.parse().unwrap()).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert!(proxy.check("127.0.0.1:8101".parse().unwrap()).is_ok());
        assert!(proxy.check("[::1]:8100".parse().unwrap()).is_ok());
        proxy.set("[::]:8100".parse().unwrap(), true);
        assert!(proxy.check("[::1]:8100".parse().unwrap()).is_err());
        assert!(proxy.check("127.0.0.1:8100".parse().unwrap()).is_ok());
        proxy.set("[::]:8100".parse().unwrap(), false);
        assert!(proxy.check("127.0.0.1:8100".parse().unwrap()).is_err());
        assert!(proxy.check("192.0.2.1:8100".parse().unwrap()).is_ok());
        assert!(assigned("127.0.0.1".parse().unwrap()).unwrap());
    }
}
