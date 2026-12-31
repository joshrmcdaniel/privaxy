//! Authority restrictions on hostname-anchored query modifiers. Keep their
//! canonical spelling in the hostname field so the port and wildcard also
//! participate in filter identity, badfilter cancellation and snapshots.
use crate::filters::network::{
    NetworkFilterError, NetworkFilterMask, NetworkFilterMaskHelper, decode_hostname,
};
use crate::request::Request;
use crate::utils::bracketed_ipv6;
use std::borrow::Cow;

use NetworkFilterError::UnsupportedRemoveparamScope as Invalid;

pub(in crate::filters) fn is_special(host: &str) -> bool {
    host.starts_with("*.") || host.contains([':', '[', ']'])
}

fn port(value: &str) -> Option<u16> {
    if !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|&port| port != 0)
}

struct Authority<'a> {
    host: &'a str,
    subdomains_only: bool,
    port: Option<u16>,
}

impl<'a> Authority<'a> {
    fn parse(input: &'a str) -> Result<Self, NetworkFilterError> {
        let subdomains_only = input.starts_with("*.");
        let name = input.strip_prefix("*.").unwrap_or(input);
        let end = if name.starts_with('[') {
            name.find(']').ok_or(Invalid)? + 1
        } else {
            name.find(':').unwrap_or(name.len())
        };
        let (host, rest) = name.split_at(end);
        let port = if rest.is_empty() {
            None
        } else {
            Some(port(rest.strip_prefix(':').ok_or(Invalid)?).ok_or(Invalid)?)
        };
        Ok(Self {
            host,
            subdomains_only,
            port,
        })
    }

    fn matches_host(&self, name: &str) -> bool {
        if self.host.starts_with('[') {
            return bracketed_ipv6(self.host).is_some_and(|ip| bracketed_ipv6(name) == Some(ip));
        }
        let name = name.strip_suffix('.').unwrap_or(name);
        if name == self.host {
            return !self.subdomains_only;
        }
        name.strip_suffix(self.host)
            .and_then(|prefix| prefix.strip_suffix('.'))
            .is_some_and(|labels| !labels.is_empty() && !labels.ends_with('.'))
    }
}

pub(in crate::filters) fn valid_dns_labels(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

/// An explicit port may be absent from the URL (default ports), and the
/// same IPv6 address can have several spellings. Neither yields a safe key.
pub(in crate::filters) fn index_host(host: &str) -> &str {
    if host.starts_with('[') {
        return "";
    }
    let name = host.strip_prefix("*.").unwrap_or(host);
    name.split_once(':').map_or(name, |(host, _)| host)
}

pub(in crate::filters) fn normalize(
    mask: NetworkFilterMask,
    input: &str,
) -> Result<Cow<'_, str>, NetworkFilterError> {
    let special = is_special(input);
    let authority = Authority::parse(input)?;
    let mut name = if authority.host.starts_with('[') {
        if authority.subdomains_only {
            return Err(Invalid);
        }
        Cow::Owned(format!(
            "[{}]",
            bracketed_ipv6(authority.host).ok_or(Invalid)?
        ))
    } else {
        let mut host = decode_hostname(authority.host.as_bytes())?;
        // A trailing dot before a wildcard (||login.*) belongs to the pattern.
        if host.ends_with('.')
            && !mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX)
            && (special || mask.is_left_anchor() || mask.is_right_anchor())
        {
            host.to_mut().pop();
            if host.ends_with('.') {
                return Err(Invalid);
            }
        }
        if host.bytes().all(|c| c == b'.' || c.is_ascii_whitespace())
            || host.contains(['*', ':', '[', ']'])
            || (special && !valid_dns_labels(&host))
        {
            return Err(Invalid);
        }
        host
    };
    if authority.subdomains_only {
        name.to_mut().insert_str(0, "*.");
    }
    if let Some(port) = authority.port {
        name.to_mut().push(':');
        name.to_mut().push_str(&port.to_string());
    }
    Ok(name)
}

/// Return only the URL tail following a matched authority. An unqualified
/// path still sees a non-default port, as in an ordinary hostname rule.
pub(super) fn matched_tail<'a>(input: &str, request: &'a Request) -> Option<&'a str> {
    let authority = Authority::parse(input).ok()?;
    if !authority.matches_host(&request.hostname) {
        return None;
    }
    let tail = request.after_hostname(false, request.hostname.len())?;
    let default = if request.is_https {
        Some(443)
    } else if request.is_http {
        Some(80)
    } else {
        None
    };
    let (actual, path) = if let Some(rest) = tail.strip_prefix(':') {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        (Some(port(&rest[..end])?), &rest[end..])
    } else {
        (default, tail)
    };
    match authority.port {
        Some(expected) => (actual == Some(expected)).then_some(path),
        None if actual != default => Some(tail),
        None => Some(path),
    }
}
