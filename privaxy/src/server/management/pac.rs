use super::{ManagementError, PrivaxyHandle, Result};
use crate::configuration::{Configuration, NetworkConfig, PacServeMode};
use crate::proxy::exclusions::DEFAULT_EXCLUSION_PATTERNS;
#[cfg(feature = "web")]
use crate::runtime::WebEndpoint;
use bytes::Bytes;
use ipnet::IpNet;
use privaxy_types::settings::PacStatus;
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::LazyLock;
use std::sync::{Arc, RwLock};
use tera::{Context, Tera};

const PAC_TEMPLATE: &str = include_str!("../../resources/proxy.pac.tera");
static TEMPLATES: LazyLock<Tera> = LazyLock::new(pac_template_engine);

#[derive(Clone, Serialize)]
struct PacContext {
    proxy_host: String,
    ips: Vec<String>,
    cidrs: BTreeMap<String, String>,
    fqdns: Vec<String>,
    include_only: bool,
    inclusions: Vec<String>,
    exclusions: Vec<String>,
}

fn pac_template_engine() -> Tera {
    let mut tera = Tera::default();
    // Tera 2 no longer includes JSON encoding among its built-in filters.
    tera.register_filter(
        "json_encode",
        |value: tera::Value, _: tera::Kwargs, _: &tera::State| {
            serde_json::to_string(&value)
                .map(|json| {
                    json.replace('\u{2028}', "\\u2028")
                        .replace('\u{2029}', "\\u2029")
                })
                .map_err(|error| tera::Error::message(error.to_string()))
        },
    );
    tera.add_raw_template("proxy.pac", PAC_TEMPLATE)
        .expect("proxy.pac template failed to parse");
    tera
}

/// The listener, access policy and bytes are published as a single snapshot.
/// No request needs to consult the config file or acquire the save lock.
#[derive(Clone)]
pub(crate) struct PacStore {
    state: Arc<RwLock<Arc<Snapshot>>>,
    headless: bool,
    bind_override: Option<IpAddr>,
}

#[derive(Clone)]
pub(crate) struct Snapshot {
    pub status: PacStatus,
    pub address: SocketAddr,
    #[cfg(feature = "web")]
    web_endpoint: WebEndpoint,
    pub clients: Vec<IpNet>,
    pub aliases: Vec<String>,
    pub script: Option<Bytes>,
    deferred: Option<PacContext>,
}

impl Snapshot {
    fn inactive(network: &NetworkConfig, bind_override: Option<IpAddr>) -> Self {
        let ip = bind_override.unwrap_or_else(|| network.parsed_ip_address());
        Self {
            status: PacStatus {
                enabled: network.pac_enabled,
                configured_mode: network.pac_serve_mode,
                active_listener: None,
                advertised_proxy: None,
                error: None,
            },
            address: SocketAddr::new(ip, network.proxy_port),
            #[cfg(feature = "web")]
            web_endpoint: WebEndpoint {
                address: SocketAddr::new(ip, network.web_port),
                tls: network.tls,
            },
            clients: Vec::new(),
            aliases: Vec::new(),
            script: None,
            deferred: None,
        }
    }
}

impl PacStore {
    pub fn new(config: &Configuration, headless: bool, bind_override: Option<IpAddr>) -> Self {
        let store = Self {
            state: Arc::new(RwLock::new(Arc::new(Snapshot::inactive(
                &config.network,
                bind_override,
            )))),
            headless,
            bind_override,
        };
        store.refresh(config);
        store
    }

    pub fn get(&self) -> Arc<Snapshot> {
        self.state.read().unwrap().clone()
    }

    pub fn publish(&self, snapshot: Snapshot) {
        *self.state.write().unwrap() = Arc::new(snapshot);
    }

    /// A rejected reload must never publish a partial hosting policy.
    pub fn refresh(&self, cfg: &Configuration) {
        match self.prepare(cfg) {
            Ok(next) => self.publish(next),
            Err(error) => {
                log::warn!("PAC configuration rejected: {error}");
                let mut state = self.state.write().unwrap();
                // The proxy still rebinds after a rejected PAC reload. Neither
                // web downloads nor exports can use the retired destination.
                let mut inactive = Snapshot::inactive(&cfg.network, self.bind_override);
                if state.address != inactive.address {
                    inactive.status.error = Some(error.to_string());
                    *state = Arc::new(inactive);
                    return;
                }
                // Report the requested mode separately from the last working
                // listener, advertised address and policy.
                let status = &mut Arc::make_mut(&mut state).status;
                status.enabled = cfg.network.pac_enabled;
                status.configured_mode = cfg.network.pac_serve_mode;
                status.error = Some(error.to_string());
            }
        }
    }

    fn hosting(&self, network: &NetworkConfig) -> bool {
        network.pac_enabled && (network.pac_serve_mode == PacServeMode::Proxy || !self.headless)
    }

    pub fn prepare(&self, cfg: &Configuration) -> Result<Snapshot> {
        match self.prepare_checked(cfg) {
            Err(error) if !self.hosting(&cfg.network) => {
                let mut inactive = Snapshot::inactive(&cfg.network, self.bind_override);
                // A failed switch to web mode in a headless daemon can keep
                // the previous script only on the same proxy endpoint.
                let current = self.get();
                if cfg.network.pac_enabled
                    && current.status.active_listener == Some(PacServeMode::Proxy)
                    && current.address == inactive.address
                {
                    return Err(error);
                }
                inactive.status.error = Some(error.to_string());
                Ok(inactive)
            }
            result => result,
        }
    }

    pub(super) fn prepare_checked(&self, cfg: &Configuration) -> Result<Snapshot> {
        Self::build(cfg, self.bind_override, self.hosting(&cfg.network))
    }

    /// Check the configured mode even if a running headless instance would
    /// leave web hosting inactive. Inspection never publishes a snapshot.
    pub(crate) fn validate(cfg: &Configuration, bind_override: Option<IpAddr>) -> Result<()> {
        Self::build(cfg, bind_override, cfg.network.pac_enabled).map(drop)
    }

    fn build(
        cfg: &Configuration,
        bind_override: Option<IpAddr>,
        hosting: bool,
    ) -> Result<Snapshot> {
        let network = &cfg.network;
        let mut next = Snapshot::inactive(network, bind_override);
        let proxy = network.pac_serve_mode == PacServeMode::Proxy;
        let ip = next.address.ip();
        for value in &network.pac_allowed_clients {
            let net = value
                .parse::<IpNet>()
                .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| invalid("Expected an IP address or CIDR for each PAC client"))?;
            next.clients.push(net);
        }
        if hosting && proxy && next.clients.is_empty() && !ip.is_loopback() {
            return Err(invalid(
                "Set pac_allowed_clients before hosting PAC on a non-loopback proxy",
            ));
        }
        for alias in &network.pac_host_aliases {
            if !dns_name(alias) {
                return Err(invalid(
                    "Expected a DNS name without a port for each PAC alias",
                ));
            }
            next.aliases.push(alias.to_ascii_lowercase());
        }
        let mut context = PacContext::new(cfg)?;
        let target = match network.pac_proxy_host.as_deref() {
            Some(value) => advertised_proxy(value)?,
            None if ip.is_unspecified() && !hosting => {
                next.status.error = Some("Set pac_proxy_host for a wildcard bind address".into());
                return Ok(next);
            }
            None => advertised_proxy(&next.address.to_string())?,
        };
        context.proxy_host = format!("PROXY {target}");
        next.status.advertised_proxy = Some(target);
        if hosting {
            next.script = Some(context.render()?.into());
            next.status.active_listener = Some(network.pac_serve_mode);
        } else {
            next.deferred = Some(context);
        }
        Ok(next)
    }
}

fn invalid(message: &str) -> ManagementError {
    ManagementError::Invalid(message.into())
}

fn dns_name(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    value.len() <= 253
        && value.bytes().any(|b| b.is_ascii_alphabetic())
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A leading dot in the rendered rule means subdomains only. Keep these
/// prefixes out of the validators for proxy destinations and listener aliases.
fn bypass_domain(value: &str) -> Option<String> {
    let value = value.trim();
    let suffix = value.strip_prefix("*.").or_else(|| value.strip_prefix('.'));
    let name = suffix.unwrap_or(value);
    // Validate first so two trailing dots still fail as an empty label.
    if !dns_name(name) {
        return None;
    }
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    Some(if suffix.is_some() {
        format!(".{name}")
    } else {
        name
    })
}

fn advertised_proxy(value: &str) -> Result<String> {
    let error =
        || invalid("Set pac_proxy_host to a concrete hostname or IP address and a nonzero port");
    if let Ok(address) = value.parse::<SocketAddr>() {
        if address.ip().to_canonical().is_unspecified() || address.port() == 0 {
            return Err(error());
        }
        return Ok(address.to_string());
    }
    let (host, port) = value.rsplit_once(':').ok_or_else(error)?;
    if !dns_name(host)
        || !matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(error());
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(error)?;
    Ok(format!("{host}:{port}"))
}

impl PrivaxyHandle {
    pub async fn export_pac(&self) -> Result<String> {
        let state = self.0.pac.get();
        if let Some(script) = &state.script {
            return Ok(String::from_utf8(script.to_vec()).expect("PAC is rendered as UTF-8"));
        }
        state
            .deferred
            .as_ref()
            .ok_or_else(|| invalid(state.status.error.as_deref().unwrap_or("PAC unavailable")))?
            .render()
    }

    pub fn pac_status(&self) -> PacStatus {
        let state = self.0.pac.get();
        let mut status = state.status.clone();
        #[cfg(feature = "web")]
        if status.active_listener == Some(PacServeMode::Web)
            && *self.0.web_endpoint.read().unwrap() != Some(state.web_endpoint)
        {
            status.active_listener = None;
        }
        if status.active_listener == Some(PacServeMode::Proxy)
            && self.0.proxy_address.get() != Some(state.address)
        {
            status.active_listener = None;
        }
        status
    }

    #[cfg(feature = "web")]
    pub(crate) fn hosted_pac(&self) -> Option<Bytes> {
        let state = self.0.pac.get();
        // Retaining a last-good script never authorizes a different web
        // address, port or TLS mode to serve it.
        if state.status.active_listener == Some(PacServeMode::Web)
            && *self.0.web_endpoint.read().unwrap() == Some(state.web_endpoint)
        {
            state.script.clone()
        } else {
            None
        }
    }
}

impl PacContext {
    fn new(cfg: &Configuration) -> Result<Self> {
        let network = &cfg.network;
        let mut cidrs = BTreeMap::new();
        for (subnet, mask) in &network.pac_direct_cidrs {
            let address = subnet
                .parse::<Ipv4Addr>()
                .map_err(|_| invalid("Expected an IPv4 subnet"))?;
            let mask = normalize_netmask(mask)
                .parse::<Ipv4Addr>()
                .map_err(|_| invalid("Expected an IPv4 netmask or prefix from 0 to 32"))?;
            let bits = u32::from(mask);
            if bits.leading_ones() != bits.count_ones() {
                return Err(invalid("PAC netmask bits must be contiguous"));
            }
            cidrs.insert(address.to_string(), mask.to_string());
        }
        let ips = network
            .pac_direct_ips
            .iter()
            .map(|ip| {
                ip.parse::<IpAddr>()
                    .map(|v| v.to_string())
                    .map_err(|_| invalid("Expected a valid PAC bypass IP address"))
            })
            .collect::<Result<Vec<_>>>()?;
        let fqdns = network
            .pac_direct_fqdns
            .iter()
            .enumerate()
            .map(|(index, host)| {
                bypass_domain(host).ok_or_else(|| {
                    ManagementError::Invalid(format!(
                        "Invalid PAC bypass domain at entry {} in pac_direct_fqdns. Use example.com, *.example.com or .example.com.",
                        index + 1
                    ))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut context = Self {
            proxy_host: String::new(),
            ips,
            cidrs,
            fqdns,
            include_only: cfg.include_only,
            inclusions: Vec::new(),
            exclusions: Vec::new(),
        };
        if cfg.include_only {
            context.inclusions = cfg
                .inclusions
                .iter()
                .map(|host| host.to_lowercase())
                .collect();
            context.exclusions = cfg
                .exclusions
                .iter()
                .map(|host| host.to_lowercase())
                .chain(
                    DEFAULT_EXCLUSION_PATTERNS
                        .iter()
                        .map(|host| host.to_string()),
                )
                .collect();
        }
        Ok(context)
    }

    fn render(&self) -> Result<String> {
        let context =
            Context::from_serialize(self).map_err(|err| ManagementError::Apply(err.to_string()))?;
        TEMPLATES
            .render("proxy.pac", &context)
            .map_err(|err| ManagementError::Apply(err.to_string()))
    }
}

/// `isInNet` only understands dotted-decimal masks, but the GUI accepts
/// `subnet/22`-style CIDR input and stores the bare prefix length, so a
/// prefix length is converted here at render time. Anything that is not a
/// prefix length (already-dotted masks in particular) passes through as-is.
fn normalize_netmask(netmask: &str) -> String {
    match netmask.parse::<u8>() {
        Ok(prefix) if prefix <= 32 => {
            let bits = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            std::net::Ipv4Addr::from(bits).to_string()
        }
        _ => netmask.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pac_template_renders_both_modes_with_json_escaped_patterns() {
        let tera = pac_template_engine();
        let ips = vec!["192.0.2.1".to_owned()];
        let cidrs = BTreeMap::from([("192.0.2.0".to_owned(), "255.255.255.0".to_owned())]);
        let fqdns = vec!["direct.example.test".to_owned()];
        for include_only in [false, true] {
            let data = PacContext {
                proxy_host: "PROXY proxy.example.test:8100".into(),
                ips: ips.clone(),
                cidrs: cidrs.clone(),
                fqdns: fqdns.clone(),
                include_only,
                inclusions: vec![
                    "*.example.test".to_owned(),
                    "quotes\"and\\slashes".to_owned(),
                ],
                exclusions: vec!["excluded.example.test".to_owned()],
            };
            let context = Context::from_serialize(&data).unwrap();
            let body = tera.render("proxy.pac", &context).unwrap();
            assert!(body.contains("return \"PROXY proxy.example.test:8100\";"));
            assert!(body.contains("myIp === \"192.0.2.1\""));
            assert!(body.contains("isInNet(host, \"192.0.2.0\", \"255.255.255.0\")"));
            assert!(body.contains("\"direct.example.test\""));
            for (name, patterns) in [
                ("inclusions", data.inclusions),
                ("exclusions", data.exclusions),
            ] {
                let prefix = format!("var {name} = ");
                let encoded = body
                    .lines()
                    .find_map(|line| line.trim().strip_prefix(&prefix)?.strip_suffix(';'));
                if include_only {
                    let decoded: Vec<String> = serde_json::from_str(encoded.unwrap()).unwrap();
                    assert_eq!(decoded, patterns);
                } else {
                    assert!(encoded.is_none());
                }
            }
        }
    }

    #[test]
    fn only_concrete_advertised_destinations_are_accepted() {
        for bad in [
            "0.0.0.0:80",
            "[::]:80",
            "localhost",
            "router:0",
            "router:65536",
            "router:80; DIRECT",
            "a@b:8100",
            "http://router:8100",
            "0x0:80",
            "router.test:\n80",
            "router\":80",
            "router\\name:80",
        ] {
            assert!(advertised_proxy(bad).is_err(), "accepted {bad:?}");
        }
        for good in [
            "proxy.example.test:8100",
            "127.0.0.1:80",
            "[2001:db8::1]:3128",
        ] {
            assert_eq!(advertised_proxy(good).unwrap(), good);
        }
    }

    #[test]
    fn subdomain_rules_are_only_allowed_for_bypass_domains() {
        for rule in ["Alpha.TEST", "Alpha.TEST."] {
            assert_eq!(bypass_domain(rule).as_deref(), Some("alpha.test"));
        }
        for rule in [
            "*.Alpha.TEST",
            ".Alpha.TEST",
            "*.Alpha.TEST.",
            ".Alpha.TEST.",
        ] {
            assert_eq!(bypass_domain(rule).as_deref(), Some(".alpha.test"));
            assert!(!dns_name(rule));
            assert!(advertised_proxy(&format!("{rule}:3128")).is_err());
        }
        for rule in [
            "",
            ".",
            "*",
            "*.",
            "*alpha.test",
            "*..alpha.test",
            "..alpha.test",
            "alpha.test..",
            "*.alpha.test..",
            ".alpha.test..",
            "a.*.test",
            "alpha.test:80",
            ".alpha.test; DIRECT",
            "*.alpha.test\"",
        ] {
            assert!(bypass_domain(rule).is_none(), "accepted {rule:?}");
        }
    }

    #[test]
    fn generated_script_runs_with_bypass_and_inclusion_precedence() {
        let mut context = PacContext {
            proxy_host: "PROXY [2001:db8::1]:8100".into(),
            ips: vec!["192.0.2.1".into()],
            cidrs: BTreeMap::from([("192.0.2.0".into(), "255.255.255.0".into())]),
            fqdns: ["bypass.test.", "*.Wildcard.test.", ".Suffix.test"]
                .map(|rule| bypass_domain(rule).unwrap())
                .into(),
            include_only: false,
            inclusions: vec!["*.test".into(), "*.apple.com".into()],
            exclusions: vec![
                "skip.test".into(),
                "*.apple.com".into(),
                "quotes\"\\\n\u{2028}\u{2029}".into(),
            ],
        };
        let ordinary = context.render().unwrap();
        context.include_only = true;
        let limited = context.render().unwrap();
        let mut js = String::from(
            r#"
            const assert = require("node:assert/strict");
            let client = "198.51.100.10";
            function myIpAddress() { return client; }
            function isPlainHostName(host) { return !host.includes("."); }
            function dnsDomainIs(host, suffix) { return host.endsWith(suffix); }
            function shExpMatch(host, pattern) {
                return pattern.startsWith("*") ? host.endsWith(pattern.slice(1)) : host === pattern;
            }
            function isInNet(host, subnet, mask) {
                return host.startsWith("192.0.2.") && subnet === "192.0.2.0" && mask === "255.255.255.0";
            }
            const proxy = "PROXY [2001:db8::1]:8100";
        "#,
        );
        js.push_str(&ordinary);
        js.push_str(
            r#"
            const ordinary = FindProxyForURL;
            assert.equal(ordinary("https://ok.test", "ok.test"), proxy);
            assert.equal(ordinary("http://192.0.2.9", "192.0.2.9"), "DIRECT");
            for (const ending of ["", "."]) {
                for (const name of ["bypass.test", "sub.bypass.test"]) {
                    const host = name + ending;
                    assert.equal(ordinary("https://" + host, host), "DIRECT");
                }
                for (const domain of ["wildcard.test", "suffix.test"]) {
                    for (const name of ["a." + domain, "A.B." + domain.toUpperCase()]) {
                        const host = name + ending;
                        assert.equal(ordinary("https://" + host, host), "DIRECT");
                    }
                    for (const name of [domain, "not" + domain, "a." + domain + ".other"]) {
                        const host = name + ending;
                        assert.equal(ordinary("https://" + host, host), proxy);
                    }
                }
            }
            client = "192.0.2.1";
            assert.equal(ordinary("https://ok.test", "ok.test"), "DIRECT");
            client = "198.51.100.10";
            {
        "#,
        );
        js.push_str(&limited);
        js.push_str(r#"
                assert.equal(FindProxyForURL("https://ok.test", "OK.TEST"), proxy);
                for (const host of ["outside.example", "skip.test", "sub.bypass.test", "id.apple.com"]) {
                    assert.equal(FindProxyForURL("https://" + host, host), "DIRECT");
                }
            }
        "#);
        let status = std::process::Command::new("node")
            .args(["-e", &js])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn prefix_lengths_become_dotted_masks() {
        assert_eq!(normalize_netmask("0"), "0.0.0.0");
        assert_eq!(normalize_netmask("8"), "255.0.0.0");
        assert_eq!(normalize_netmask("12"), "255.240.0.0");
        assert_eq!(normalize_netmask("20"), "255.255.240.0");
        assert_eq!(normalize_netmask("22"), "255.255.252.0");
        assert_eq!(normalize_netmask("26"), "255.255.255.192");
        assert_eq!(normalize_netmask("28"), "255.255.255.240");
        assert_eq!(normalize_netmask("32"), "255.255.255.255");
    }

    #[test]
    fn dotted_masks_and_junk_pass_through() {
        assert_eq!(normalize_netmask("255.255.252.0"), "255.255.252.0");
        assert_eq!(normalize_netmask("33"), "33");
        assert_eq!(normalize_netmask(""), "");
        assert_eq!(normalize_netmask("garbage"), "garbage");
    }
}
