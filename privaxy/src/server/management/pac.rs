use super::{ManagementError, PrivaxyHandle, Result};
use crate::configuration::Configuration;
use crate::proxy::exclusions::DEFAULT_EXCLUSION_PATTERNS;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use tera::{Context, Tera};

const PAC_TEMPLATE: &str = include_str!("../../resources/proxy.pac.tera");
static TEMPLATES: LazyLock<Tera> = LazyLock::new(pac_template_engine);

#[derive(Serialize)]
struct PacContext<'a> {
    proxy_host: &'a str,
    ips: &'a [String],
    cidrs: &'a BTreeMap<String, String>,
    fqdns: &'a [String],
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
            serde_json::to_string(&value).map_err(|error| tera::Error::message(error.to_string()))
        },
    );
    tera.add_raw_template("proxy.pac", PAC_TEMPLATE)
        .expect("proxy.pac template failed to parse");
    tera
}

impl PrivaxyHandle {
    /// Administrators may export a script even when public hosting is disabled.
    pub async fn export_pac(&self) -> Result<String> {
        render(&self.read().await?)
    }

    pub(crate) async fn hosted_pac(&self) -> Result<Option<String>> {
        let config = self.read().await?;
        config
            .network
            .pac_enabled
            .then(|| render(&config))
            .transpose()
    }
}

fn render(cfg: &Configuration) -> Result<String> {
    let proxy_host = cfg
        .network
        .pac_proxy_host
        .clone()
        .unwrap_or_else(|| format!("{}:{}", cfg.network.bind_addr, cfg.network.proxy_port));

    let cidrs = cfg
        .network
        .pac_direct_cidrs
        .iter()
        .map(|(subnet, netmask)| (subnet.clone(), normalize_netmask(netmask)))
        .collect();

    let ctx_data = PacContext {
        proxy_host: &proxy_host,
        ips: &cfg.network.pac_direct_ips,
        cidrs: &cidrs,
        fqdns: &cfg.network.pac_direct_fqdns,
        include_only: cfg.include_only,
        inclusions: cfg
            .inclusions
            .iter()
            .map(|host| host.to_lowercase())
            .collect(),
        exclusions: cfg
            .exclusions
            .iter()
            .map(|host| host.to_lowercase())
            .chain(
                DEFAULT_EXCLUSION_PATTERNS
                    .iter()
                    .map(|host| host.to_string()),
            )
            .collect(),
    };

    let context = Context::from_serialize(&ctx_data)
        .map_err(|err| ManagementError::Apply(err.to_string()))?;
    TEMPLATES
        .render("proxy.pac", &context)
        .map_err(|err| ManagementError::Apply(err.to_string()))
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
                proxy_host: "proxy.example.test:8100",
                ips: &ips,
                cidrs: &cidrs,
                fqdns: &fqdns,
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
