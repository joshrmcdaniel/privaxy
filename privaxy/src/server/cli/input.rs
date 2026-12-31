//! Local inputs. Never include submitted values or serde's source excerpt in errors.
use super::{args, Error, Result};
use privaxy_types::{
    control::MAX_FRAME,
    filters::{FilterGroup, FilterRequest},
    settings::{CaRequest, PacSettings, UpdateNetworkRequest, UpdatePacRequest},
    statistics::StatisticsSettings,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

fn read(reader: impl Read, limit: usize) -> Result<String> {
    let mut text = String::new();
    reader
        .take(limit as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|_| Error::usage("Expected readable UTF-8 input"))?;
    if text.len() > limit {
        return Err(Error::usage(format!("Input exceeds {limit} bytes")));
    }
    Ok(text)
}

pub fn text(path: &Path) -> Result<String> {
    read_path(path, MAX_FRAME)
}

pub fn filter_list(path: &Path) -> Result<String> {
    read_path(path, privaxy::configuration::MAX_FILTER_LIST_BYTES)
}

fn read_path(path: &Path, limit: usize) -> Result<String> {
    if path == Path::new("-") {
        return read(io::stdin().lock(), limit);
    }
    read(
        std::fs::File::open(path)
            .map_err(|err| Error::usage(format!("Cannot open input file: {err}")))?,
        limit,
    )
}

// Check the opened descriptor, not the pathname. Never block on a FIFO or
// accept a symlink, device, group-readable file or someone else's password.
fn private(path: &Path) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| Error::usage(format!("Cannot open private file: {err}")))?;
    let meta = file
        .metadata()
        .map_err(|_| Error::usage("Cannot inspect private file"))?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(Error::usage(
            "Use a regular file you own with mode 0600 or 0400",
        ));
    }
    read(file, MAX_FRAME)
}

pub fn password(path: &Path) -> Result<String> {
    let mut value = private(path)?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(Error::usage(
            "Expected one nonempty line in the password file",
        ));
    }
    Ok(value)
}

impl args::Pair {
    pub fn load(self) -> Result<CaRequest> {
        Ok(CaRequest {
            ca_certificate: Some(text(&self.cert)?),
            ca_private_key: Some(private(&self.key)?),
            ..Default::default()
        })
    }
}

// URL parsing removes embedded tabs and line breaks. Reject them before the
// parser can turn two separate subscription URLs into one request.
fn single_url(mut value: String) -> Result<String> {
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::usage("Expected one URL without whitespace"));
    }
    Ok(value)
}

impl args::Source {
    pub fn load(self) -> Result<String> {
        single_url(match (self.url, self.url_file) {
            (Some(url), None) => url,
            (None, Some(path)) => private(&path)?,
            _ => return Err(Error::usage("Supply --url or --url-file")),
        })
    }
}

impl args::Filter {
    pub fn load(self) -> Result<FilterRequest> {
        let group = FilterGroup::values()
            .into_iter()
            .find(|g| self.group.eq_ignore_ascii_case(g.as_str()))
            .ok_or_else(|| Error::usage("Unknown filter group"))?;
        let url = self
            .source
            .load()?
            .parse()
            .map_err(|_| Error::usage("Invalid filter URL"))?;
        Ok(FilterRequest::new(self.title, group, url))
    }
}

type Object = Map<String, Value>;

pub fn object(path: &Path) -> Result<Object> {
    serde_json::from_str(&text(path)?).map_err(|err| {
        Error::usage(format!(
            "Expected a JSON object (line {}, column {})",
            err.line(),
            err.column()
        ))
    })
}

fn fields(data: &Object, required: &[&str], optional: &[&str]) -> Result<()> {
    for key in required {
        if !data.contains_key(*key) {
            return Err(Error::usage(format!("Missing required JSON field {key}")));
        }
    }
    if data
        .keys()
        .any(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        return Err(Error::usage(format!(
            "Unexpected JSON field. Accepted fields are {}",
            [required, optional].concat().join(", ")
        )));
    }
    Ok(())
}

fn decode<T: DeserializeOwned>(data: Object) -> Result<T> {
    serde_json::from_value(Value::Object(data))
        .map_err(|_| Error::usage("Invalid JSON settings. Check the field types and values"))
}

/// A whole-object replacement must not silently reset omitted preferences.
pub fn settings<T: DeserializeOwned>(path: &Path, required: &[&str]) -> Result<T> {
    let data = object(path)?;
    fields(&data, required, &[])?;
    decode(data)
}

pub fn statistics(path: &Path) -> Result<StatisticsSettings> {
    let mut data = object(path)?;
    // Accept the complete result of "stats settings --json" or its config.
    if data.contains_key("config") {
        fields(&data, &["config"], &["status"])?;
        let Some(Value::Object(inner)) = data.remove("config") else {
            return Err(Error::usage("Expected a statistics config object"));
        };
        data = inner;
    }
    fields(
        &data,
        &[
            "enabled",
            "privacy",
            "retention_days",
            "max_entries",
            "excluded_domains",
            "excluded_clients",
            "client_names",
        ],
        &[],
    )?;
    decode(data)
}

pub fn network(path: &Path) -> Result<UpdateNetworkRequest> {
    let data = object(path)?;
    fields(
        &data,
        &["bind_addr", "proxy_port", "web_port", "tls"],
        &["gui_url", "doh"],
    )?;
    if let Some(doh) = data.get("doh") {
        fields(
            doh.as_object()
                .ok_or_else(|| Error::usage("Expected a DoH object"))?,
            &["mode"],
            &["upstream", "extra_hosts"],
        )?;
    }
    decode(data)
}

/// A PAC update can change only the requested fields. Compare the original
/// policy on the daemon under its save lock, including fields absent in JSON.
pub fn pac(mut patch: Object, current: Value) -> Result<UpdatePacRequest> {
    let expected = patch.remove("expected").unwrap_or(current);
    if patch.is_empty() {
        return Err(Error::usage("No PAC settings supplied"));
    }
    const OPTIONAL: &[&str] = &[
        "pac_serve_mode",
        "pac_allowed_clients",
        "pac_host_aliases",
        "pac_enabled",
        "pac_proxy_host",
        "pac_direct_ips",
        "pac_direct_cidrs",
        "pac_direct_fqdns",
    ];
    fields(&patch, &[], OPTIONAL)?;
    if patch
        .iter()
        .any(|(k, v)| v.is_null() && k != "pac_proxy_host")
    {
        return Err(Error::usage("Only pac_proxy_host can be cleared with null"));
    }
    let Value::Object(mut merged) = expected else {
        return Err(Error::usage("Expected the original PAC settings"));
    };
    fields(&merged, &["pac_enabled"], OPTIONAL)?;
    let expected: PacSettings = decode(merged.clone())?;
    merged.extend(patch);
    Ok(UpdatePacRequest {
        settings: decode(merged)?,
        expected: Some(Box::new(expected)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_limits_apply_to_bytes_and_reject_invalid_utf8() {
        assert_eq!(read("ä".as_bytes(), 2).unwrap(), "ä");
        assert_eq!(read("abc".as_bytes(), 2).unwrap_err().code, 2);
        assert_eq!(read(&[0xff][..], 2).unwrap_err().code, 2);
    }

    #[test]
    fn url_input_allows_one_line_with_an_optional_line_ending() {
        let url = "https://lists.test/a%20b";
        for ending in ["", "\n", "\r\n"] {
            assert_eq!(single_url(format!("{url}{ending}")).unwrap(), url);
        }
        for value in [
            "",
            "\n",
            "a\nb",
            "a\rb",
            "a\r\nb",
            "a\tb",
            "a b",
            "a\0b",
            "a\n\n",
            "a\u{2028}b",
        ] {
            assert_eq!(single_url(value.into()).unwrap_err().code, 2);
        }
    }
}
