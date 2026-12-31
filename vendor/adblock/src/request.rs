//! Contains structures needed to describe network requests.

use std::borrow::Cow;
use std::collections::HashSet;
use thiserror::Error;

use crate::url_parser;
use crate::utils;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum RequestMethod {
    Connect,
    Delete,
    Get,
    Head,
    Options,
    Patch,
    Post,
    Put,
    Other,
}

impl std::str::FromStr for RequestMethod {
    type Err = ();

    fn from_str(raw_method: &str) -> Result<Self, Self::Err> {
        match raw_method.to_ascii_lowercase().as_str() {
            "" => Err(()),
            "connect" => Ok(RequestMethod::Connect),
            "delete" => Ok(RequestMethod::Delete),
            "get" => Ok(RequestMethod::Get),
            "head" => Ok(RequestMethod::Head),
            "options" => Ok(RequestMethod::Options),
            "patch" => Ok(RequestMethod::Patch),
            "post" => Ok(RequestMethod::Post),
            "put" => Ok(RequestMethod::Put),
            _ => Ok(RequestMethod::Other),
        }
    }
}

/// The type of resource requested from the URL endpoint.
#[derive(Clone, PartialEq, Debug)]
pub enum RequestType {
    Beacon,
    Csp,
    Document,
    Fetch,
    Font,
    Image,
    Media,
    Object,
    Other,
    Ping,
    Popup,
    Script,
    Stylesheet,
    Subdocument,
    Websocket,
    Xmlhttprequest,
}

/// Possible failure reasons when creating a [`Request`].
#[non_exhaustive]
#[derive(Debug, Error, PartialEq)]
pub enum RequestError {
    #[error("hostname parsing failed")]
    HostnameParseError,
    #[error("source hostname parsing failed")]
    SourceHostnameParseError,
}

fn cpt_match_type(cpt: &str) -> RequestType {
    match cpt {
        "beacon" => RequestType::Ping,
        "csp_report" => RequestType::Csp,
        "document" | "main_frame" => RequestType::Document,
        "font" => RequestType::Font,
        "image" | "imageset" => RequestType::Image,
        "media" => RequestType::Media,
        "object" | "object_subrequest" => RequestType::Object,
        "ping" => RequestType::Ping,
        "popup" => RequestType::Popup,
        "script" => RequestType::Script,
        "stylesheet" => RequestType::Stylesheet,
        "sub_frame" | "subdocument" => RequestType::Subdocument,
        "websocket" => RequestType::Websocket,
        "xhr" | "xmlhttprequest" => RequestType::Xmlhttprequest,
        _ => RequestType::Other,
    }
}

/// A network [`Request`], used as an interface for network blocking in the [`crate::Engine`].
#[derive(Clone, Debug)]
pub struct Request {
    pub request_type: RequestType,
    pub method: Option<RequestMethod>,

    pub is_http: bool,
    pub is_https: bool,
    pub is_supported: bool,
    pub is_third_party: bool,
    pub url: String,
    pub hostname: String,
    hostname_start: Option<usize>,
    pub(crate) hostname_hashes: Option<Vec<utils::Hash>>,

    pub(crate) source_hostname: String,
    pub(crate) source_hostname_hashes: Option<Vec<utils::Hash>>,

    pub(crate) url_lower_cased: String,
    pub(crate) request_tokens: Vec<utils::Hash>,
    pub(crate) request_tokens_truncated: bool,
    pub(crate) original_url: String,
}

impl Request {
    /// End of a matched hostname fragment in either spelling of the URL.
    /// ASCII folding keeps the parser's byte offsets intact.
    pub(crate) fn after_hostname(&self, case_sensitive: bool, end: usize) -> Option<&str> {
        let rest = self.hostname.get(end..)?;
        let offset = self.hostname_start? + end + usize::from(rest == ".");
        self.get_url(case_sensitive).get(offset..)
    }

    pub(crate) fn get_url(&self, case_sensitive: bool) -> &str {
        if case_sensitive {
            &self.url
        } else {
            &self.url_lower_cased
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn from_detailed_parameters(
        raw_type: &str,
        url: &str,
        schema: &str,
        hostname: &str,
        hostname_start: Option<usize>,
        source_hostname: &str,
        third_party: bool,
        original_url: String,
        method: Option<RequestMethod>,
    ) -> Request {
        let is_http: bool;
        let is_https: bool;
        let is_supported: bool;
        let request_type: RequestType;

        if schema.is_empty() {
            // no ':' was found
            is_https = true;
            is_http = false;
            is_supported = true;
            request_type = cpt_match_type(raw_type);
        } else {
            is_http = schema == "http";
            is_https = !is_http && schema == "https";

            let is_websocket = !is_http && !is_https && (schema == "ws" || schema == "wss");
            is_supported = is_http || is_https || is_websocket;
            if is_websocket {
                request_type = RequestType::Websocket;
            } else {
                request_type = cpt_match_type(raw_type);
            }
        }

        // Both constructors must use the same DNS keys for hostname anchors,
        // bucket hashes and domain IDs. Keep URL spelling for case-sensitive
        // matches and for the original authority on a query rewrite.
        let hostname = hostname.to_ascii_lowercase();
        let source_hostname = source_hostname.to_ascii_lowercase();
        let hostname_hashes = hostname_hashes_from_labels(&hostname);
        let source_hostname_hashes = hostname_hashes_from_labels(&source_hostname);

        let url_lower_cased = url.to_ascii_lowercase();
        let (request_tokens, request_tokens_truncated) = calculate_tokens(&url_lower_cased);

        Request {
            request_type,
            method,
            url: url.to_owned(),
            hostname,
            hostname_start,
            request_tokens,
            request_tokens_truncated,
            url_lower_cased,
            hostname_hashes,
            source_hostname_hashes,
            source_hostname,
            is_third_party: third_party,
            is_http,
            is_https,
            is_supported,
            original_url,
        }
    }

    /// Construct a new [`Request`].
    pub fn new(
        url: &str,
        source_url: &str,
        request_type: &str,
        method: &str,
    ) -> Result<Request, RequestError> {
        let parsed_url = url_parser::parse_url(url).ok_or(RequestError::HostnameParseError)?;
        let parsed_method = method.parse::<RequestMethod>().ok();

        let parsed_source = if source_url.is_empty() {
            None
        } else {
            Some(url_parser::parse_url(source_url).ok_or(RequestError::SourceHostnameParseError)?)
        };

        let (source_domain, third_party) = if let Some(parsed_source) = &parsed_source {
            (
                parsed_source.hostname(),
                !parsed_source.same_site(&parsed_url),
            )
        } else {
            ("", true)
        };

        Ok(Request::from_detailed_parameters(
            request_type,
            &parsed_url.url,
            parsed_url.schema(),
            parsed_url.hostname(),
            Some(parsed_url.hostname_pos.0),
            source_domain,
            third_party,
            url.to_string(),
            parsed_method,
        ))
    }

    /// If you're building a [`Request`] in a context that already has access to parsed
    /// representations of the input URLs, you can use this constructor to avoid extra lookups from
    /// the public suffix list. Take care to pass data correctly.
    pub fn new_preparsed(
        url: &str,
        hostname: &str,
        source_hostname: &str,
        request_type: &str,
        third_party: bool,
        method: &str,
    ) -> Request {
        let splitter = memchr::memchr(b':', url.as_bytes()).unwrap_or(0);
        let schema: &str = &url[..splitter];

        Request::from_detailed_parameters(
            request_type,
            url,
            schema,
            hostname,
            preparsed_hostname_start(url, hostname),
            source_hostname,
            third_party,
            url.to_string(),
            method.parse::<RequestMethod>().ok(),
        )
    }
}

// Preparsed callers supply the host, but no offset. Only the host in the
// authority may anchor a path, even if the same word occurs in userinfo.
fn preparsed_hostname_start(url: &str, hostname: &str) -> Option<usize> {
    let rest = url
        .strip_prefix("//")
        .or_else(|| url.split_once(':')?.1.strip_prefix("//"))?;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let (host, port) = host_port.split_at_checked(hostname.len())?;
    (host.eq_ignore_ascii_case(hostname) && (port.is_empty() || port.starts_with(':')))
        .then_some(url.len() - rest.len() + authority.len() - host_port.len())
}

fn hostname_hashes_from_labels(hostname: &str) -> Option<Vec<utils::Hash>> {
    if hostname.is_empty() {
        return None;
    }
    let mut hashes = Vec::with_capacity(4);
    hashes.extend(hostname_suffixes(hostname).map(|domain| utils::fast_hash(&domain)));
    Some(hashes)
}

/// The hostname and then each of its parent domains.
pub(crate) fn hostname_suffixes(hostname: &str) -> impl Iterator<Item = Cow<'_, str>> {
    // Both bucket hashes and domain IDs must ignore the DNS root label.
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    // Dots in a mapped IPv6 literal are part of the address, never DNS boundaries.
    let (key, labels) = if hostname.starts_with('[') {
        (utils::domain_key(hostname), "")
    } else {
        (Cow::Borrowed(hostname), hostname)
    };
    let parents = memchr::memchr_iter(b'.', labels.as_bytes())
        .map(move |dot| &hostname[dot + 1..])
        .filter(|parent| !parent.is_empty())
        .map(Cow::Borrowed);
    std::iter::once(key).chain(parents)
}

fn calculate_tokens(url_lower_cased: &str) -> (Vec<utils::Hash>, bool) {
    let mut words = utils::url_tokens(url_lower_cased, char::is_alphanumeric);
    let mut tokens = utils::TokensBuffer::default();
    let limit = utils::TOKEN_CAPACITY - 1;
    tokens.extend(words.by_ref().take(limit));
    if tokens.len() < limit {
        tokens.push(0);
        return (tokens.into_iter().collect(), false);
    }
    // Continue beyond the inline buffer to preserve late filter matches.
    // Keep the first visit to each bucket, charging every scanned word
    // against the same bound even when all the words are distinct.
    let mut seen = HashSet::with_capacity(limit);
    let mut tokens: Vec<_> = tokens
        .into_iter()
        .chain(words.by_ref().take(utils::MAX_URL_TOKENS - limit))
        .filter(|&token| seen.insert(utils::to_short_hash(token)))
        .collect();
    let truncated = words.next().is_some();
    if truncated && url_lower_cased.contains('*') {
        // Before literal '*' became a URL separator, ordinary lists skipped
        // adjacent words. Keep those original 255 lookups available even
        // when thousands of newly eligible words fill the extended scan.
        // Query editing still sees the truncation and leaves the URL alone.
        let mut original = utils::TokensBuffer::default();
        utils::tokenize_to(url_lower_cased, &mut original);
        tokens.extend(
            original
                .into_iter()
                .filter(|&t| seen.insert(utils::to_short_hash(t))),
        );
    }
    tokens.push(0);
    (tokens, truncated)
}

#[cfg(test)]
#[path = "../tests/unit/request.rs"]
mod unit_tests;
