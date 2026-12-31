use super::network::NetworkFilterError;
use super::response::ResponseKind;
use crate::ResponseAction;
use crate::lists::ParseOptions;
use std::sync::Arc;

use regex::Regex;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub(crate) enum NetworkFilterLeftAnchor {
    /// A `||` token, which represents a match to the start of a domain or subdomain segment.
    DoublePipe,
    /// A `|` token, which represents a match to the exact start of the URL.
    SinglePipe,
}

#[derive(Clone, Copy)]
pub(crate) enum NetworkFilterRightAnchor {
    /// A `|` token, which represents a match to the exact end of the URL.
    SinglePipe,
}

/// Pattern for a network filter, describing what URLs to match against.
#[derive(Clone)]
pub(crate) struct NetworkFilterPattern {
    pub(crate) left_anchor: Option<NetworkFilterLeftAnchor>,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) right_anchor: Option<NetworkFilterRightAnchor>,
}

#[derive(Clone, Copy)]
pub(crate) enum HttpMethod {
    Get,
    Head,
    Post,
}

/// Parses a pipe-delimited string of domains into a vector of domain entries with negation flags.
/// Splits the input string by '|', strips '~' prefixes to mark negated domains,
/// and filters out entries that are regex patterns.
fn parse_pipe_delimited_domains<'a>(
    value: &'a str,
) -> Result<Vec<(bool, &'a str)>, NetworkFilterError> {
    let domains: Vec<(bool, &'a str)> = value
        .split('|')
        .map(|domain| {
            // Request suffixes omit the DNS root label for every filter type.
            let domain = domain.strip_suffix('.').unwrap_or(domain);
            if let Some(negated_domain) = domain.strip_prefix('~') {
                (false, negated_domain)
            } else {
                (true, domain)
            }
        })
        .filter(|(_, d)| !(d.starts_with('/') && d.ends_with('/')))
        .collect();
    if domains.is_empty() {
        return Err(NetworkFilterError::NoSupportedDomains);
    }
    Ok(domains)
}

/// Any option that appears on the right side of a network filter as initiated by a `$` character.
/// All `bool` arguments below are `true` if the option stands alone, or `false` if the option is
/// negated using a prepended `~`.
#[derive(Clone)]
pub(crate) enum NetworkFilterOption<'a> {
    Domain(Vec<(bool, &'a str)>),
    To(Vec<(bool, &'a str)>),
    Badfilter,
    Important,
    MatchCase,
    ThirdParty(bool),
    FirstParty(bool),
    Redirect(&'a str),
    RedirectRule(&'a str),
    Csp(Option<&'a str>),
    Removeparam(&'a str),
    Response(ResponseKind, &'a str, Option<Arc<ResponseAction>>),
    Generichide,
    Document,
    Image(bool),
    Media(bool),
    Object(bool),
    Other(bool),
    Ping(bool),
    Script(bool),
    Stylesheet(bool),
    Subdocument(bool),
    Popup(bool),
    XmlHttpRequest(bool),
    Websocket(bool),
    Font(bool),
    All,
    Method(Vec<(bool, HttpMethod)>),
}

impl NetworkFilterOption<'_> {
    /// Canonical spelling for conflicts discovered after parsing aliases.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Domain(_) => "domain",
            Self::To(_) => "to",
            Self::Badfilter => "badfilter",
            Self::Important => "important",
            Self::MatchCase => "match-case",
            Self::ThirdParty(_) => "third-party",
            Self::FirstParty(_) => "first-party",
            Self::Redirect(_) => "redirect",
            Self::RedirectRule(_) => "redirect-rule",
            Self::Csp(_) => "csp",
            Self::Removeparam(_) => "removeparam",
            Self::Response(ResponseKind::Replace, ..) => "replace",
            Self::Response(ResponseKind::JsonPrune, ..) => "jsonprune",
            Self::Generichide => "generichide",
            Self::Document => "document",
            Self::Image(_) => "image",
            Self::Media(_) => "media",
            Self::Object(_) => "object",
            Self::Other(_) => "other",
            Self::Ping(_) => "ping",
            Self::Script(_) => "script",
            Self::Stylesheet(_) => "stylesheet",
            Self::Subdocument(_) => "subdocument",
            Self::Popup(_) => "popup",
            Self::XmlHttpRequest(_) => "xmlhttprequest",
            Self::Websocket(_) => "websocket",
            Self::Font(_) => "font",
            Self::All => "all",
            Self::Method(_) => "method",
        }
    }

    pub fn is_content_type(&self) -> bool {
        matches!(
            self,
            Self::Document
                | Self::Image(..)
                | Self::Media(..)
                | Self::Object(..)
                | Self::Other(..)
                | Self::Ping(..)
                | Self::Script(..)
                | Self::Stylesheet(..)
                | Self::Subdocument(..)
                | Self::Popup(..)
                | Self::XmlHttpRequest(..)
                | Self::Websocket(..)
                | Self::Font(..)
                | Self::All
        )
    }

    pub fn is_redirection(&self) -> bool {
        matches!(self, Self::Redirect(..) | Self::RedirectRule(..))
    }
}

/// Abstract syntax representation of a network filter. This representation can fully specify the
/// string representation of a filter as written, with the exception of aliased options like `1p`
/// or `ghide`. This allows separation of concerns between parsing and interpretation.
pub(crate) struct AbstractNetworkFilter<'a> {
    pub(crate) exception: bool,
    pub(crate) pattern: NetworkFilterPattern,
    pub(crate) options: Option<Vec<NetworkFilterOption<'a>>>,
}

impl AbstractNetworkFilter<'_> {
    pub(crate) fn parse<'a>(
        line: &'a str,
        opts: ParseOptions,
        failing_option: &mut Option<&'a str>,
    ) -> Result<AbstractNetworkFilter<'a>, NetworkFilterError> {
        let mut filter_index_start: usize = 0;
        let mut filter_index_end: usize = line.len();

        let mut exception = false;
        if line.starts_with("@@") {
            filter_index_start += 2;
            exception = true;
        }

        let modifier = modifier_options_index(line);
        if matches!(modifier, Some((_, Modifier::Response))) && line.len() > 4096 {
            return Err(NetworkFilterError::Response(
                "response rule exceeds 4096 bytes",
            ));
        }
        let maybe_options_index = modifier
            .map(|(index, _)| index)
            .or_else(|| ordinary_options_index(line));

        let mut options = None;
        if let Some(options_index) = maybe_options_index {
            filter_index_end = options_index;

            // slicing here is safe; the first byte after '$' will be a character boundary
            let raw_options = &line[filter_index_end + 1..];

            options = Some(parse_filter_options(
                raw_options,
                exception,
                modifier.map(|(_, kind)| kind),
                opts,
                failing_option,
            )?);
        }

        let left_anchor = if line[filter_index_start..].starts_with("||") {
            filter_index_start += 2;
            Some(NetworkFilterLeftAnchor::DoublePipe)
        } else if line[filter_index_start..].starts_with('|') {
            filter_index_start += 1;
            Some(NetworkFilterLeftAnchor::SinglePipe)
        } else {
            None
        };

        let right_anchor = if filter_index_end > 0
            && filter_index_end > filter_index_start
            && line[..filter_index_end].ends_with('|')
        {
            filter_index_end -= 1;
            Some(NetworkFilterRightAnchor::SinglePipe)
        } else {
            None
        };

        Ok(AbstractNetworkFilter {
            exception,
            pattern: NetworkFilterPattern {
                left_anchor,
                start: filter_index_start,
                end: filter_index_end,
                right_anchor,
            },
            options,
        })
    }
}

// Ordinary filters tolerate partially supported scope lists. Silently
// dropping a restriction could strip parameters from unrelated requests.
#[derive(Default)]
struct RemoveparamScopes {
    from: bool,
    to: bool,
    method: bool,
    party: bool,
}

impl RemoveparamScopes {
    fn check(&mut self, option: &str, value: &str, raw: &str) -> Result<(), NetworkFilterError> {
        let invalid = NetworkFilterError::UnsupportedRemoveparamScope;
        let seen = match option {
            "domain" | "from" | "to" => {
                if raw.starts_with('~')
                    || value.split('|').any(|domain| {
                        let domain = domain.strip_prefix('~').unwrap_or(domain);
                        crate::utils::bracketed_ipv6(domain).is_none()
                            && !super::removeparam::authority::valid_dns_labels(
                                domain.strip_suffix('.').unwrap_or(domain),
                            )
                    })
                {
                    return Err(invalid);
                }
                if option == "to" {
                    &mut self.to
                } else {
                    &mut self.from
                }
            }
            "method" => {
                if raw.starts_with('~')
                    || value.split('|').any(|method| {
                        let method = method.strip_prefix('~').unwrap_or(method);
                        !["get", "head", "post"]
                            .iter()
                            .any(|m| method.eq_ignore_ascii_case(m))
                    })
                {
                    return Err(invalid);
                }
                &mut self.method
            }
            "generichide" | "ghide" => return Err(invalid),
            "removeparam" | "redirect" | "redirect-rule" | "rewrite" | "csp" => return Ok(()),
            _ if raw.contains('=') || raw.starts_with("~~") => return Err(invalid),
            "3p" | "third-party" | "1p" | "first-party" => &mut self.party,
            _ => return Ok(()),
        };
        if std::mem::replace(seen, true) {
            return Err(invalid);
        }
        Ok(())
    }
}

fn parse_filter_options<'a>(
    raw_options: &'a str,
    exception: bool,
    modifier: Option<Modifier>,
    opts: ParseOptions,
    failing_option: &mut Option<&'a str>,
) -> Result<Vec<NetworkFilterOption<'a>>, NetworkFilterError> {
    let mut result = vec![];
    let mut remaining = Some(raw_options);
    let mut scopes = RemoveparamScopes::default();

    while let Some(options) = remaining.take() {
        // A modifier consumes exactly its own expression. Only then can a
        // comma begin a new option. Preserve the raw value for exceptions.
        let name = &options[..options.find(['=', ',']).unwrap_or(options.len())];
        // Only the parser knows where an expression with embedded commas or
        // dollar signs ends. Keep this token only if parsing it fails.
        *failing_option = Some(name);
        let kind = match name.trim_start_matches('~') {
            "replace" => Some(ResponseKind::Replace),
            "jsonprune" => Some(ResponseKind::JsonPrune),
            _ => None,
        };
        if let Some(kind) = kind {
            if name.starts_with('~') {
                return Err(NetworkFilterError::Response("negated response modifier"));
            }
            if !exception
                && !kind
                    .required(opts.response_permissions)
                    .is_injectable_by(opts.permissions)
            {
                return Err(NetworkFilterError::Response(match kind {
                    ResponseKind::Replace => "$replace requires a trusted source",
                    ResponseKind::JsonPrune => "$jsonprune requires a trusted source",
                }));
            }
            let mut tail = &options[name.len()..];
            let (value, action) = if let Some(input) = tail.strip_prefix('=') {
                tail = input;
                let action = kind.compile(&mut tail)?;
                (
                    &input[..input.len() - tail.len()],
                    (!exception).then_some(action),
                )
            } else if exception {
                ("", None)
            } else {
                return Err(NetworkFilterError::Response(
                    "response modifier needs a value",
                ));
            };
            result.push(NetworkFilterOption::Response(kind, value, action));
            if !tail.is_empty() {
                remaining = Some(tail.strip_prefix(',').ok_or(NetworkFilterError::Response(
                    "invalid response option separator",
                ))?);
            }
            continue;
        }
        if let Some(value) = options.strip_prefix("removeparam=") {
            let (selector, tail) = super::removeparam::split_selector(value)?;
            result.push(NetworkFilterOption::Removeparam(selector));
            remaining = tail;
            continue;
        }
        let raw_option = match options.split_once(',') {
            Some((first, tail)) => {
                remaining = Some(tail);
                first
            }
            None => options,
        };
        // Check for negation: ~option
        let negation = raw_option.starts_with('~');
        let maybe_negated_option = raw_option.trim_start_matches('~');

        // Check for options: option=value1|value2
        let mut option_and_values = maybe_negated_option.splitn(2, '=');
        let (option, value) = (
            option_and_values.next().unwrap(),
            option_and_values.next().unwrap_or_default(),
        );

        // Standard network filters can ignore unsupported members of a
        // domain or method list. Response actions must never widen the scope.
        if matches!(modifier, Some(Modifier::Response)) {
            match option {
                "domain" | "from"
                    if negation
                        || value.split('|').any(|d| {
                            let d = d.strip_prefix('~').unwrap_or(d);
                            d.split('.').any(|label| {
                                label.is_empty()
                                    || !label
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            })
                        }) =>
                {
                    return Err(NetworkFilterError::Response("unsupported response domain"));
                }
                "method"
                    if negation
                        || !value.split('|').all(|m| {
                            ["get", "post", "head"]
                                .iter()
                                .any(|v| m.eq_ignore_ascii_case(v))
                        }) =>
                {
                    return Err(NetworkFilterError::Response("unsupported response method"));
                }
                "domain" | "from" | "method" => (),
                _ if raw_option.contains('=') || raw_option.starts_with("~~") => {
                    return Err(NetworkFilterError::Response("unsupported response option"));
                }
                _ => (),
            }
        }

        result.push(match (option, negation) {
            ("domain", _) | ("from", _) => {
                NetworkFilterOption::Domain(parse_pipe_delimited_domains(value)?)
            }
            ("to", _) => NetworkFilterOption::To(parse_pipe_delimited_domains(value)?),
            ("badfilter", true) => return Err(NetworkFilterError::NegatedBadFilter),
            ("badfilter", false) => NetworkFilterOption::Badfilter,
            ("important", true) => return Err(NetworkFilterError::NegatedImportant),
            ("important", false) => NetworkFilterOption::Important,
            ("match-case", true) => return Err(NetworkFilterError::NegatedOptionMatchCase),
            ("match-case", false) => NetworkFilterOption::MatchCase,
            ("third-party", negated) | ("3p", negated) => NetworkFilterOption::ThirdParty(!negated),
            ("first-party", negated) | ("1p", negated) => NetworkFilterOption::FirstParty(!negated),
            // `rewrite` is the ABP-syntax alias for `redirect`. The `abp-resource:`-prefixed
            // values it uses are shipped by uBO as aliases of the corresponding redirect
            // resources, so no further translation is needed here.
            ("redirect", true) | ("rewrite", true) => {
                return Err(NetworkFilterError::NegatedRedirection);
            }
            ("redirect", false) | ("rewrite", false) => {
                // Ignore this filter if no redirection resource is specified
                if value.is_empty() {
                    return Err(NetworkFilterError::EmptyRedirection);
                }

                NetworkFilterOption::Redirect(value)
            }
            ("redirect-rule", true) => return Err(NetworkFilterError::NegatedRedirection),
            ("redirect-rule", false) => {
                if value.is_empty() {
                    return Err(NetworkFilterError::EmptyRedirection);
                }

                NetworkFilterOption::RedirectRule(value)
            }
            ("csp", _) => {
                NetworkFilterOption::Csp(if !value.is_empty() { Some(value) } else { None })
            }
            ("removeparam", true) => return Err(NetworkFilterError::NegatedRemoveparam),
            ("removeparam", false) => NetworkFilterOption::Removeparam(""),
            ("generichide", true) | ("ghide", true) => {
                return Err(NetworkFilterError::NegatedGenericHide);
            }
            ("generichide", false) | ("ghide", false) => NetworkFilterOption::Generichide,
            ("document", true) | ("doc", true) => return Err(NetworkFilterError::NegatedDocument),
            ("document", false) | ("doc", false) => NetworkFilterOption::Document,
            ("image", negated) => NetworkFilterOption::Image(!negated),
            ("media", negated) => NetworkFilterOption::Media(!negated),
            ("object", negated) | ("object-subrequest", negated) => {
                NetworkFilterOption::Object(!negated)
            }
            ("other", negated) => NetworkFilterOption::Other(!negated),
            ("ping", negated) | ("beacon", negated) => NetworkFilterOption::Ping(!negated),
            ("script", negated) => NetworkFilterOption::Script(!negated),
            ("stylesheet", negated) | ("css", negated) => NetworkFilterOption::Stylesheet(!negated),
            ("subdocument", negated) | ("frame", negated) => {
                NetworkFilterOption::Subdocument(!negated)
            }
            ("xmlhttprequest", negated) | ("xhr", negated) => {
                NetworkFilterOption::XmlHttpRequest(!negated)
            }
            ("websocket", negated) => NetworkFilterOption::Websocket(!negated),
            ("popup", negated) => NetworkFilterOption::Popup(!negated),
            ("font", negated) => NetworkFilterOption::Font(!negated),
            ("all", true) => return Err(NetworkFilterError::NegatedAll),
            ("all", false) => NetworkFilterOption::All,
            ("method", true) => return Err(NetworkFilterError::UnrecognisedOption),
            ("method", false) => {
                if value.is_empty() {
                    return Err(NetworkFilterError::UnrecognisedOption);
                }
                let methods: Vec<(bool, HttpMethod)> = value
                    .split('|')
                    .filter_map(|method| {
                        let (enabled, name) = if let Some(negated) = method.strip_prefix('~') {
                            (false, negated)
                        } else {
                            (true, method)
                        };
                        if name.eq_ignore_ascii_case("get") {
                            Some((enabled, HttpMethod::Get))
                        } else if name.eq_ignore_ascii_case("head") {
                            Some((enabled, HttpMethod::Head))
                        } else if name.eq_ignore_ascii_case("post") {
                            Some((enabled, HttpMethod::Post))
                        } else {
                            None
                        }
                    })
                    .collect();
                if methods.is_empty() {
                    return Err(NetworkFilterError::UnrecognisedOption);
                }
                NetworkFilterOption::Method(methods)
            }
            (_, _) => return Err(NetworkFilterError::UnrecognisedOption),
        });
        if matches!(modifier, Some(Modifier::Removeparam)) {
            scopes.check(option, value, raw_option)?;
        }
    }
    *failing_option = None;
    Ok(result)
}

#[derive(Clone, Copy)]
pub(crate) enum Modifier {
    Response,
    Removeparam,
}

#[derive(Default, PartialEq)]
enum RegexPrefix {
    #[default]
    Ordinary,
    Escape,
    ClassOpen,
    ClassNegation,
}

// Scan left to right, including when a regex contains many dollar signs.
#[derive(Default)]
struct RegexCursor {
    offset: usize,
    class_depth: usize,
    prefix: RegexPrefix,
}

impl RegexCursor {
    fn advance(&mut self, byte: u8) {
        use RegexPrefix::*;

        self.offset += 1;
        match (std::mem::take(&mut self.prefix), byte) {
            (Escape, _) => {}
            (_, b'\\') => self.prefix = Escape,
            (_, b'[') => {
                self.class_depth += 1;
                self.prefix = ClassOpen;
            }
            (ClassOpen, b'^') => self.prefix = ClassNegation,
            // Rust regex treats ']' as a literal immediately after '[' or '[^'.
            (Ordinary, b']') => self.class_depth = self.class_depth.saturating_sub(1),
            _ => {}
        }
    }

    fn literal_dollar(&mut self, line: &str, dollar: usize, marker: usize) -> bool {
        for &byte in &line.as_bytes()[self.offset..dollar] {
            self.advance(byte);
        }
        if self.prefix == RegexPrefix::Escape {
            return true;
        }
        if self.class_depth == 0 {
            return false;
        }
        // Only count a class that closes before the candidate modifier.
        // In /ads[$xhr,replace=/old/]/ the ']' belongs to the replacement.
        for &byte in &line.as_bytes()[dollar..marker] {
            self.advance(byte);
            if self.class_depth == 0 {
                return true;
            }
        }
        false
    }
}

fn ordinary_options_index(line: &str) -> Option<usize> {
    let last = line.rfind('$')?;
    let pattern = line.strip_prefix("@@").unwrap_or(line);
    let Some(body) = pattern.strip_prefix('/').and_then(|s| s.strip_suffix('/')) else {
        return Some(last);
    };
    let mut regex = RegexCursor::default();
    for byte in body.bytes() {
        if byte == b'$'
            && regex.prefix != RegexPrefix::Escape
            && regex.class_depth == 0
            && !matches!(
                body.as_bytes().get(regex.offset + 1),
                None | Some(b'|' | b')')
            )
        {
            return Some(last);
        }
        regex.advance(byte);
    }
    (regex.class_depth != 0).then_some(last)
}

fn first_query_delimiter(text: &str) -> Option<usize> {
    let delimiter = text.find('?');
    #[cfg(test)]
    unit_tests::QUERY_SCAN_BYTES.with(|bytes| {
        bytes.set(bytes.get() + delimiter.map_or(text.len(), |index| index + 1));
    });
    delimiter
}

/// Resolve modifiers before interpreting the URL as a regex. An expression
/// may itself contain dollars, brackets, commas and slashes. Once a modifier
/// starts, only its own parser can consume it, even when it is malformed.
pub(crate) fn modifier_options_index(line: &str) -> Option<(usize, Modifier)> {
    static MODIFIER: LazyLock<Regex> = LazyLock::new(|| {
        // A query option ends at an assignment, delimiter or end of line.
        // A filename such as '$removeparam.js' can precede the real options.
        Regex::new(
            r"(?i)[$,]\s*~*(?:(removeparam)(?:\s|[,=]|$)|(?:replace|jsonprune)(?:[^a-z0-9_-]|$))",
        )
        .unwrap()
    });
    let mut dollars = line.match_indices('$').map(|(i, _)| i).peekable();
    dollars.peek()?;
    // A rule can contain many literal $removeparam assignments. Locate the
    // query once so each candidate only inspects its own part of the line.
    let query_start = first_query_delimiter(line).unwrap_or(line.len());
    // A slash inside a URL regex need not be escaped. Use its possible end
    // only to recognize literal dollars and unambiguous end anchors.
    let mut regex = RegexCursor::default();
    let regex_end = if !line.strip_prefix("@@").unwrap_or(line).starts_with('/') {
        0
    } else if line.ends_with('/') {
        line.len()
    } else {
        line.rfind("/$").unwrap_or(0)
    };
    while let Some(index) = dollars.next() {
        let end = dollars.peek().copied().unwrap_or(line.len());
        let options = &line[index..end];
        // In /(track$|foo,removeparam=bar)/ the comma belongs to the next
        // alternative. Neither '|' nor ')' can start an option list.
        if index < regex_end && options[1..].starts_with(['|', ')']) {
            continue;
        }
        let Some(marker) = MODIFIER.captures(options) else {
            continue;
        };
        if index < regex_end && regex.literal_dollar(line, index, index + marker.get(0)?.start()) {
            continue;
        }
        if marker.get(1).is_none() {
            return Some((index, Modifier::Response));
        }
        // Preserve a literal query key only when a separate option list
        // follows it. Never skip a regex, a scope list or an empty selector.
        let prefix = &line[..index];
        if end < line.len()
            && query_start < index
            && prefix.ends_with(['?', '&'])
            && options
                .strip_prefix("$removeparam=")
                .is_some_and(super::removeparam::is_literal_key)
        {
            continue;
        }
        return Some((index, Modifier::Removeparam));
    }
    None
}

#[cfg(test)]
#[path = "../../tests/unit/filters/abstract_network.rs"]
mod unit_tests;
