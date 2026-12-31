//! Resolve all query modifiers against the original request before touching the URL.
use super::filter_data_context::RequestContext;
use super::network::{NetworkFilterMask, NetworkFilterMaskHelper, NetworkMatchable};
use super::{flat::fb, network::NetworkFilterError};
use crate::network_filter_list::NetworkFilterList;
use crate::regex_manager::UrlPatternMatcher;
use crate::utils::{self, to_short_hash};
use percent_encoding::percent_decode_str;
pub(super) mod authority;
mod scope;
mod selector;
use selector::Selector;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

const MAX_CANDIDATES: usize = 1024;
const MAX_SELECTOR_BYTES: usize = 64 * 1024;

const MAX_PATTERN_BYTES: usize = 512;
pub(crate) const MAX_PATTERNS: usize = 128;
const MAX_REGEX_CALLS: usize = 4096;
const MAX_REGEX_INPUT: usize = 128 * 1024;

pub(super) fn is_literal_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Consume a complete slash-delimited selector, including anchors, escaped
/// delimiters and any flags. An explicit empty assignment is never a wildcard.
pub(super) fn split_selector(value: &str) -> Result<(&str, Option<&str>), NetworkFilterError> {
    use NetworkFilterError::*;
    if let Some(pattern) = value.strip_prefix('/') {
        let mut chars = pattern.char_indices();
        while let Some((i, ch)) = chars.next() {
            if i > MAX_PATTERN_BYTES {
                return Err(InvalidRemoveparamRegex);
            }
            match ch {
                '\\' => {
                    chars.next();
                }
                '/' if i > 0 => {
                    let tail = chars.as_str();
                    let tail = tail.strip_prefix('i').unwrap_or(tail);
                    let rest = if tail.is_empty() {
                        None
                    } else {
                        Some(tail.strip_prefix(',').ok_or(InvalidRemoveparamRegex)?)
                    };
                    return Ok((&value[..value.len() - tail.len()], rest));
                }
                '/' => break,
                _ => {}
            }
        }
        return Err(InvalidRemoveparamRegex);
    }

    let (key, tail) = value
        .split_once(',')
        .map_or((value, None), |(key, tail)| (key, Some(tail)));
    if key.is_empty() {
        return Err(EmptyRemoveparam);
    }
    if !is_literal_key(key) {
        return Err(UnsupportedRemoveparam);
    }
    Ok((key, tail))
}

#[derive(Default)]
pub(crate) struct Patterns(HashMap<String, Selector>);

// Remember validation outcomes across reservation and reporting. Only active
// selectors need a retained program. All other results share a bounded cache
// that is dropped after loading, including errors from the preliminary pass.
#[derive(Default)]
pub(crate) struct PatternBuilder {
    pub(crate) active: Patterns,
    validation: HashMap<String, Result<(), NetworkFilterError>>,
}

impl PatternBuilder {
    pub(crate) fn full(&self) -> bool {
        self.active.0.len() >= MAX_PATTERNS
    }

    pub(crate) fn register(
        &mut self,
        selector: &str,
        active: bool,
    ) -> Result<(), NetworkFilterError> {
        if self.active.0.contains_key(selector) {
            return Ok(());
        }
        let reserve = active && !self.full();
        match self.validation.get(selector) {
            Some(Err(error)) => return Err(error.clone()),
            Some(Ok(())) if !reserve => (),
            _ => {
                let program = Selector::compile(selector);
                if reserve && let Ok(program) = program {
                    self.active.0.insert(selector.to_owned(), program);
                    return Ok(());
                }
                let result = program.map(|_| ());
                // Keep caching later runs of identical rules even when earlier
                // lists filled the scratch space. Active programs stay intact.
                if self.validation.len() == MAX_PATTERNS {
                    self.validation.clear();
                }
                self.validation.insert(selector.to_owned(), result.clone());
                result?;
            }
        }
        // Only a valid action can be rejected for lack of an active slot.
        if active {
            return Err(NetworkFilterError::RemoveparamRegexLimit);
        }
        Ok(())
    }
}

impl Patterns {
    pub(crate) fn restore(list: fb::NetworkFilterList<'_>) -> Result<Self, NetworkFilterError> {
        let mut patterns = PatternBuilder::default();
        // A filter with several domains has a reference in each bucket.
        let mut seen = HashSet::new();
        for filter in list
            .filter_map_values()
            .iter()
            .chain(list.opt_domains_map_values())
            .chain(list.opt_to_domains_map_values())
        {
            let mask = NetworkFilterMask::from_bits_retain(filter.mask());
            let selector = filter.modifier_option().filter(|s| s.starts_with('/'));
            if (!mask.is_hostname_anchor() && selector.is_none()) || !seen.insert(filter._tab.loc())
            {
                continue;
            }
            if mask.is_hostname_anchor() {
                let host = filter
                    .hostname()
                    .ok_or(NetworkFilterError::UnsupportedRemoveparamScope)?;
                if authority::normalize(mask, host)? != host {
                    return Err(NetworkFilterError::UnsupportedRemoveparamScope);
                }
            }
            if let Some(selector) = selector {
                patterns.register(selector, !mask.is_exception())?;
            }
        }
        Ok(patterns.active)
    }
}

// Like decodeURIComponent, leave the whole value alone if any escape or the
// resulting UTF-8 is invalid. '+' stays a literal plus. Never decode the key.
fn normalized_pair(pair: &str) -> Cow<'_, str> {
    let Some((key, value)) = pair.split_once('=') else {
        return Cow::Owned(format!("{pair}="));
    };
    if !value.contains('%')
        || value.split('%').skip(1).any(|part| {
            part.as_bytes()
                .get(..2)
                .is_none_or(|hex| !hex.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Cow::Borrowed(pair);
    }
    match percent_decode_str(value).decode_utf8() {
        Ok(decoded) => Cow::Owned(format!("{key}={decoded}")),
        Err(_) => Cow::Borrowed(pair),
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Priority {
    Remove,
    Except,
    ImportantRemove,
    ImportantExcept,
}

pub(crate) fn rewrite(list: &NetworkFilterList<'_>, ctx: &RequestContext) -> Option<String> {
    let url = &ctx.request.original_url;
    let end = url.find('#').unwrap_or(url.len());
    let (base, query) = url[..end].split_once('?')?;
    if list.is_empty() {
        return None;
    }
    // ASCII requests share the ordinary scan, including its overflow limit.
    // Non-ASCII characters can separate query tokens differently.
    let lower = &ctx.request.url_lower_cased;
    let mut tokens = if !lower.is_ascii() {
        let mut extra = utils::url_tokens(lower, utils::is_query_token)
            .take(utils::MAX_URL_TOKENS + 1)
            .collect::<Vec<_>>();
        if extra.len() > utils::MAX_URL_TOKENS {
            return None;
        }
        extra.push(0);
        extra
    } else if ctx.request.request_tokens_truncated {
        return None;
    } else {
        ctx.request.request_tokens.clone()
    };
    // A repeated URL word must never charge the same index bucket twice.
    // Preserve the request's original token order for other filter classes.
    tokens.sort_unstable_by_key(|&token| to_short_hash(token));
    tokens.dedup_by_key(|token| to_short_hash(*token));
    let mut scopes = scope::QueryScopes::new();
    let mut winners = HashMap::<String, Priority>::new();
    let mut candidates = 0;
    let mut bytes = 0;
    let overflow = list.visit_candidates(ctx, &tokens, |filter| {
        candidates += 1;
        if candidates > MAX_CANDIDATES {
            return true;
        }
        let matched = if let Some(host) = filter.hostname().filter(|h| authority::is_special(h)) {
            filter.matches_options(ctx)
                && authority::matched_tail(host, ctx.request).is_some_and(|tail| {
                    scopes.matches(filter.mask, filter.patterns().iter(), 0, tail)
                })
        } else {
            filter.matches(ctx, &mut scopes)
        };
        if !matched {
            return scopes.exhausted();
        }
        let Some(selector) = filter.modifier_option() else {
            return true;
        };
        bytes += selector.len();
        if bytes > MAX_SELECTOR_BYTES {
            return true;
        }
        let priority = match (filter.mask.is_important(), filter.mask.is_exception()) {
            (false, false) => Priority::Remove,
            (false, true) => Priority::Except,
            (true, false) => Priority::ImportantRemove,
            (true, true) => Priority::ImportantExcept,
        };
        if let Some(existing) = winners.get_mut(selector) {
            *existing = (*existing).max(priority);
        } else {
            winners.insert(selector.to_owned(), priority);
        }
        false
    });
    if overflow || winners.is_empty() {
        return None;
    }

    // Exceptions cancel an identical modifier, or every modifier if bare.
    let blanket = winners.get("").copied();
    winners.retain(|_, priority| match priority {
        Priority::Remove => {
            blanket != Some(Priority::Except) && blanket != Some(Priority::ImportantExcept)
        }
        Priority::ImportantRemove => blanket != Some(Priority::ImportantExcept),
        _ => false,
    });
    if winners.is_empty() {
        return None;
    }

    if winners.contains_key("") {
        return Some(format!("{base}{}", &url[end..]));
    }
    let mut regexes = Vec::new();
    for selector in winners.keys().filter(|s| s.starts_with('/')) {
        regexes.push(list.filter_data_context.query_patterns.0.get(selector)?);
    }
    // Charge the worst case up front. Results must never depend on which
    // selector happened to run first or how many early matches it found.
    if !regexes.is_empty()
        && ((query.len() + 1) > MAX_REGEX_INPUT / regexes.len()
            || query.split('&').count() > MAX_REGEX_CALLS / regexes.len())
    {
        return None;
    }

    let mut output = String::with_capacity(url.len());
    output.push_str(base);
    let mut separator = '?';
    let mut changed = false;
    for pair in query.split('&') {
        let literal = pair.split_once('=').is_some_and(|(key, value)| {
            !key.starts_with('/') && !value.is_empty() && winners.contains_key(key)
        });
        if literal
            || (!pair.is_empty() && !regexes.is_empty() && {
                #[cfg(all(test, not(feature = "single-thread")))]
                if let Some(on_selector) = super::removeparam_tests::ON_SELECTOR.take() {
                    on_selector();
                }
                let normalized = normalized_pair(pair);
                regexes.iter().any(|re| re.is_match(&normalized))
            })
        {
            changed = true;
            continue;
        }
        output.push(separator);
        output.push_str(pair);
        separator = '&';
    }
    if !changed {
        return None;
    }
    if output.len() == base.len() + 1 {
        output.truncate(base.len());
    }
    output.push_str(&url[end..]);
    Some(output)
}
