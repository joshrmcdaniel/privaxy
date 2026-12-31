//! This file contains the implementation of network filter matching logic for a filtering system.
//! It provides functions to check if a given network request matches specific filter patterns based
//! on various criteria, including hostname anchoring, pattern matching, and regular expressions.
//! The file also handles domain-specific options and ensures that requests are filtered according
//! to their type, protocol, and party (first-party or third-party). The code is designed to
//! efficiently determine if a request should be blocked or allowed based on the defined filters.

use memchr::memmem;

use crate::filters::filter_data_context::DomainId;
use crate::filters::network::{NetworkFilterMask, NetworkFilterMaskHelper};
use crate::flatbuffers::containers::sorted_index::SortedIndex;
use crate::regex_manager::UrlPatternMatcher;
use crate::request;
use crate::utils;

/// Index within `hostname` of the occurrence of `filter_hostname` that
/// hostname-anchors a filter, i.e. one that starts at the beginning of
/// `hostname` or after a `.`, and ends at the end of `hostname` or before a
/// `.` — or, when `hostname_is_regex` is set (the filter hostname contains a
/// `*`), ends anywhere. Returns `None` when there is no such occurrence.
///
/// `memmem` returns the first hit, which may sit inside a longer label, so
/// later hits are checked too. The rightmost valid hit is the one nearest the
/// end of the host, which is where the rest of the pattern is applied; a
/// wildcard consumes the middle, so the leftmost hit is kept.
fn anchored_hostname_index(
    filter_hostname: &str,
    hostname: &str,
    hostname_is_regex: bool,
) -> Option<usize> {
    let filter_hostname_len = filter_hostname.len();
    let hostname_len = hostname.len();
    if filter_hostname_len == 0 || filter_hostname_len > hostname_len {
        return None;
    }
    if filter_hostname_len == hostname_len {
        return if filter_hostname == hostname {
            Some(0)
        } else {
            None
        };
    }

    let hostname_bytes = hostname.as_bytes();
    let mut search_from = 0;
    let mut found = None;
    while search_from + filter_hostname_len <= hostname_len {
        let Some(rel) = memmem::find(&hostname_bytes[search_from..], filter_hostname.as_bytes())
        else {
            break;
        };
        let match_index = search_from + rel;
        if hostname_label_anchored(filter_hostname, hostname, match_index, hostname_is_regex) {
            if hostname_is_regex {
                return Some(match_index);
            }
            found = Some(match_index);
        }
        search_from = match_index + 1;
    }
    found
}

/// Whether the occurrence of `filter_hostname` at `match_index` within
/// `hostname` lies on hostname label boundaries: preceded by the start of the
/// hostname or a `.`, and followed by the end of the hostname or a `.`. A
/// filter hostname followed by a wildcard (`hostname_is_regex`) may end
/// anywhere.
fn hostname_label_anchored(
    filter_hostname: &str,
    hostname: &str,
    match_index: usize,
    hostname_is_regex: bool,
) -> bool {
    let filter_hostname_len = filter_hostname.len();
    let hostname_bytes = hostname.as_bytes();
    let left_ok = match_index == 0
        || filter_hostname.starts_with('.')
        || hostname_bytes[match_index - 1] == b'.';
    let right_ok = match_index + filter_hostname_len == hostname.len()
        || hostname_is_regex
        || filter_hostname.ends_with('.')
        || hostname_bytes[match_index + filter_hostname_len] == b'.';
    left_ok && right_ok
}

/// Match the tail at the parsed authority, including the case-sensitive URL.
/// Ordinary rules with an empty hostname (e.g. `||/pattern`) search the full URL.
fn get_url_after_hostname<'a>(
    request: &'a request::Request,
    case_sensitive: bool,
    rel: usize,
    filter_hostname: &str,
) -> Option<&'a str> {
    if filter_hostname.is_empty() {
        return Some(request.get_url(case_sensitive));
    }
    request.after_hostname(case_sensitive, rel + filter_hostname.len())
}

/// Handle hostname anchored filters, given 'hostname' from ||hostname and
/// request's hostname, check if there is a match. This is tricky because
/// filters authors rely and different assumption. We can have prefix of suffix
/// matches of anchor.
fn is_anchored_by_hostname(filter_hostname: &str, hostname: &str, hostname_is_regex: bool) -> bool {
    // Corner-case, if `filterHostname` is empty, then it's a match
    filter_hostname.is_empty()
        || anchored_hostname_index(filter_hostname, hostname, hostname_is_regex).is_some()
}

// pattern
fn check_pattern_plain_filter_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if filters.len() == 0 {
        return true;
    }

    let request_url = request.get_url(mask.match_case());
    filters.any(|f| memmem::find(request_url.as_bytes(), f.as_bytes()).is_some())
}

// pattern|
fn check_pattern_right_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if filters.len() == 0 {
        return true;
    }
    let request_url = request.get_url(mask.match_case());
    filters.any(|f| request_url.ends_with(f))
}

// |pattern
fn check_pattern_left_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if filters.len() == 0 {
        return true;
    }
    let request_url = request.get_url(mask.match_case());
    filters.any(|f| request_url.starts_with(f))
}

// |pattern|
fn check_pattern_left_right_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if filters.len() == 0 {
        return true;
    }
    let request_url = request.get_url(mask.match_case());
    filters.any(|f| request_url == f)
}

// pattern*^
fn check_pattern_hostname_anchor_regex_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    filters: FiltersIter,
    hostname: Option<&'a str>,
    key: u64,
    request: &request::Request,
    matcher: &mut impl UrlPatternMatcher,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    let hostname = hostname.expect("hostname anchor must have a hostname");
    let hostname_is_regex = mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX);
    let Some(rel) = anchored_hostname_index(hostname, &request.hostname, hostname_is_regex)
        .or_else(|| hostname.is_empty().then_some(0))
    else {
        return false;
    };
    get_url_after_hostname(request, mask.match_case(), rel, hostname)
        .is_some_and(|tail| matcher.matches(mask, filters, key, tail))
}

// ||pattern|
fn check_pattern_hostname_right_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    filters: FiltersIter,
    hostname: Option<&'a str>,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    let hostname = hostname.expect("hostname anchor must have a hostname");
    let hostname_is_regex = mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX);
    if filters.len() == 0 && !hostname.is_empty() {
        // Test the label boundary at the suffix itself. An earlier whole
        // label cannot authorize a partial match inside the final label.
        // An explicit root dot on an ordinary filter remains significant.
        let host = request.hostname.as_str();
        let host = if hostname.ends_with('.') {
            host
        } else {
            host.strip_suffix('.').unwrap_or(host)
        };
        return host.strip_suffix(hostname).is_some_and(|prefix| {
            hostname_label_anchored(hostname, host, prefix.len(), hostname_is_regex)
        });
    }
    is_anchored_by_hostname(hostname, &request.hostname, hostname_is_regex)
        && check_pattern_right_anchor_filter(mask, filters, request)
}

// |||pattern|
fn check_pattern_hostname_left_right_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    hostname: Option<&'a str>,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    // Since this is not a regex, the filter pattern must follow the hostname
    // with nothing in between. So we extract the part of the URL following
    // after hostname and will perform the matching on it.

    let hostname_is_regex = mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX);
    hostname
        .as_ref()
        .map(|hostname| {
            let Some(rel) = anchored_hostname_index(hostname, &request.hostname, hostname_is_regex)
                // An empty filter hostname anchors anywhere.
                .or_else(|| hostname.is_empty().then_some(0))
            else {
                return false;
            };
            if filters.len() == 0 {
                return true;
            }
            let Some(url_after_hostname) =
                get_url_after_hostname(request, mask.match_case(), rel, hostname)
            else {
                return false;
            };
            filters.any(|f| {
                // Since it must follow immediatly after the hostname and be a suffix of
                // the URL, we conclude that filter must be equal to the part of the
                // url following the hostname.
                url_after_hostname == f
            })
        })
        .unwrap_or_else(|| unreachable!()) // no match if filter has no hostname - should be unreachable
}

// ||pattern + left-anchor => This means that a plain pattern needs to appear
// exactly after the hostname, with nothing in between.
fn check_pattern_hostname_left_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    hostname: Option<&'a str>,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    let hostname_is_regex = mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX);
    hostname
        .as_ref()
        .map(|hostname| {
            let Some(rel) = anchored_hostname_index(hostname, &request.hostname, hostname_is_regex)
                // An empty filter hostname anchors anywhere.
                .or_else(|| hostname.is_empty().then_some(0))
            else {
                return false;
            };
            if filters.len() == 0 {
                return true;
            }
            let Some(url_after_hostname) =
                get_url_after_hostname(request, mask.match_case(), rel, hostname)
            else {
                return false;
            };
            filters.any(|f| {
                // Since this is not a regex, the filter pattern must follow the hostname
                // with nothing in between. So we extract the part of the URL following
                // after hostname and will perform the matching on it.
                url_after_hostname.starts_with(f)
            })
        })
        .unwrap_or_else(|| unreachable!()) // no match if filter has no hostname - should be unreachable
}

// ||pattern
fn check_pattern_hostname_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    hostname: Option<&'a str>,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    let hostname_is_regex = mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX);
    hostname
        .as_ref()
        .map(|hostname| {
            let Some(rel) = anchored_hostname_index(hostname, &request.hostname, hostname_is_regex)
                // An empty filter hostname anchors anywhere.
                .or_else(|| hostname.is_empty().then_some(0))
            else {
                return false;
            };
            if filters.len() == 0 {
                return true;
            }
            let Some(url_after_hostname) =
                get_url_after_hostname(request, mask.match_case(), rel, hostname)
            else {
                return false;
            };
            filters.any(|f| {
                // Filter hostname does not necessarily have to be a full, proper hostname, part of it can be lumped together with the URL
                url_after_hostname.contains(f)
            })
        })
        .unwrap_or_else(|| unreachable!()) // no match if filter has no hostname - should be unreachable
}

/// Efficiently checks if a certain network filter matches against a network
/// request.
pub fn check_pattern<'a, FiltersIter>(
    mask: NetworkFilterMask,
    filters: FiltersIter,
    hostname: Option<&'a str>,
    key: u64,
    request: &request::Request,
    matcher: &mut impl UrlPatternMatcher,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if mask.is_hostname_anchor() {
        if mask.is_regex() {
            check_pattern_hostname_anchor_regex_filter(
                mask, filters, hostname, key, request, matcher,
            )
        } else if mask.is_right_anchor() && mask.is_left_anchor() {
            check_pattern_hostname_left_right_anchor_filter(mask, filters, hostname, request)
        } else if mask.is_right_anchor() {
            check_pattern_hostname_right_anchor_filter(mask, filters, hostname, request)
        } else if mask.is_left_anchor() {
            check_pattern_hostname_left_anchor_filter(mask, filters, hostname, request)
        } else {
            check_pattern_hostname_anchor_filter(mask, filters, hostname, request)
        }
    } else if mask.is_regex() || mask.is_complete_regex() {
        matcher.matches(mask, filters, key, request.get_url(mask.match_case()))
    } else if mask.is_left_anchor() && mask.is_right_anchor() {
        check_pattern_left_right_anchor_filter(mask, filters, request)
    } else if mask.is_left_anchor() {
        check_pattern_left_anchor_filter(mask, filters, request)
    } else if mask.is_right_anchor() {
        check_pattern_right_anchor_filter(mask, filters, request)
    } else {
        check_pattern_plain_filter_filter(mask, filters, request)
    }
}

#[inline]
pub fn check_options(mask: NetworkFilterMask, request: &request::Request) -> bool {
    // We first check requests based on type, protocol and party. This is really
    // cheap and should be done first.
    mask.check_cpt_allowed(&request.request_type)
        && (mask.first_party() || request.is_third_party)
        && (mask.third_party() || !request.is_third_party)
        && (!request.is_https || mask.for_https())
        && (!request.is_http || mask.for_http())
        && NetworkFilterMask::check_method_allowed(mask, request.method.as_ref())
}

#[inline]
pub fn check_included_domains_mapped<'a>(
    opt_domains: Option<impl SortedIndex<DomainId> + Copy>,
    hostname_ids: impl FnOnce() -> Option<&'a [DomainId]>,
) -> bool {
    // Hostname must be among these domains to match
    if let Some(included_domains) = opt_domains {
        if let Some(ids) = hostname_ids() {
            if ids
                .iter()
                .all(|id| !utils::bin_lookup(included_domains, *id))
            {
                return false;
            }
        } else {
            // If there are domain restrictions but no hostname, we can't apply the rule
            return false;
        }
    }
    true
}

#[inline]
pub fn check_excluded_domains_mapped<'a>(
    opt_not_domains: Option<impl SortedIndex<DomainId> + Copy>,
    hostname_ids: impl FnOnce() -> Option<&'a [DomainId]>,
) -> bool {
    if let Some(excluded_domains) = opt_not_domains {
        if let Some(ids) = hostname_ids() {
            if ids
                .iter()
                .any(|id| utils::bin_lookup(excluded_domains, *id))
            {
                return false;
            }
        } else {
            // If there are domain restrictions but no hostname
            // (i.e. about:blank for source), apply the rule anyway.
            return true;
        }
    }

    true
}

#[cfg(test)]
#[path = "../../tests/unit/filters/network_matchers.rs"]
mod unit_tests;
