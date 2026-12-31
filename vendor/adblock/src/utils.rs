//! Common utilities used by the library. Some tests and benchmarks rely on this module having
//! public visibility.

#[cfg(target_pointer_width = "64")]
use seahash::hash;
#[cfg(target_pointer_width = "32")]
use seahash::reference::hash;

pub use arrayvec::ArrayVec;
use std::borrow::Cow;
use std::net::{IpAddr, Ipv6Addr};

pub(crate) fn bracketed_ipv6(host: &str) -> Option<Ipv6Addr> {
    host.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

pub(crate) fn ip_literal(host: &str) -> Option<IpAddr> {
    match host.as_bytes().first()? {
        b'[' => bracketed_ipv6(host).map(IpAddr::V6),
        b'0'..=b'9' => host
            .strip_suffix('.')
            .unwrap_or(host)
            .parse()
            .ok()
            .map(IpAddr::V4),
        _ => None,
    }
}

/// Canonical key for domain options, including equivalent IPv6 spellings.
/// The request's hostname retains its original length for URL offsets.
pub(crate) fn domain_key(domain: &str) -> Cow<'_, str> {
    if let Some(address) = bracketed_ipv6(domain) {
        Cow::Owned(format!("[{address}]"))
    } else {
        cow_ascii_lowercase(domain)
    }
}

pub(crate) fn cow_ascii_lowercase(s: &str) -> Cow<'_, str> {
    if s.as_bytes().iter().any(u8::is_ascii_uppercase) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

pub type Hash = u64;

// A smaller version of Hash that is used in serialized format.
// Shouldn't be used to compare strings with each other.
pub type ShortHash = u32;

#[inline]
pub fn fast_hash(input: &str) -> Hash {
    hash(input.as_bytes()) as Hash
}

#[inline]
pub fn to_short_hash(hash: Hash) -> ShortHash {
    hash as ShortHash
}

/// Characters that form a token. `%` is a separator so percent-encoded paths
/// like `%2Faymt%2Faa%2F%3F` yield interior tokens (`2faymt`, `2faa`) instead of
/// one last-token that `skip_last_token` would drop into the fallback bucket.
#[inline]
pub(crate) fn is_query_token(ch: char) -> bool {
    // Query wildcard scopes match separators bytewise with ASCII classes.
    ch.is_ascii_alphanumeric()
}

pub(crate) const TOKEN_CAPACITY: usize = 256;
/// Bound the longer scan when URL words fill the inline buffer.
pub(crate) const MAX_URL_TOKENS: usize = 4096;
/// A fixed-size array of hashes to avoid heap allocations.
pub(crate) type TokensBuffer = ArrayVec<Hash, TOKEN_CAPACITY>;

pub(crate) fn tokenize_filter_to(
    pattern: &str,
    is_allowed_code: fn(char) -> bool,
    skip_first_token: bool,
    skip_last_token: bool,
    tokens_buffer: &mut TokensBuffer,
) {
    let mut inside: bool = false;
    let mut start = 0;
    let mut preceding_ch: Option<char> = None; // Used to check if a '*' is not just before a token

    for (i, c) in pattern.char_indices() {
        if tokens_buffer.capacity() - tokens_buffer.len() <= 1 {
            return; // reserve one free slot for the zero token
        }
        if is_allowed_code(c) {
            if !inside {
                inside = true;
                start = i;
            }
        } else if inside {
            inside = false;
            // Should not be followed by '*'
            if (start != 0 || !skip_first_token)
                && i - start > 1
                && c != '*'
                && preceding_ch != Some('*')
            {
                let hash = fast_hash(&pattern[start..i]);
                tokens_buffer.push(hash);
            }
            preceding_ch = Some(c);
        } else {
            preceding_ch = Some(c);
        }
    }

    if !skip_last_token && inside && pattern.len() - start > 1 && (preceding_ch != Some('*')) {
        let hash = fast_hash(&pattern[start..]);
        tokens_buffer.push(hash);
    }
}

/// A literal '*' separates URL tokens. Only filter patterns use it to
/// suppress adjacent tokens that could match part of a longer word.
pub(crate) fn url_tokens(url: &str, allowed: fn(char) -> bool) -> impl Iterator<Item = Hash> + '_ {
    url.split(move |ch| !allowed(ch))
        .filter(|token| token.len() > 1)
        .map(fast_hash)
}

pub(crate) fn tokenize_to(pattern: &str, tokens_buffer: &mut TokensBuffer) {
    tokenize_filter_to(pattern, char::is_alphanumeric, false, false, tokens_buffer);
}

#[cfg(test)]
pub(crate) fn tokenize_filter(
    pattern: &str,
    skip_first_token: bool,
    skip_last_token: bool,
) -> Vec<Hash> {
    let mut tokens_buffer = TokensBuffer::default();
    tokenize_filter_to(
        pattern,
        char::is_alphanumeric,
        skip_first_token,
        skip_last_token,
        &mut tokens_buffer,
    );
    tokens_buffer.into_iter().collect()
}

pub(crate) fn bin_lookup<T: Ord>(
    arr: impl crate::flatbuffers::containers::sorted_index::SortedIndex<T>,
    elt: T,
) -> bool {
    crate::flatbuffers::containers::flat_set::FlatSetView::new(arr).contains(elt)
}

#[cfg(test)]
#[path = "../tests/unit/utils.rs"]
mod unit_tests;
