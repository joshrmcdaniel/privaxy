//! Query URL scopes accept literal bytes, '*' and '^'. Match them directly
//! without allocating or compiling a regex on the request path.
use crate::filters::network::{NetworkFilterMask, NetworkFilterMaskHelper};
use crate::regex_manager::UrlPatternMatcher;

// Shared by every wildcard candidate for one request, including retries
// after partial matches of a long literal.
const MAX_STEPS: usize = 1 << 20;

pub(super) struct QueryScopes {
    remaining: usize,
    overflow: bool,
}

fn matches_byte(pattern: u8, byte: u8) -> bool {
    if pattern == b'^' {
        !byte.is_ascii_alphanumeric() && !matches!(byte, b'_' | b'-' | b'.' | b'%')
    } else {
        pattern == byte
    }
}

impl QueryScopes {
    pub(super) fn new() -> Self {
        Self {
            remaining: MAX_STEPS,
            overflow: false,
        }
    }

    pub(super) fn exhausted(&self) -> bool {
        self.overflow
    }

    fn wildcard(&mut self, pattern: &[u8], url: &[u8], left: bool, right: bool) -> bool {
        // An unanchored search starts with an implicit wildcard. Only the
        // last wildcard needs a retry point: it can absorb any extra bytes
        // an earlier wildcard would have consumed.
        let (mut p, mut u) = (0, 0);
        let mut retry = (!left).then_some((0, 0));
        while self.remaining > 0 {
            self.remaining -= 1;
            match pattern.get(p) {
                None if !right || u == url.len() => return true,
                Some(b'*') => {
                    p += 1;
                    retry = Some((p, u));
                    continue;
                }
                Some(b'^') if u == url.len() && p + 1 == pattern.len() => return true,
                Some(&byte) if url.get(u).is_some_and(|&c| matches_byte(byte, c)) => {
                    p += 1;
                    u += 1;
                    continue;
                }
                _ => {}
            }
            let Some((resume, start)) = retry else {
                return false;
            };
            if start == url.len() || (resume != 0 && url[start] == b'\n') {
                return false;
            }
            p = resume;
            u = start + 1;
            retry = Some((p, u));
        }
        self.overflow = true;
        false
    }
}

impl UrlPatternMatcher for QueryScopes {
    fn matches<'a, I>(&mut self, mask: NetworkFilterMask, mut filters: I, _: u64, url: &str) -> bool
    where
        I: Iterator<Item = &'a str> + ExactSizeIterator,
    {
        #[cfg(all(test, not(feature = "single-thread")))]
        if let Some(pause) = super::super::removeparam_tests::ON_SCOPE.take() {
            pause();
        }
        debug_assert!(!mask.is_complete_regex());
        filters.len() == 0
            || filters.any(|pattern| {
                self.wildcard(
                    pattern.as_bytes(),
                    url.as_bytes(),
                    mask.is_left_anchor(),
                    mask.is_right_anchor(),
                )
            })
    }
}

#[test]
fn wildcard_and_separator_semantics_agree_with_network_patterns() {
    for pattern in [
        "a^", "a^b", "a*b", "*a*b*", "ab*bc*d", "a^*b^", "^a?", "a.*b", "*a**b", "a*b*c^", "^",
        "a*$b", "a*?code=", "ab*ab^", "^foo*",
    ] {
        for (left, right) in [(false, false), (false, true), (true, false), (true, true)] {
            let ordinary =
                crate::regex_manager::compile_regex(std::iter::once(pattern), right, left, false);
            for url in [
                "", "a", "ab", "a/", "a*b", "a.b", "a_b", "a-b", "a%b", "aaab", "a.b!", "a?b",
                "a1b", "a=b/", "a*/b?", "/a?", "a$b", "xabbbcbd", "abcbd", "abc?", "ababa/",
                "a?code=", "*foo", "aabab?", "?foo123", "aababc?",
            ] {
                assert_eq!(
                    QueryScopes::new().wildcard(pattern.as_bytes(), url.as_bytes(), left, right),
                    ordinary.is_match(url),
                    "pattern {pattern:?}, url {url:?}, left {left}, right {right}",
                );
            }
        }
    }
}
