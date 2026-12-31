//! Holds the implementation of [NetworkFilterList] and related functionality.

use std::fmt;

use flatbuffers::ForwardsUOffset;

use crate::filters::fb_network::FlatNetworkFilter;
use crate::filters::filter_data_context::{FilterDataContext, RequestContext};
use crate::filters::flatbuffer_generated::fb;
use crate::filters::network::{NetworkFilterMask, NetworkMatchable};
use crate::flatbuffers::containers::flat_multimap::FlatMultiMapView;
use crate::flatbuffers::unsafe_tools::{ScalarIndex, fb_vector_to_index};
use crate::regex_manager::RegexManager;
use crate::sourcemap::FilterRuleDebugInfo;
use crate::utils::{Hash, ShortHash, to_short_hash};

/// Holds relevant information from a single matching network filter rule as a result of querying a
/// [NetworkFilterList] for a given request.
pub(crate) struct CheckResult {
    pub filter_mask: NetworkFilterMask,
    pub modifier_option: Option<String>,
    pub debug_data: Option<FilterRuleDebugInfo>,
}

impl From<FlatNetworkFilter<'_>> for CheckResult {
    fn from(filter: FlatNetworkFilter<'_>) -> Self {
        Self {
            filter_mask: filter.mask,
            modifier_option: filter.modifier_option().map(str::to_owned),
            debug_data: filter.get_rule_debug_info(),
        }
    }
}

impl fmt::Display for CheckResult {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        if let Some(ref debug_data) = self.debug_data {
            write!(f, "{debug_data}")
        } else {
            write!(f, "{}", self.filter_mask)
        }
    }
}

/// Internal structure to keep track of a collection of network filters.
pub(crate) struct NetworkFilterList<'a> {
    pub(crate) list: fb::NetworkFilterList<'a>,
    pub(crate) filter_data_context: &'a FilterDataContext,
}

type FlatNetworkFilterMap<'a> = FlatMultiMapView<
    'a,
    ShortHash,
    ForwardsUOffset<fb::NetworkFilter<'a>>,
    ScalarIndex<'a, ShortHash>,
>;

impl NetworkFilterList<'_> {
    pub fn get_filter_map(&self) -> FlatNetworkFilterMap<'_> {
        let filters_list = &self.list;
        FlatNetworkFilterMap::new(
            fb_vector_to_index(filters_list.filter_map_index()),
            filters_list.filter_map_values(),
        )
    }

    pub fn get_opt_domains_map(&self) -> FlatNetworkFilterMap<'_> {
        FlatNetworkFilterMap::new(
            fb_vector_to_index(self.list.opt_domains_map_index()),
            self.list.opt_domains_map_values(),
        )
    }

    pub fn get_opt_to_domains_map(&self) -> FlatNetworkFilterMap<'_> {
        FlatNetworkFilterMap::new(
            fb_vector_to_index(self.list.opt_to_domains_map_index()),
            self.list.opt_to_domains_map_values(),
        )
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.list.filter_map_index().is_empty()
            && self.list.opt_domains_map_index().is_empty()
            && self.list.opt_to_domains_map_index().is_empty()
    }

    /// Returns the first found filter, if any, that matches the given request. The backing storage
    /// has a non-deterministic order, so this should be used for any category of filters where a
    /// match from each would be functionally equivalent. For example, if two different exception
    /// filters match a certain request, it doesn't matter _which_ one is matched - the request
    /// will be excepted either way.
    pub fn check(
        &self,
        ctx: &RequestContext,
        regex_manager: &mut RegexManager,
    ) -> Option<CheckResult> {
        let mut found = None;
        self.visit_matches(ctx, regex_manager, |filter| {
            found = Some(filter.into());
            true
        });
        found
    }

    /// Returns _all_ filters that match the given request. This should be used for any category of
    /// filters where a match from each may carry unique information. For example, if two different
    /// `$csp` filters match a certain request, they may each carry a distinct CSP directive, and
    /// each directive should be combined for the final result.
    pub fn check_all(
        &self,
        ctx: &RequestContext,
        regex_manager: &mut RegexManager,
    ) -> Vec<CheckResult> {
        let mut filters = Vec::new();
        self.visit_matches(ctx, regex_manager, |filter| {
            filters.push(filter.into());
            false
        });
        filters
    }

    /// Visit matching rules in the same bucket order for all network lists.
    /// Response selectors can borrow values directly, avoiding allocation of a
    /// debug record and two strings for every hit on a repeated URL token.
    /// Returns true when the visitor requested an early stop.
    pub(crate) fn visit_matches(
        &self,
        ctx: &RequestContext,
        regex_manager: &mut RegexManager,
        mut on_match: impl FnMut(FlatNetworkFilter<'_>) -> bool,
    ) -> bool {
        self.visit_candidates(ctx, &ctx.request.request_tokens, |filter| {
            filter.matches(ctx, regex_manager) && on_match(filter)
        })
    }

    /// Let bounded modifiers charge a candidate before matching its scope.
    pub(crate) fn visit_candidates(
        &self,
        ctx: &RequestContext,
        url_tokens: &[Hash],
        mut candidate: impl FnMut(FlatNetworkFilter<'_>) -> bool,
    ) -> bool {
        if self.is_empty() {
            return false;
        }
        let request = ctx.request;
        let mut visit = |map, tokens| self.visit_bucket(&map, tokens, &mut candidate);
        visit(
            self.get_opt_domains_map(),
            request.source_hostname_hashes.as_deref().unwrap_or(&[]),
        ) || visit(
            self.get_opt_to_domains_map(),
            request.hostname_hashes.as_deref().unwrap_or(&[]),
        ) || visit(self.get_filter_map(), url_tokens)
    }

    fn visit_bucket(
        &self,
        filter_map: &FlatNetworkFilterMap<'_>,
        tokens: &[Hash],
        candidate: &mut impl FnMut(FlatNetworkFilter<'_>) -> bool,
    ) -> bool {
        for token in tokens {
            if let Some(iter) = filter_map.get(to_short_hash(*token)) {
                for fb_filter in iter {
                    let filter = FlatNetworkFilter::new(&fb_filter, self.filter_data_context);

                    if candidate(filter) {
                        return true;
                    }
                }
            }
        }
        false
    }
}
