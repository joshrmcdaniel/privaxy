//! Structures to store network filters to flatbuffer

use std::collections::{HashMap, HashSet};

use flatbuffers::WIPOffset;

use crate::filters::fb_builder::EngineFlatBuilder;
use crate::filters::fb_network::NO_SOURCE_LINE_INFO;
use crate::filters::filter_data_context::DomainId;
use crate::filters::network::{FilterTokens, NetworkFilter};
use crate::filters::token_selector::TokenSelector;
use crate::utils::TokensBuffer;

use crate::filters::network::NetworkFilterMaskHelper;
use crate::flatbuffers::containers::flat_multimap::FlatMultiMapBuilder;
use crate::flatbuffers::containers::flat_serialize::{FlatBuilder, FlatSerialize};
use crate::optimizer;
use crate::utils::{Hash, ShortHash, domain_key, to_short_hash};

use super::flat::fb;

pub(crate) enum NetworkFilterListId {
    Csp = 0,
    Exceptions = 1,
    Importants = 2,
    Redirects = 3,
    RemoveParam = 4,
    Filters = 5,
    GenericHide = 6,
    Replace = 7,
    JsonPrune = 8,
    Size = 9,
}

struct NetworkFilterFlatEntry<'a> {
    filter: WIPOffset<fb::NetworkFilter<'a>>,
    id: Hash,
}

#[derive(Debug, Clone)]
pub(crate) struct NetworkFilterDebugData {
    pub(crate) source_index: u32,
    pub(crate) line_number: u32,
}

impl Default for NetworkFilterDebugData {
    fn default() -> Self {
        Self {
            source_index: NO_SOURCE_LINE_INFO,
            line_number: NO_SOURCE_LINE_INFO,
        }
    }
}

struct NetworkFilterListBuilder<'a, 'f> {
    filter_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
    opt_domains_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
    opt_to_domains_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
    token_frequencies: TokenSelector,
    query_entries: Vec<(NetworkFilterFlatEntry<'a>, Box<[Hash]>)>,
    filters_to_optimize: HashMap<ShortHash, Vec<NetworkFilter<'f>>>,
    tokens_buffer: TokensBuffer,
    optimize: bool,
}

pub(crate) struct NetworkRulesBuilder<'a, 'f> {
    lists: Vec<NetworkFilterListBuilder<'a, 'f>>,
    bad_filter_ids: HashSet<Hash>,
    response_ids: [HashSet<(Hash, u8)>; 2],
}

impl<'a, 'f> FlatSerialize<'a, EngineFlatBuilder<'a>>
    for (NetworkFilter<'f>, NetworkFilterDebugData)
{
    type Output = WIPOffset<fb::NetworkFilter<'a>>;

    fn serialize(
        (network_filter, debug_data): (NetworkFilter<'f>, NetworkFilterDebugData),
        builder: &mut EngineFlatBuilder<'a>,
    ) -> WIPOffset<fb::NetworkFilter<'a>> {
        let mut serialize_domains = |domains: &Option<Vec<&str>>| {
            domains.as_ref().map(|domains| {
                let mut ids: Vec<DomainId> = domains
                    .iter()
                    .map(|domain| builder.get_or_insert_unique_domain(&domain_key(domain)))
                    .collect();
                ids.sort_unstable();
                ids.dedup();
                FlatSerialize::serialize(ids, builder)
            })
        };
        let opt_domains = serialize_domains(&network_filter.opt_domains);
        let opt_not_domains = serialize_domains(&network_filter.opt_not_domains);
        let opt_to_domains = serialize_domains(&network_filter.opt_to_domains);
        let opt_not_to_domains = serialize_domains(&network_filter.opt_not_to_domains);

        let modifier_option = network_filter
            .modifier_option
            .map(|s| builder.create_string(s));

        let hostname = network_filter
            .hostname
            .as_ref()
            .map(|s| builder.create_string(s.as_ref()));

        let mut filter_iter = network_filter.filter.iter();
        let filter_count = filter_iter.len();

        // Use single_pattern for the common case of 0 or 1 patterns to avoid
        // the overhead of a FlatBuffers vector (extra table + offset indirection).
        let (single_pattern, multi_patterns) = if filter_count <= 1 {
            let single = filter_iter.next().map(|s| builder.create_string(s));
            (single, None)
        } else {
            (
                None,
                Some(FlatSerialize::serialize(
                    filter_iter.collect::<Vec<_>>(),
                    builder,
                )),
            )
        };

        let raw_line = network_filter
            .raw_line
            .as_ref()
            .map(|v| builder.create_string(v.as_ref()));

        fb::NetworkFilter::create(
            builder.raw_builder(),
            &fb::NetworkFilterArgs {
                mask: network_filter.mask.bits(),
                single_pattern,
                multi_patterns,
                modifier_option,
                opt_domains,
                opt_not_domains,
                opt_to_domains,
                opt_not_to_domains,
                hostname,
                permission: if network_filter.response_kind().is_some() {
                    network_filter.permission.to_bits()
                } else {
                    0
                },
                raw_line,
                source_index: debug_data.source_index,
                line_number: debug_data.line_number,
            },
        )
    }
}

impl<'a, 'f> NetworkFilterListBuilder<'a, 'f> {
    fn new(optimize: bool) -> Self {
        Self {
            filter_map_builder: FlatMultiMapBuilder::with_capacity(1024),
            opt_domains_map_builder: FlatMultiMapBuilder::with_capacity(256),
            opt_to_domains_map_builder: FlatMultiMapBuilder::with_capacity(256),
            token_frequencies: TokenSelector::new(1024),
            query_entries: Vec::new(),
            filters_to_optimize: HashMap::new(),
            tokens_buffer: TokensBuffer::default(),
            optimize,
        }
    }

    fn add_filter(
        &mut self,
        network_filter: NetworkFilter<'f>,
        debug_data: NetworkFilterDebugData,
        builder: &mut EngineFlatBuilder<'a>,
    ) {
        let multi_tokens = network_filter.get_tokens(&mut self.tokens_buffer);

        // `$to=` must not end up in a near-universal bucket. Skip the filter if:
        //  1) All its positive `$to=` destinations are too common (e.g. `$to=com`) and there is no
        //     more selective key (pattern/hostname tokens or `$domain=`/`$from=`);
        //  2) it has only excluded `$to=~` destinations and would land in the catch-all bucket.
        // Query rules have a dedicated index. Keep both sides of an
        // exemption even for an exclusion-only destination list.
        let broad = network_filter.unindexable_destination(&multi_tokens);
        let exclude_only = network_filter.opt_to_domains.is_none()
            && network_filter.opt_not_to_domains.is_some()
            && multi_tokens == FilterTokens::Empty;
        if broad || (exclude_only && !network_filter.is_removeparam()) {
            return;
        }

        let id = network_filter.get_id();

        if !self.optimize
            || !optimizer::is_filter_optimizable_by_patterns(&network_filter)
            || multi_tokens != FilterTokens::Empty
        {
            // Serialize now (even if it matches to a bad filter later);
            // Although store the id for later bad-filter pruning.
            let query = network_filter.is_removeparam();
            let filter = FlatSerialize::serialize((network_filter, debug_data), builder);
            match multi_tokens {
                FilterTokens::Empty => {
                    self.token_frequencies.record_usage(0);
                    self.filter_map_builder
                        .insert(0, NetworkFilterFlatEntry { filter, id });
                }
                FilterTokens::Other if query => {
                    self.query_entries.push((
                        NetworkFilterFlatEntry { filter, id },
                        self.tokens_buffer.as_slice().into(),
                    ));
                }
                FilterTokens::Other => {
                    let token = self
                        .token_frequencies
                        .select_least_used_token(self.tokens_buffer.as_slice());
                    self.token_frequencies.record_usage(token);
                    self.filter_map_builder
                        .insert(to_short_hash(token), NetworkFilterFlatEntry { filter, id });
                }
                FilterTokens::OptDomains => {
                    for token in &self.tokens_buffer {
                        self.opt_domains_map_builder
                            .insert(to_short_hash(*token), NetworkFilterFlatEntry { filter, id });
                    }
                }
                FilterTokens::OptToDomains => {
                    for token in &self.tokens_buffer {
                        self.opt_to_domains_map_builder
                            .insert(to_short_hash(*token), NetworkFilterFlatEntry { filter, id });
                    }
                }
            }
        } else {
            // Defer serialization to the optimizer (pattern map only).
            assert_eq!(multi_tokens, FilterTokens::Empty);

            self.token_frequencies.record_usage(0);
            self.filters_to_optimize
                .entry(0)
                .or_default()
                .push(network_filter.clone());
        }
    }

    // Query candidates share a request budget. Choosing a bucket from the
    // running counts would let list order decide which wildcards spend it.
    // Count the eligible keys of all surviving rules before choosing any.
    fn index_query_entries(&mut self, disabled: &HashSet<Hash>) {
        self.query_entries
            .retain(|(entry, _)| !disabled.contains(&entry.id));
        for (_, tokens) in &self.query_entries {
            for &token in tokens {
                self.token_frequencies.record_usage(token);
            }
        }
        for (entry, tokens) in self.query_entries.drain(..) {
            let token = self.token_frequencies.select_least_used_token(&tokens);
            self.filter_map_builder.insert(to_short_hash(token), entry);
        }
    }
}

impl<'a, 'f> NetworkRulesBuilder<'a, 'f> {
    pub fn new(optimize: bool) -> Self {
        let lists = (0..NetworkFilterListId::Size as usize)
            .map(|list_id| {
                // Don't optimize removeparam or response filters, since they can fuse filters
                // without respecting distinct modifier values.
                let optimize = optimize
                    && list_id != NetworkFilterListId::RemoveParam as usize
                    && list_id != NetworkFilterListId::Replace as usize
                    && list_id != NetworkFilterListId::JsonPrune as usize;
                NetworkFilterListBuilder::new(optimize)
            })
            .collect::<Vec<_>>();
        Self {
            lists,
            bad_filter_ids: HashSet::with_capacity(1024),
            response_ids: Default::default(),
        }
    }

    pub fn add_filter(
        &mut self,
        filter: NetworkFilter<'f>,
        debug_data: NetworkFilterDebugData,
        builder: &mut EngineFlatBuilder<'a>,
    ) {
        if filter.is_badfilter() {
            // Note: `get_id()` doesn't include BAD_FILTER bit.
            self.bad_filter_ids.insert(filter.get_id());
            return;
        }

        // Redirects are independent of blocking behavior.
        if filter.is_redirect() {
            self.add_filter_internal(
                filter.clone(),
                debug_data.clone(),
                NetworkFilterListId::Redirects,
                builder,
            );
        }
        type FilterId = NetworkFilterListId;

        let list_id: FilterId = if let Some(kind) = filter.response_kind() {
            let index = &mut builder.responses[kind as usize];
            let ids = &mut self.response_ids[kind as usize];
            if index.overflow || !ids.insert((filter.id, filter.permission.to_bits())) {
                return;
            }
            if ids.len() > super::response::MAX_RESPONSE_RULES {
                index.overflow = true;
                index.actions.clear();
                // Drop the whole index, including from serialized snapshots.
                self.lists[kind.list() as usize] = NetworkFilterListBuilder::new(false);
                return;
            }
            if let (Some(value), Some(action)) = (filter.modifier_option, &filter.response_action) {
                index
                    .actions
                    .entry(value.to_owned())
                    .or_insert_with(|| action.clone());
            }
            kind.list()
        } else if filter.is_csp() {
            FilterId::Csp
        } else if filter.is_removeparam() {
            FilterId::RemoveParam
        } else if filter.is_generic_hide() {
            FilterId::GenericHide
        } else if filter.is_exception() {
            FilterId::Exceptions
        } else if filter.is_important() {
            FilterId::Importants
        } else if (filter.is_redirect() && filter.also_block_redirect()) || !filter.is_redirect() {
            FilterId::Filters
        } else {
            return;
        };

        self.add_filter_internal(filter, debug_data, list_id, builder);
    }

    fn add_filter_internal(
        &mut self,
        network_filter: NetworkFilter<'f>,
        debug_data: NetworkFilterDebugData,
        list_id: NetworkFilterListId,
        builder: &mut EngineFlatBuilder<'a>,
    ) {
        self.lists[list_id as usize].add_filter(network_filter, debug_data, builder);
    }
}

impl<'a> FlatSerialize<'a, EngineFlatBuilder<'a>> for NetworkFilterFlatEntry<'a> {
    type Output = WIPOffset<fb::NetworkFilter<'a>>;

    fn serialize(
        value: Self,
        _builder: &mut EngineFlatBuilder<'a>,
    ) -> WIPOffset<fb::NetworkFilter<'a>> {
        value.filter
    }
}

impl<'a, 'f> FlatSerialize<'a, EngineFlatBuilder<'a>> for NetworkRulesBuilder<'a, 'f> {
    type Output =
        WIPOffset<flatbuffers::Vector<'a, flatbuffers::ForwardsUOffset<fb::NetworkFilterList<'a>>>>;

    fn serialize(value: Self, builder: &mut EngineFlatBuilder<'a>) -> Self::Output {
        let mut serialized_lists = vec![];

        for mut rule_list in value.lists {
            if !rule_list.filters_to_optimize.is_empty() {
                // Sort entries for deterministic iteration order.
                let mut optimizable_entries: Vec<_> =
                    rule_list.filters_to_optimize.drain().collect();
                optimizable_entries.sort_unstable_by_key(|(token, _)| *token);

                for (token, mut v) in optimizable_entries {
                    v.retain(|f| !value.bad_filter_ids.contains(&f.get_id()));
                    let optimized = optimizer::optimize(v);

                    for filter in optimized {
                        let id = filter.get_id();
                        let filter =
                            FlatSerialize::serialize((filter, Default::default()), builder);
                        rule_list
                            .filter_map_builder
                            .insert(token, NetworkFilterFlatEntry { filter, id });
                    }
                }
            }

            // Prune already-serialized entries that were cancelled by a $badfilter.
            rule_list
                .filter_map_builder
                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));
            rule_list
                .opt_domains_map_builder
                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));
            rule_list
                .opt_to_domains_map_builder
                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));

            rule_list.index_query_entries(&value.bad_filter_ids);
            let flat_filter_map =
                FlatMultiMapBuilder::finish(rule_list.filter_map_builder, builder);
            let flat_opt_domains_map =
                FlatMultiMapBuilder::finish(rule_list.opt_domains_map_builder, builder);
            let flat_opt_to_domains_map =
                FlatMultiMapBuilder::finish(rule_list.opt_to_domains_map_builder, builder);

            serialized_lists.push(fb::NetworkFilterList::create(
                builder.raw_builder(),
                &fb::NetworkFilterListArgs {
                    filter_map_index: Some(flat_filter_map.keys),
                    filter_map_values: Some(flat_filter_map.values),
                    opt_domains_map_index: Some(flat_opt_domains_map.keys),
                    opt_domains_map_values: Some(flat_opt_domains_map.values),
                    opt_to_domains_map_index: Some(flat_opt_to_domains_map.keys),
                    opt_to_domains_map_values: Some(flat_opt_to_domains_map.values),
                },
            ));
        }

        FlatSerialize::serialize(serialized_lists, builder)
    }
}
