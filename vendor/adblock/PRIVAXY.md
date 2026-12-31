# Privaxy patch for adblock 0.14.0

The workspace patches crates.io to use this directory. The base is the
[0.14.0 crate](https://crates.io/crates/adblock/0.14.0) at
[commit c69c815](https://github.com/brave/adblock-rust/tree/c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9).
The archive SHA-256 is
`1422320b57de88fa31bc1ffcecc2ef36cc10ed0b999d233ba9e300dd6ac32b47`.
The upstream [MPL-2.0 license](LICENSE) applies.

## Changes to review on upgrade

- `lists::parse_filter_detailed` reports the first failure with a borrowed
  option token. Combined options use canonical names after alias resolution.
  Treat the token as untrusted input. Privaxy's [offline diagnostics](../../docs/cli.md#diagnosing-filter-rules)
  allowlist public spellings. The ordinary parser keeps its existing error types.
- `Engine::new_with_filter_set_reporting` reports each rejection once during
  compilation. It keeps accepted rule locations and source counts, and omits
  the optional rejected-text vector. The ordinary constructor still supports
  debug snapshots containing rejected lines. Both use the same schema and
  version. The round-trip test checks both paths.
- FlatBuffers stores numeric indexes in little-endian order. On big-endian
  targets the token and domain lookups use the vector's scalar reader for
  each comparison. Little-endian hosts retain the borrowed slice. The bytes
  on disk are unchanged. The [MIPS deployment check](../../privaxy/tests/check_mips.sh)
  verifies actual blocking, forwarding and scoped rules after a list update.
- [PR #746](https://github.com/brave/adblock-rust/pull/746) supplies the
  approach for parsing `$replace`, a separate network index, deterministic
  ordering and exceptions. [PR #767](https://github.com/brave/adblock-rust/pull/767)
  adds the per-list permission mask to serialized filters. These proposals
  were unmerged when ported. The local implementation uses 0.14's
  `RequestContext` and domain indexes. The permission field follows the
  existing debug fields in both the schema and generated bindings. The
  private format byte `0x95` rejects incompatible caches. A `0x94` index
  can omit ordinary blocks or exceptions with a leading literal `]` and a
  dollar in a regex character class.
  Rebuild compiled snapshots from the original lists.
- `Engine::get_response_actions` returns shared, precompiled values.
  Each modifier has a dedicated index with pattern fusion disabled. Both
  indexes use the network matcher, including the source domain, method,
  party and type constraints. The visitor borrows matches so repeated
  URL tokens do not allocate duplicate rule strings. Ordinary blocking,
  redirection (including `$rewrite`) and parameter removal remain independent.
- `ParseOptions::permissions` supplies the list's grants.
  `ParseOptions::response_permissions` can reject unauthorized actions before
  compilation. The query checks all required bits again, even with debug
  data disabled. Exceptions can only suppress actions and are permitted
  from any source. Privaxy passes the same policy at both points.
- `filters/response.rs` compiles the supported Rust regex and capture
  templates and parses the `$jsonprune` paths. A literal slash in either
  field must be escaped. The proposed `$replace=json:` and `jsonl:` forms,
  JavaScript-only regex features and `badfilter` on a response rule are
  rejected. See the [syntax, ordering and HTTP limits](../../README.md#response-body-filters).
  The crate does no HTTP processing.

## Query parameter removal

[Privaxy's supported syntax](../../README.md#removing-query-parameters)
includes literal and regex selectors, whole-query removal, named and blanket
exceptions, and `important`. The parser checks each potential modifier
boundary before reading the modifier's contents. After the delimiter, the
modifier parser consumes its own expression. A malformed expression rejects
the rule even if a later dollar sign looks like the start of ordinary options.

In a slash-delimited URL regex, a dollar is literal when escaped or inside
a character class that closes before the candidate modifier. The parser
tracks escapes and class depth from left to right. As in Rust regexes,
`]` is a literal immediately after `[` or `[^`. A closing bracket in
the modifier payload cannot complete a class in the URL pattern.
An end anchor followed by `|` or `)` leaves commas in the next alternative
inside the regex. Literal query prefixes can contain
`?$removeparam=id` or `&$removeparam=id` when a separate option list
follows. The value must satisfy the literal key grammar. This exception
does not apply to regex selectors or comma-separated options. The parser
finds the first query delimiter once per pass and compares its position
with each potential option separator.

Keep the dedicated `RemoveParam` index ahead of ordinary exceptions and
leave its pattern optimizer disabled. Source and destination domains use the same
ASCII case normalization for domain resolution, token selection and match-time
lookup. Query rewrites retain the original authority. Parsing and snapshot
restoration reject query hostname anchors that normalize to an empty name.
For a terminal hostname anchor the suffix itself must begin at a label
boundary, even when the name occurs more than once.

- The `domain`, `from` and `to` options accept underscores in hostnames and
  bracketed IPv6 addresses without ports. Domain hashes, IDs and rule
  identities use the same canonical IPv6 spelling. Party checks compare
  IP addresses by value and DNS names by registrable domain. Keep the
  original hostname length when locating the path in a request.
- Path matching uses the parsed hostname offset. Preparsed requests locate
  the host inside the authority and skip user information. The query
  [authority matcher](src/filters/removeparam/authority.rs) retains a leading
  `*.` and explicit numeric port in the canonical rule identity. It compares
  subdomain labels, IPv6 addresses and effective ports before matching the
  path. Never index a query rule by an optional default port or by the text
  of an IPv6 address, which may have a different spelling in the request.
- `lists::FilterParser` shares up to 128 distinct active regex selectors
  across the engine. When the input could exceed that capacity, the parser
  identifies disabled actions and reserves custom selectors first. The
  preliminary pass checks the parsed `badfilter` option before registering a
  selector. A matching word in the URL or regex has no effect on admission.
  Real directives reuse the parser's validation cache. Other
  lists use a stable order by list text for admission only. Within each
  list, the first eligible actions get the slots. The actual matching
  indexes and source diagnostics keep the original list order. Exceptions
  and `badfilter` directives need no slot. An action with only public
  suffixes in `to` and no independent index key is rejected before
  allocation. The daemon logs the aggregate number of actions rejected for
  capacity and the per-list breakdown. Invalid expressions retain their
  validation error even when all slots are occupied. A temporary cache
  holds up to 128 validation results for inactive, invalid and excess
  selectors. It clears on the next insertion when full. Compiled programs
  for active selectors remain available throughout the load. Snapshot
  restoration also skips repeated references to a single filter from
  domain buckets.
- [Selector validation](src/filters/removeparam/selector.rs) checks the
  syntax tree before simplification. It accepts an ASCII subset, including
  groups, alternation, ordinary character classes and the `i` flag. It
  rejects patterns that match the empty string, nested repetitions, counts
  over 32 and expressions over 256 expanded atoms. Source length and syntax
  nesting are limited to 512 bytes and 32 levels. The matcher compares
  bytes of the normalized pair with ASCII case folding and word boundaries.
  Full URL regex scopes and URL patterns with backslashes are unsupported
  on query modifiers. Escapes within selectors have their own grammar.
- Selector searches use a precompiled forward DFA with no fallback engine.
  The builder limits the NFA and DFA to 64 KiB each and determinization
  workspace to 256 KiB per expression. These are compiler settings. Total
  process memory also includes other allocations.
- The matcher releases the shared regex manager before resolving any query
  rules. [Wildcard URL scopes](src/filters/removeparam/scope.rs) match
  literal bytes, `*` and `^` directly. All scopes share 1,048,576 steps
  per request, including retries. A trailing wildcard before `|` consumes
  the remaining URL. No URL regex is compiled for a query rule.
- The builder counts eligible URL keys across all surviving query rules
  before picking the least frequent key for each. Reordering lists cannot
  change which wildcard candidates consume the request budget.
- An asterisk in a URL is a separator. In a pattern it is a wildcard, so
  adjacent partial words cannot serve as index keys. Query lookup uses ASCII
  word boundaries and visits each URL bucket once. When the 256-slot
  buffer fills, a bounded vector preserves all distinct buckets in
  first-seen order through the first 4,096 words. Both ordinary and
  query matching use that scan on ASCII requests. Query matching rescans
  non-ASCII input with the same 4,096-token limit before deduplication.
  A truncated scan cancels query edits. On longer URLs with asterisks,
  ordinary filters also retain up to 255 original lookup keys from the
  tokenizer that skips words next to asterisks.
- Query matching visits at most 1,024 candidates,
  including nonmatches, and accumulates at most 64 KiB of matched selector
  text. Before running regexes, multiply the active regex count by the
  number of fields and separately by the query byte length plus one. The
  limits are 4,096 calls and 128 KiB of input. Exceeding a request limit
  cancels the entire edit so a partial result cannot lose exemptions.
- Rebuild private engine snapshots from text when upgrading. The version
  and target fields reject older readers and mismatched pointer widths or
  byte orders. The lookup tables depend on native-width hashes. A failed
  selector restore aborts the load before replacing the previous engine.
  The downloaded lists, configuration and HTTP interfaces are unchanged.

Run the latency probe on the intended hardware after a matcher upgrade.
It reports 500 warm selector checks per case, 31 first requests against
800 wildcard scopes with a concurrent script check, and 20 snapshot loads
per rule category. Ordinary tests pause each query stage in turn and require
an unrelated blocking check to finish before resuming.

```sh
cargo test --release --manifest-path vendor/adblock/Cargo.toml --no-default-features \
  --features embedded-domain-resolver,full-regex-handling,debug-info,content-blocking \
  --lib query_selector_latency -- --ignored --nocapture
```

## Upstream regression tests

The crates.io archive excludes the external test tree. This copy restores
the self-contained unit modules, the mock regex clock and the `legacy_harness`,
`matching` and `simple_use` integration tests from the same [upstream commit](https://github.com/brave/adblock-rust/tree/c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9/tests).
The matching tests read the original 8,276 request fixtures from
`tests/matching-test-requests.json.gz` and exercise individual rules and
the full engine. The decompressed JSON matches upstream byte for byte.

The serialization test expects the patched format's hash and a separate
test checks rejection of stock 0.14.0 caches. A small rule set replaces
the full Brave list for the cache version test. Tests requiring bulk filter
lists, external resources or release benchmarks remain outside this copy.
The upstream `fast_hash_matches_ts` test remains ignored. Test dependencies
are local to this manifest. The workspace lockfile controls Privaxy builds.

## Verification

Run the patched crate tests from the repository root. The crate is outside
the workspace members so its default single-thread feature stays off in
Privaxy builds.

```sh
cargo test --manifest-path vendor/adblock/Cargo.toml --no-default-features \
  --features embedded-domain-resolver,full-regex-handling,debug-info,content-blocking
cargo fmt --manifest-path vendor/adblock/Cargo.toml -- --check
cargo test -p privaxy
```

The engine tests cover permission combinations, serialized snapshots,
exception scope, malformed modifiers and reuse of compiled actions. Privaxy
tests apply the selected actions to local HTTP and HTTPS responses and
exercise live list updates with an isolated server.
