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
  private format byte `0x8b` prevents loading stock caches with different
  indexes.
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
