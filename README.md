<div align="center">
  <img src="https://user-images.githubusercontent.com/45085843/146658168-a4770cf5-e1b1-40e6-8931-ffc64d3d4936.png">

  <h1>Privaxy</h1>

  <p>
    <strong>Next generation tracker and advertisement blocker</strong>
  </p>
</div>

**A fork of [privaxy](https://github.com/Barre/privaxy)**

This reverts it back to [v0.3.1](https://github.com/Barre/privaxy/tree/v0.3.1), adding more
features, dependency updates, an improved UI, and server-friendly configuration options.


## Table of Contents

- [About](#about)
  - [Compared to DNS-based blockers (Pi-hole, AdGuard Home)](#compared-to-dns-based-blockers-pi-hole-adguard-home)
- [Features](#features)
- [Installation](#installation)
  - [Debian/Ubuntu](#debianubuntu)
  - [RHEL/Fedora/Rocky](#rhelfedorarocky)
  - [MIPS](#mips)
  - [Docker](#docker)
  - [From source](#from-source)
  - [Docker Compose](#docker-compose)
- [Headless operation](#headless-operation)
  - [Local administration](#local-administration)
  - [CLI reference and automation](docs/cli.md)
  - [Resource measurements, upgrades and rollback](docs/phase-6-deployment.md)
  - [PAC and WPAD on the proxy port](#pac-and-wpad-on-the-proxy-port)
- [Setup](#setup)
  - [First-run web UI](#1-first-run-web-ui)
  - [Install the root CA on your client devices](#2-install-the-root-ca-on-your-client-devices)
  - [Point clients at the proxy](#3-point-clients-at-the-proxy)
  - [Cert-pinned hosts (exclusions)](#4-cert-pinned-hosts-exclusions)
  - [Filter only selected hosts (inclusions)](#5-filter-only-selected-hosts-inclusions)
  - [HTTP CONNECT and proxy chaining](#6-http-connect-and-proxy-chaining)
  - [Persistent statistics and privacy](#7-persistent-statistics-and-privacy)
- [Screenshots](#screenshots)
- [Acknowledgements](#acknowledgements)

## About

Privaxy is a MITM HTTP(s) proxy that sits in between HTTP(s) talking applications, such as a web browser and HTTP servers, such as those serving websites.

**This app sees all your plaintext, run it on hardware you trust. DO NOT FACE THIS PUBLICLY**

By establishing a two-way tunnel between both ends, Privaxy is able to block network requests based on URL patterns and to inject scripts as well as styles into HTML documents.

Operating at a lower level, Privaxy is both more efficient as well as more streamlined than browser add-on-based blockers. A single instance of Privaxy on a small virtual machine, server or even, on the same computer as the traffic is originating from, can filter thousands of requests per second while requiring a very small amount of memory.

Privaxy is not limited by the browser’s APIs and can operate with any HTTP traffic, not only the traffic flowing from web browsers.

### Compared to DNS-based blockers (Pi-hole, AdGuard Home)

DNS sinkholes can only answer "is this whole domain allowed or not?". Because
Privaxy works at the HTTP layer instead of the DNS layer, it can do things a
DNS blocker fundamentally cannot:

- **Block by full URL, not just domain** — individual paths and query strings
  can be blocked, so first-party and same-domain ads/trackers (served off a
  domain you otherwise need) are reachable targets.
- **Cosmetic filtering** — hide page elements and inject uBlock Origin-style
  scriptlets, instead of leaving broken gaps where a blocked domain used to be.
- **Intercept DNS-over-HTTPS (DoH)** — DoH is the mechanism that routinely
  bypasses DNS-level blockers; Privaxy sees it as HTTPS and can block or
  redirect it.

The trade-off is that Privaxy is a MITM proxy: clients must trust its root CA
and route traffic through it, and it sees plaintext. It **complements** a DNS
blocker more than it strictly replaces one.

**Upon initial setup, a lot of your websites/apps will break due to cert pinning. This is a one time occurrence, add websites/endpoints to exlcusions as broken websites are encountered**

## Features

- Suppport for [Adblock Plus filters](https://adblockplus.org/filter-cheatsheet), such as [easylist](https://easylist.to/).
- Web graphical user interface with a statistics display as well as a live request explorer.
- Opt-in persistent statistics and request history, with privacy levels, retention limits, and domain exclusions.
- Support for uBlock origin's `js` syntax.
- Support for uBlock origin's `redirect` syntax.
- Support for uBlock origin's scriptlets.
- Browser and HTTP client agnostic.
- Support for custom filters.
- Support for excluding hosts from the MITM pipeline.
- DNS-over-HTTPS (DoH) interception — `block` (default) clients' DoH so they fall back to the system resolver, or `redirect` queries to a resolver you configure. Closes the DoH bypass that defeats DNS-level blockers.
- Support for protocol upgrades, such as with websockets.
- Automatic filter lists updates.
- Very low resource usage.
  - Around 50MB of memory with approximately 320 000 filters enabled.
  - Able to filter thousands of requests per second on a small machine.
- PAC generation for easy client setup
- [filterlists.com](https://filterlists.com) integration
- Ability to add custom filters

Privaxy uses the combined uBlock Origin CDN lists for Ads, Badware risks,
Privacy, Quick fixes, and Unbreak. Existing source-list subscriptions migrate
automatically, preserving their enabled state. An already configured CDN
subscription takes precedence over its old source-list duplicate. Separate
mobile and resource-abuse subscriptions are retained for existing choices,
although their rules are also included in the combined Ads and Privacy lists.

Filter-list `!#if`, `!#else`, and `!#endif` directives use a portable uBO syntax
profile (`ext_ublock` enabled, browser-specific flags and unsupported capabilities
disabled). Privaxy keeps `cap_html_filtering` false so lists can select their
scriptlet fallbacks. The response modifiers below cover only a subset of
filter syntax. General uBO HTML filtering remains unsupported. Unknown
conditions retain both branches, matching uBO, and are reported in the logs.
Active `!#include` directives load relative sub-lists from the same directory or
its descendants, following uBO's subscription format. Includes are expanded
before caching; inactive branches are not downloaded. Failed downloads,
malformed conditions, cycles, and includes outside the permitted source leave
the previous complete cache untouched. Downloads are limited to 64 files,
16 include levels, and 64 MiB per subscription. Custom filters have no source URL
and cannot use includes.

Bundled scriptlets come from uBlock Origin 1.76.2. Scriptlets marked
`requiresTrust` are available to the official uBO filter repositories and manually
entered Custom filters, but not arbitrary remote subscriptions. Unsupported
filter rules are counted by rejection reason alongside the number loaded. These
warnings do not mean the whole list failed to load. Filter syntax and browser
integration still differ from the uBO extension, so list compatibility does not
guarantee identical results on every video site.

To investigate a warning, run `privaxy filters diagnose rules.txt` on a
local copy of the expanded list. Add `--trusted` for an official uBO list
or your custom rules. The [offline report](docs/cli.md#diagnosing-filter-rules)
groups rejections by their first failure and points to the original line
numbers. See the [compatibility baseline](docs/filter-compatibility-baseline.md)
for the measured gaps and test fixtures.

### Removing query parameters

Privaxy supports a subset of the
[uBlock Origin](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax#removeparam)
and [AdGuard](https://adguard.com/kb/general/ad-filtering/create-own-filters/#removeparam-modifier)
`$removeparam` syntax. These examples work with either list format.

| Rule | Effect |
| --- | --- |
| `||example.test/api?$removeparam=track,xhr` | Remove every nonempty `track=value` pair from matching XHR requests. |
| `@@||example.test/api?keep=$removeparam=track` | Cancel the literal `track` rule on this path when the query begins with `keep=`. Other removals still apply. |
| `||example.test^$removeparam=/^tag=ad$/i` | Remove pairs like `tag=ad` and `TAG=Ad`. Keep `tag=admin`. |
| `@@||example.test/cart?$removeparam=/^tag=ad$/i` | Cancel that exact regex on the cart. |
| `||example.test/clean?$removeparam` | Strip the whole query, including bare keys and empty values. |
| `@@||example.test/checkout?$removeparam` | Exempt checkout from all ordinary query removals. |

Literal keys are case sensitive and allow ASCII letters, digits, underscores
and hyphens. Literal rules preserve bare keys and empty values. Regexes see
one `key=value` pair at a time. A bare key becomes `key=` for matching.
Following [uBO's query handling](https://github.com/gorhill/uBlock/blob/master/src/js/static-net-filtering.js#L5135-L5207),
Privaxy keeps the raw key and decodes percent escapes in the value once.
Invalid escapes or invalid UTF-8 leave the value unchanged. A plus stays a
plus. Surviving parameters keep their order, duplicates and original encoding.

Without a request type, the rules apply to documents, subdocuments and XHR.
Use `method=GET`, `method=HEAD` or `method=POST` to restrict the method.
`method=~GET` includes every other method, including PUT and PATCH.
A scoped exception cancels the identical
selector, including regex flags, across lists in either order. A named
exception cannot protect a key from a different regex or a whole-query
rule. An `important` action overrides ordinary exceptions. An `important`
exception wins a tie. Blocking exceptions are independent.

**Check signed URLs and sign-in flows before enabling broad rules.**
Changing even one parameter can invalidate a signature. Bare `$removeparam`
can erase OAuth `code` and `state`. An unanchored regex can match inside a
decoded `redirect_uri` and remove that whole parameter. To preserve an
ordinary callback query, add a scoped exception such as
`@@||login.test/callback?$removeparam`. This also covers `LOGIN.Test` and
`login.test.`. Matching ignores hostname case and the trailing DNS dot.
The forwarded request keeps the original host and port. There is no
automatic exemption for signed or authenticated requests.

Literal URL prefixes can include an opening bracket. For example,
`@@/auth?ids[$removeparam` protects the entire query on
`/auth?ids[]=a&state=S`. The bracket is part of the prefix.

To match a query parameter literally named `$removeparam`, include its
value and a separate option list. For example,
`/api?$removeparam=id$xhr` blocks matching XHR requests and
`/api?$removeparam=id$removeparam=track` removes only `track`.
This syntax works immediately after `?` or a query's `&` when the value
contains only ASCII letters, digits, underscores or hyphens. Without
the second option list, `/api?$removeparam=id` removes the key `id`.

A query rule starting with `||` needs a hostname that remains nonempty
after internationalized domain name processing. For an unrestricted
rule, use `*$removeparam` or `$removeparam`. A terminal rule such as
`||shop.test^$removeparam` applies to `shop.test` and its subdomains.
It leaves `shop.test.notshop.test` untouched.

For subdomains only, use `||*.shop.test^$removeparam=track`. The leading
`*.` requires at least one subdomain and a literal DNS suffix. Partial
leading wildcards such as `||*shop.test` and multiple hostname wildcards
after `||*.` are unsupported.

Include a non-default port before a callback path, for example
`@@||login.test:8443/callback?$removeparam`. This exception leaves the
same path on other ports subject to removal. An explicit `:443` matches
HTTPS with an omitted port, as does `:80` for HTTP. Use brackets around
IPv6 addresses, as in `@@||[::1]:8443/callback?$removeparam`. Ports must
be decimal numbers from 1 through 65535. Port wildcards are unsupported.

The `domain=`, `from=` and `to=` options accept hostnames with underscores
and bracketed IPv6 addresses without ports, such as `from=store_app.test`
and `to=[::1]`. Compressed and expanded spellings of the same IPv6 address
match the same rules and count as first-party for `1p` and `3p` checks.

Regex selectors use a restricted ASCII grammar with optional `i`. Escape a
slash as `\/`. Explicit `$removeparam=`, inverted selectors, lookaround,
backreferences, inline flags and nested repetition reject the rule, as do
counts over 32. URL scopes support ordinary wildcards and separators.
Full-URL regexes and backslash escapes in URL scopes reject the rule.
Domain lists containing unsupported wildcards
such as `brand.*` are rejected in full. On upgrade this can stop a previously
effective literal removal on the other domains in the same rule.

In a mixed destination list like `to=shop.test|CO.UK`, removal applies only
to the specific destination. An action restricted to public suffixes alone
needs another index key, such as a hostname or a literal parameter name.
The diagnostic command reports unusable restrictions under `to`.

Custom actions have priority for the 128 distinct active regex slots shared
by all lists. Each pattern can contain up to 512 bytes. Requests exceeding the
[matching limits](vendor/adblock/PRIVAXY.md#query-parameter-removal)
keep their original URL.

Privaxy matches rules and records requests using the original URL. Blocks
and local resource redirects take priority. For a forwarded request, Privaxy
applies the engine's query change once, keeping the method, body, path and
destination, including any CONNECT pin. A configured DNS-over-HTTPS redirect
takes precedence and uses the original DNS request.

See the [Phase 2 compatibility report](docs/filter-compatibility-phase-2.md)
for upgrade considerations, subscription comparisons and test results.

### Response body filters

Privaxy can change an upstream response before it reaches the browser.
The [vendored adblock 0.14.0 patch](vendor/adblock/PRIVAXY.md) parses the
rules, compiles the expressions during list loading and selects the permitted
actions for each request. Privaxy applies them to eligible HTTP bodies.
Body filters leave the request URL alone. The literal `$rewrite` option remains an
alias for `$redirect` and serves a local resource.

The syntax is a subset of
[AdGuard's response modifiers](https://adguard.com/kb/general/ad-filtering/create-own-filters/#replace-modifier)
and follows [uBO's trust requirement for substitution](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax#replace).
Only **Custom filters** and the official uBO sources trusted for scriptlets
receive the additional permission to run `$replace`. Any list may use
[`$jsonprune`](https://adguard.com/kb/general/ad-filtering/create-own-filters/#jsonprune-modifier)
or suppress either modifier with an exception.

The first example replaces the first quoted `"adSlots"` string. The second
removes every property with that key.

```text
||example.test/api?$replace=/"adSlots"/"no_ads"/
||example.test/api?$jsonprune=$..[adSlots]
||example.test/feed$xhr,method=POST,replace=/item-(\d+)/entry-\$1/g,domain=reader.test
||example.test/feed$jsonprune=$.items[0]
@@||example.test/feed/preview$replace
```

**Substitution.** `$replace=/pattern/replacement/flags` uses the
[Rust regex syntax](https://docs.rs/regex/latest/regex/#syntax). The first
match is replaced by default. Use `g` for all non-overlapping matches, `i` for
case-insensitive matching, `m` for line anchors and `s` for dot matching
newlines. Repeated or other suffix flags, empty patterns, lookaround and
pattern backreferences are rejected. An empty replacement deletes the match.
The `$replace=json:` and `$replace=jsonl:` dialects are unsupported.

- In either slash-delimited field, `\/` means slash, `\,` means comma and
  `\$` passes a dollar sign to the regex or substitution parser. Raw commas
  and dollar signs are also accepted inside the fields. Escape every embedded
  slash, including in closing HTML tags. Use `\x24` to match a literal dollar.
- In the replacement, `$&` or `$0` copies the match, `$1` through `$99` copy
  numbered captures and `$$` inserts a dollar. A nonparticipating group yields
  an empty string. An undefined group or named substitution rejects the rule.
  Use `\\`, `\n`, `\r` and `\t` for backslash, newline, carriage return and tab.

**JSON deletion.** Start with `$` or `\$`. Use `$..name` or `$..[name]` to
remove every property with that exact, case-sensitive key, including inside
arrays. Alternatively, chain up to 32 direct steps (`.name`, `[name]` or
`[0]`). A name matches `[A-Za-z_][A-Za-z0-9_]*`. A nonnegative decimal index
without leading zeros selects one array element. Deletion closes the gap
and keeps the order of the remaining elements. Missing paths and type
mismatches leave the input alone. Root deletion, quoted names, wildcards,
slices, unions, predicates and more steps after recursive descent are rejected.
Pruning may compact whitespace. For example, `$..[adSlots]` changes
`{"adSlots":[1],"data":{"adSlots":[2],"keep":true}}` to `{"data":{"keep":true}}`.

**Matching and precedence**

- Use ordinary adblock URL patterns (`||`, `|`, `^` and `*`), with one response
  modifier. Full URL regexes are unsupported. Additional options may appear
  before or after the modifier. Use `domain=site.test|~sub.site.test`
  (alias `from=`) for ASCII source domains, `first-party`/`1p` or
  `third-party`/`3p` (optionally negated), and `method=GET|POST` for a list
  of GET, POST or HEAD methods. An absent or malformed Referer defaults to
  the destination URL for both blocking and response matching.
- With no type restriction, documents are included. Supported types are
  `document`/`doc`, `subdocument`/`frame`, `script`, `stylesheet`/`css`,
  `xmlhttprequest`/`xhr` and `other`. Use either positive types or negated
  types (`~script` etc.). Negating `document` is unsupported. Type comes from
  `Sec-Fetch-Dest` with an `Accept` fallback. Other combinations, including
  `important`, `badfilter`, `redirect` and `removeparam` on the same rule,
  are rejected. Logs group rejection reasons by list, including unsupported
  paths, invalid regexes and missing permissions.
- Exclusions and disabled filtering bypass response rules. Existing network
  blocks and local resource redirects take priority. Ordinary network
  exceptions affect blocking only. Use `@@pattern$replace` or
  `@@pattern$jsonprune` to disable that modifier, or specify its exact value
  to exempt only that value. There is no inherited page-wide exception.
- Substitutions run first, then JSON deletions, **before** HTML script and
  style injection. Within each modifier, identical raw values run once even
  if several URL patterns match. Values run in lexicographic order, each
  on the previous result. A request uses one engine snapshot across all these
  steps. List refreshes, custom edits and SIGHUP rebuild it in the background.

**Response policy and limits**

Only complete, nonempty 2xx responses with UTF-8 bytes, no NUL and either
no HTTP charset or `charset=utf-8` are eligible. Substitution accepts
`text/plain`, `text/html`, `text/css`, and `javascript`, `ecmascript`, `xml`
or `json` under `text/` or `application/`, plus `application/*+json`.
Pruning accepts only those JSON types. JSON input and each substitution
result must be valid JSON. Supported encodings are identity, gzip, Brotli
(`br`) and zlib-wrapped deflate, one at a time.

HEAD, 204/205/304, range requests, 206 or `Content-Range`, attachments,
event streams, other media types, unknown or stacked encodings and
`Cache-Control: no-transform` bypass transformation. Client conditionals
are forwarded. Changed responses and HTML sent through injection get
`Cache-Control: no-store` and lose upstream length, encoding, validators,
digest and range metadata. The proxy preserves the status and unrelated
headers. Unchanged non-HTML responses retain their original encoded bytes.

Privaxy buffers only eligible candidates, up to **1 MiB each on the wire
and decoded**, with a **2 MiB** limit per intermediate and final result.
Four responses can buffer or run at once. The buffering deadline is two
seconds and the proxy waits up to one second for processing. A worker that
outlives that wait retains its slot until it exits. Each response allows 16
operations, 4,096 substitutions, 64 JSON traversal levels and 64 MiB of
cumulative searches and JSON scans, counting the remaining input per regex
search. Rules are limited to 4,096 bytes. Regex patterns allow 1,024 bytes,
64 nesting levels and a 128 KiB compilation size limit.

**Each modifier has a global limit of 256 distinct rules.** This includes
exceptions across enabled lists and Custom filters. The same rule with
different permissions counts separately. Exceeding the limit disables that
modifier on all sites for the active snapshot, since dropping an exception
could allow unwanted changes. The signed-in web UI checks every 15 seconds
and displays the affected modifiers until a reload brings them within the
limit. The authenticated `GET /api/filters/status` endpoint reports
`response_rule_limit` and `disabled_response_modifiers`.

On overload, a limit, malformed data or a failed edit, Privaxy discards all
edits. It replays any buffered prefix before streaming the rest. Eligible HTML
still goes through the independent streaming injection pipeline. Upstream
read failures during buffering return 502. After streaming starts, read or
decoder failures abort the stream.

Run `cargo test --locked -p privaxy -p privaxy-types` for the proxy tests and
[shared API fixtures](privaxy-types/tests/contracts.rs). On Unix this also
starts the binary with a temporary `PRIVAXY_BASE_PATH` and tests authenticated
HTTP and WebSocket responses, API updates, limit warnings and SIGHUP. The
[management tests](privaxy/tests/handle.rs) also compare HTTP requests and
direct calls through [`PrivaxyHandle`](privaxy/src/server/management/mod.rs)
on the same server. A filter refresh returns HTTP 202 with the download
counts. In-process callers can await `refresh.rebuild.wait()` to confirm the
proxy installed the downloaded rules. A list disabled or removed during
its download causes the receipt to report an application error. The
[patch notes](vendor/adblock/PRIVAXY.md) describe the separate engine tests.

## Installation

Install Privaxy using Docker or download a binary, Debian package, or RPM
from [GitHub Releases](https://github.com/joshrmcdaniel/privaxy/releases).

### Debian/Ubuntu

Download the release `.deb`. Stop the service and back up its state before
upgrading. Older package hooks could erase `/etc/privaxy` on upgrade.
Read the [migration and rollback notes](docs/phase-6-deployment.md#deployment-and-rollback)
before replacing the package.

### RHEL/Fedora/Rocky

Install the release `.rpm` with `dnf install` and its local path. Upgrade in place.
Removing the RPM deletes `/etc/privaxy`.

### MIPS

Match the CPU byte order (`mips` or `mipsel`) and libc (GNU or musl).
The [deployment checks](docs/phase-6-deployment.md#what-was-tested) cover
all four combinations under QEMU. Earlier big-endian builds could report
healthy lists while forwarding blocked requests.

### Docker

```sh
docker run -d --name privaxy --restart unless-stopped \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  -p 8100:8100 -p 8200:8200 \
  -v /path/to/conf:/conf \
  ghcr.io/joshrmcdaniel/privaxy:<tag>
```

- `dev` is mapped to the develop branch
- `latest` is mapped to the main branch
- `<version>` maps to official releases
- `<sha>` maps to a specific commit

> `latest` and `dev` are rebuilt weekly

### From source

```sh
# 1. Frontend 
cd web_frontend
npm ci
trunk build --release

# 2. Backend
cd ..
cargo build --release
```

Build the frontend first for the standard binary. The default `web` feature
embeds `web_frontend/dist/`. For a [headless-only build](#headless-operation),
skip the frontend steps.

Build requirements:

- Current stable Rust (the MIPS cross-builds require nightly)
- Node.js 20+ (CI uses Node.js 24)
- The Rust/WASM [Trunk](https://trunkrs.dev/) tool, installed with Cargo or cargo-binstall

The web interface uses Tailwind CSS 4 and requires Safari 16.4+, Chrome 111+,
or Firefox 128+. This requirement applies to the web UI, not proxied clients.

### Docker Compose


```yaml
services:
  privaxy:
    image: ghcr.io/joshrmcdaniel/privaxy
    ports:
      - "8100:8100"
      - "8200:8200"
    volumes:
      - path/to/conf:/conf
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
```

This example uses [`latest`](#docker). To pick up a rebuilt image, pull it and
recreate the service.

```sh
docker compose pull privaxy
docker compose up -d privaxy
```

## Headless operation

The standard binary starts the proxy on port 8100 and the web UI and API on
8200 by default. Run `privaxy --headless` to open only the proxy TCP listener.
This skips web TLS setup, WebSockets and links to the UI on proxy error pages.
HTTPS filtering and userscripts still work. Keep the proxy on a trusted network.
For a local trial, bind to loopback and use a private configuration directory.

```sh
export PRIVAXY_BASE_PATH="$(mktemp -d)"
PRIVAXY_IP_ADDRESS=127.0.0.1 privaxy --headless
```

Check that your package or image includes headless support first. Older
builds ignore arguments and can open the web listener even with `--headless`.
Builds with this feature report `web + headless` or `headless only` with
`--version`. In Docker, append `--headless` after the image name and omit
the web port mapping. For Compose, use `command: ["--headless"]`.

For a smaller binary without Warp, the web API or the embedded UI, run

```sh
cargo build --release -p privaxy --no-default-features
target/release/privaxy
```

This build always runs headless. It needs neither Trunk nor a WASM target.
Both builds use Node.js to preprocess blocking scriptlets unless
`privaxy/prebuilt/scriptlets-resources.json` is supplied at build time.
The builds share the same TOML file, CA, account, filters and statistics
settings. The file is `$PRIVAXY_BASE_PATH/config`, normally `/etc/privaxy/config`
or `/conf/config` in Docker. SIGHUP reloads settings. Restart to switch modes.

### Local administration

Both modes use a Unix socket. The systemd unit and container provide
`/run/privaxy/control.sock`. For manual instances with `PRIVAXY_BASE_PATH`
set, the default becomes `$PRIVAXY_BASE_PATH/run/control.sock`.
`PRIVAXY_CONTROL_SOCKET` overrides either path. Use a dedicated directory
owned by the service user with mode `0700`. The socket defaults to `0600`.
Headless startup fails if local control is unavailable. A web-enabled
instance can continue with a warning if the directory is unavailable or the
automatically generated socket path is too long. In that case, choose a shorter
private path with `PRIVAXY_CONTROL_SOCKET`. A live socket collision stops
startup in either mode.

**Access grants full administration**, including credentials and CA replacement.
For a trusted administrator group, set `PRIVAXY_CONTROL_GID` to its numeric
ID. Give the directory that group and mode `0710` or `0750`, and ensure the
daemon can assign that group. The socket then uses `0660`. Keep this
directory separate from configuration files. Never forward the socket to TCP.

Run commands in a second shell as an authorized user. For a manual instance,
use the same `PRIVAXY_BASE_PATH` or set `PRIVAXY_CONTROL_SOCKET` explicitly.
Both builds include the [same CLI commands](docs/cli.md). Management
commands exit if the daemon is unavailable. Only `config check` reads the
saved configuration offline. `filters diagnose` reads a supplied file or stdin.

```sh
privaxy status --json
privaxy ca export > privaxy-ca.pem
privaxy filters refresh --timeout 120
privaxy stats --watch --json
privaxy logs --follow
```

Use `privaxy --help` to list commands and `privaxy COMMAND --help` for options.
In Docker, run `docker exec privaxy /app/privaxy status --json` inside the
running container. For direct integrations the [local protocol](privaxy-types/src/control.rs)
accepts one newline-terminated JSON request per connection.

### PAC and WPAD on the proxy port

Use `privaxy pac status` to inspect hosting or `privaxy pac export` to
[publish the script externally](docs/cli.md#publishing-a-pac-file).
Hosting is off by default. Existing PAC configurations use the web listener
and stay inactive in headless mode. To serve both files over plain HTTP on
the proxy port, edit the existing `[network]` section and send SIGHUP.
Adapt the example to the trusted LAN and the proxy address clients can reach.

```toml
pac_enabled = true
pac_serve_mode = "proxy"
pac_proxy_host = "192.168.1.1:8100"
pac_allowed_clients = ["192.168.1.0/24"]
pac_host_aliases = ["router.example.lan"]
```

Use a direct URL such as `http://192.168.1.1:8100/proxy.pac` or
`http://router.example.lan:8100/wpad.dat`. These unauthenticated files may
reveal internal names and bypass rules. The proxy accepts only its local
address or a configured DNS alias and the matching port. Non-loopback binds
require explicit client IPs or CIDRs. With a loopback bind, an empty list
allows loopback clients only. This list controls PAC downloads only.

`pac_proxy_host` is the proxy advertised inside the script. Set it explicitly
for wildcard binds such as `0.0.0.0` or `::`, including for export. Setting
`pac_serve_mode = "web"` restores web-only hosting. Privaxy leaves DHCP
and DNS discovery to the network administrator.
See the [router and pfSense examples](docs/phase-6-deployment.md#pac-and-wpad-on-a-trusted-lan)
for DHCP, DNS and client fallback behavior.

In `pac_direct_fqdns`, a plain name such as `example.com` bypasses the proxy
for that domain and its subdomains. Use `*.example.com` or `.example.com`
for subdomains only. A single trailing dot on a rule or hostname has no
effect on bypass matching. These forms work on both PAC listeners.

If a reload rejects a PAC rule, you can still turn hosting off without editing
the rules. This withdraws both URLs immediately. If you submit a new invalid
rule at the same time, Privaxy rejects the whole save and hosting stays on.
While hosting is off, saved invalid rules stay available for correction and
do not block other network settings. Check `pac_status` for the error and
correct it before exporting the script or enabling hosting again.

If a reload changes the proxy address or port and a PAC rule fails validation,
Privaxy withdraws the old script from both URLs and export. Fix the rule and
reload to publish the new destination.

The web UI checks for concurrent PAC edits before saving. If another client
changed the settings, your draft stays visible. Copy any edits you want to keep,
then choose **Discard draft and reload PAC settings** to see the current policy.
An empty saved host, IP or domain entry has a removal button beside its field.

HTTP and local control clients can request the same check. Include the complete
result of `GET /api/settings/pac` or `pac_settings` as an `expected` object
alongside the proposed fields in `PUT /api/settings/pac` or `set_pac_settings`.
A mismatch returns HTTP 409 or the control error `conflict` without applying
the edit. Requests that omit `expected` keep their previous behavior.

## Setup

### 1. First-run web UI

Open `http://<host>:8200` in a browser. On first launch, the web UI walks
you through:

1. Creating a username and password for the web UI. The
   same account is used for every subsequent login. Programmatic clients
   can also authenticate via the `X-Api-Key` header. The key is shown in
   Settings → Account.
2. Selecting which filter lists to enable (you can also browse
   [filterlists.com](https://filterlists.com) from Settings → Filters).

On first run, Privaxy generates a root CA and private key and stores them in
its configuration. To replace the CA, use **Settings → General → Certificate**
over a protected connection. **Trust the replacement CA on client devices
before saving.** New HTTPS connections use the replacement immediately.
Existing sessions can finish, and Privaxy renews its own web TLS certificate
when applicable. Operator-supplied web certificates and keys stay in place.

The authenticated API accepts inline PEM or server-side file paths. Supply
exactly one of `ca_certificate` or `ca_certificate_path` and one of
`ca_private_key` or `ca_private_key_path`. Use a matching, unencrypted key.
Privaxy saves path references and leaves those files under your control.
After manually changing the `[ca]` configuration or the referenced PEM
files, send SIGHUP to reload them.

| Request | Result |
| --- | --- |
| `POST /api/settings/ca-certificate/validate` | Checks the pair without saving or activating it. |
| `PUT /api/settings/ca-certificate` | Returns 204 once the pair is saved and active. |
| `GET /api/settings/ca-certificate` | Downloads the active public certificate. |

### 2. Install the root CA on your client devices

Privaxy is a MITM proxy: clients must trust its root CA, otherwise every
HTTPS site will show a certificate error. Download the CA from
**Dashboard → Download CA certificate** and install it as a trusted root on each device.

- **Linux (Debian/Ubuntu, system-wide)**: copy the PEM to
  `/usr/local/share/ca-certificates/privaxy.crt` and run
  `sudo update-ca-certificates`. Firefox uses its own store — import via
  Preferences → Privacy & Security → View Certificates → Authorities.
- **macOS**: open the file in Keychain Access → *System* keychain → mark
  *Always Trust* under the certificate's Trust section.
- **Windows**: double-click the `.crt` → Install Certificate → Local
  Machine → *Place all certificates in the following store* → Trusted Root
  Certification Authorities.
- **iOS**: transfer the file to the device → Settings → General → VPN &
  Device Management → install the profile → Settings → General → About →
  Certificate Trust Settings → enable full trust for the Privaxy CA.
- **Android**: Settings → Security → Encryption & credentials → Install a
  certificate → CA certificate. Note: most apps on modern Android ignore
  user-installed CAs unless they opt in via network security config, so
  privaxy is most useful for browser traffic on mobile.

### 3. Point clients at the proxy

Two options:

- **Manual**: configure your browser/OS to use HTTP proxy `<host>:8100`
  for both HTTP and HTTPS.
- **PAC** — Enable hosting and configure direct bypasses under Settings → PAC.
  For web hosting, use `http://<host>:8200/proxy.pac` or the corresponding
  HTTPS URL. Anyone who can reach the web listener can download the file.
  For headless deployments, see [PAC and WPAD on the proxy port](#pac-and-wpad-on-the-proxy-port).

### 4. Cert-pinned hosts (exclusions)

Some sites use certificate pinning or strict TLS and will break if their traffic is
intercepted. Privaxy handles this two ways:

- An **always-on safety net** for Apple's published service hosts
  (`apple.com`, `icloud.com`, etc., per
  [HT210060](https://support.apple.com/en-us/HT210060)). This is hardcoded
  and not user-editable.
- A **list** of commonly cert-pinned hosts that is
  pre-populated into your editable exclusions on first config creation.
  Settings → Inclusions & exclusions shows the list; the **Reset to defaults** button
  re-applies the default list. [Source](privaxy/src/server/proxy/exclusions.rs)

Excluded hosts are still CONNECT-tunneled through the proxy, they're just
not decrypted. Filter rules **do not** apply to their traffic.

If you find a site that breaks under MITM, add its hostname (wildcards
like `*.example.com` are supported) to Settings → Inclusions & exclusions and click
Save. If it's something common, please open an issue so it can be added
to the recommended list.

### 5. Filter only selected hosts (inclusions)

Under **Settings → Inclusions & exclusions**, enable **Only filter included
hosts**, enter one hostname or wildcard pattern per line, and save. Use both
`example.com` and `*.example.com` to cover a domain and its subdomains. Matching
is case-insensitive and uses the destination hostname without its port.

In this mode, only included hosts are filtered. Everything else passes through
without ad blocking, HTML/userscript injection, or HTTPS decryption. Explicit
exclusions and the built-in Apple exclusions always take precedence. An empty
inclusion list filters nothing. Turning the mode off retains the list and
restores filtering of all non-excluded hosts.

The generated PAC file uses the same inclusion list and returns `DIRECT` for
unlisted or excluded hosts; existing PAC bypass rules still take precedence.
Clients configured with a manual proxy continue forwarding through Privaxy,
which tunnels unselected HTTPS hosts and forwards unselected HTTP unchanged.
Clients may need to refresh their PAC file and reopen connections after changes;
an established HTTPS tunnel keeps its original interception decision.

Inclusions select destination hosts, not entire browsing sessions. Third-party
ad and resource hosts used by an included site must be included separately if
you want their requests filtered too.

The equivalent top-level configuration fields are `include_only = true` and
`inclusions = ["example.com", "*.example.com"]`. Existing configurations default
to `include_only = false`. File edits take effect on SIGHUP or restart.

### 6. HTTP CONNECT and proxy chaining

Privaxy accepts both plain HTTP and HTTPS inside CONNECT tunnels. A compatible
HTTP proxy or adapter can use Privaxy as its upstream proxy:

`Client → HTTP proxy or adapter → Privaxy → website`

Point the preceding proxy at Privaxy's proxy port (default `8100`). Privaxy
automatically recognizes HTTP and TLS, including on nonstandard destination
ports, and applies the same filtering, HTML injection, inclusions, and
exclusions used by ordinary proxy clients. No additional Privaxy setting is
needed. This feature supports chains that feed into Privaxy; configuring an
upstream proxy for Privaxy's own outbound traffic is outside its scope.

For an IP CONNECT (including resolved destinations from sing-box/TUN clients),
Privaxy reads TLS ClientHello SNI before choosing an interception certificate
or applying hostname inclusions and exclusions. A DNS SNI hostname supplies
the certificate's DNS SAN, certificate cache identity, HTTP filtering identity,
and upstream TLS SNI/verification name. The upstream connection still goes to
the original CONNECT IP and port. No sing-box DNS or LAN routing changes are
needed. Named CONNECT requests retain their existing behavior.

Without usable DNS SNI, Privaxy retains the CONNECT identity: an intercepted
literal IP receives an IP SAN, which cannot authenticate a hidden DNS hostname.
Encrypted ClientHello (ECH) does not reveal its inner hostname to Privaxy.
Malformed, truncated, oversized (over 64 KiB), or stalled ClientHellos fail
closed; protocol detection, ClientHello reading, and the intercepted TLS
handshake each have a 10-second timeout. Fragmented ClientHellos and buffered
bytes are preserved, including when SNI selects a raw tunnel.

Clients must still trust the existing Privaxy CA; certificate-pinned services
need exclusions. Explicit CONNECT-host/IP exclusions bypass protocol probing.
For other IP CONNECTs, hostname rules (including include-only mode) are decided
after reading SNI. Exclusions take precedence over inclusions.

CONNECT to port **853** is an opaque TCP tunnel for DNS-over-TLS, including
`9.9.9.9:853` with SNI `dns.quad9.net`. TLS stays end-to-end and decrypted DNS
never enters the HTTP parser. Privaxy's DoH policy applies only to HTTP traffic;
it does not filter DoT. Non-HTTP TLS on other ports requires an exclusion.

Filtering covers TCP HTTP/HTTPS. Handle UDP/QUIC and non-HTTP protocols in your
routing policy; HTTP/3 traffic allowed directly will bypass filtering.
Privaxy's client statistics identify the connecting proxy's address, so devices
sharing that address appear together.

Local TLS regression tests can be run with
`cargo test -p privaxy --lib proxy::mitm::connect_tests`. They create temporary
trusted test CAs in memory and use loopback fixtures, with no production config
or external services. The DoT exchange uses an unprivileged ephemeral port;
port 853's automatic tunnel selection is tested separately.

#### Example: tun2proxy

[tun2proxy](https://github.com/tun2proxy/tun2proxy) is one adapter that can send
traffic into Privaxy using CONNECT. Configure it to use Privaxy's proxy port
and **virtual DNS**, which preserves destination hostnames in CONNECT. For an
already configured TUN interface and Privaxy running on the same machine:

```sh
tun2proxy-bin --tun tun0 --proxy http://127.0.0.1:8100 --dns virtual
```

Replace the interface and proxy address for your deployment. You are responsible
for creating the TUN interface, selecting client devices, routing their traffic
and DNS queries through tun2proxy, and keeping the proxy's outbound connections
out of that route to avoid loops. Follow
[tun2proxy's setup documentation](https://github.com/tun2proxy/tun2proxy#setup)
for those steps.

> **Recovering access**: if you lose the web-UI password, delete the
> `password_hash` value from the config file and restart. The web UI will
> force the setup flow again.

### 7. Persistent statistics and privacy

Enable collection under **Settings → Statistics** to show saved totals,
hourly/daily trends, top domains/clients, and a paginated request log directly
on the **Dashboard**. With persistence off or Anonymous mode selected, the
Dashboard keeps its original layout with the current process's live counters.
Old `/history` bookmarks redirect to the Dashboard.
Persistence is **off by default**; enabling it starts collecting new activity,
without importing the live Requests feed.

History records timestamps, destination hostnames, endpoint paths, client IP
addresses, and whether a request was blocked or successfully forwarded, according
to the selected privacy level. The Endpoint column shows only the path, such as
`/204`, beside the separate domain. The database saves `204`, without duplicating
the domain or the first `/`; that separator is restored for display. Query
strings, URL credentials, headers, cookies, and request/response bodies are never
stored. Long paths are shortened visually; hover over one to see its full value.
Older records without an endpoint show "Not recorded". Domains, endpoints, and
clients each have a shared lookup table: repeated values are saved once and
request rows reference their IDs. Unused values are removed when their last
request expires. Existing history migrates automatically to storage version 3
and is compacted, converting older hostname-prefixed endpoints to paths too.
Earlier builds that only support versions 1 or 2 cannot read the upgraded
history database.
Raw CONNECT tunnels and requests that fail before being forwarded are not
counted. Clients behind another proxy share that proxy's client address.

The privacy levels follow [Pi-hole's approach](https://docs.pi-hole.net/ftldns/privacylevels/):

| Level | Saved identifiers |
| --- | --- |
| Show domains and clients | Hostname, endpoint path, and client IP |
| Hide domains | Client IP only |
| Hide domains and clients (default) | Neither; request times and outcomes remain |
| Anonymous | No new history; session counters only |

Hiding domains also hides endpoints. Hidden identifiers are removed **before
queueing or storage**, without retaining a reversible mapping or a hash. While
collection is enabled, raising privacy
also redacts identifiers in existing history, including when entering anonymous
mode. Lowering privacy cannot restore them. These controls apply to statistics;
the separate live Requests feed and diagnostic logs can still contain full URLs.

**Exclude domains from statistics and request logs** skips matching new traffic
in session counters, modified-response counts, saved history, and the live
Requests feed, even with persistence disabled. Filtering and interception still
apply. Use one case-insensitive hostname or wildcard pattern per line:
`example.com` matches exactly; `*.example.com` matches its subdomains. Do not
include schemes, ports, or paths. Existing history and diagnostic logs are
unaffected.

**Exclude clients from statistics and request logs** applies the same exclusions
to one exact IPv4 or IPv6 address per line. This works with persistence off too;
it does not bypass ad blocking or delete previously saved requests.

**Client names** assigns friendly names to IP addresses. Names appear in both
dashboard layouts and saved history wherever client addresses are visible;
hover over a name to see its IP. Renaming updates existing history without
changing counts or merging different clients. Names are saved in configuration,
so clearing history keeps them. Privacy settings that hide clients also hide
their names on the Dashboard.

Defaults are **7 days** and **100,000 saved requests**. The oldest records expire
when either limit is reached; valid limits are 1–365 days and 100–1,000,000
requests. History totals and top lists describe retained requests, so they can
decrease as older entries expire. Modified-response totals are separate hourly
aggregates retained by age. Time windows include the current hour and preceding
hours. **Clear saved history** removes the database and starts fresh if enabled.
Turning collection off stops recording and closes the database; it retains the
existing file until cleared or collection is re-enabled and retention runs.

The equivalent configuration section is:

```toml
[statistics]
enabled = false
privacy = "hide_domains_and_clients" # full, hide_domains, hide_domains_and_clients, anonymous
retention_days = 7
max_entries = 100000
excluded_domains = ["example.com", "*.example.com"]
excluded_clients = ["192.0.2.10", "2001:db8::10"]

[statistics.client_names]
"192.0.2.20" = "Living room TV"
```

UI changes apply immediately; file edits also apply on SIGHUP. Data stays local
in `statistics.redb` under `PRIVAXY_BASE_PATH` (`/etc/privaxy` by default, `/conf`
in Docker). Keep `/conf` on a persistent Docker volume for history to survive
container replacement. No new ports or external database service are required.
On Unix, the database is restricted to its owner (`0600`). Storage is not
encrypted, and redaction/deletion is not secure erasure of filesystem snapshots,
backups, or recoverable disk pages.

[redb](https://github.com/cberner/redb) transactions run on a dedicated worker,
with a bounded queue and batches flushed every five seconds or 512 events.
SIGTERM/SIGINT also flush accepted events; an abrupt kill can lose the pending
batch. Expired rows are pruned every minute and free space is compacted hourly;
the row limit bounds retained data, not an exact file size. Disk/write errors
pause recording and appear in Statistics settings without stopping the proxy.
Free space and save settings again to retry. Queue overflow drops statistics
events and reports their count instead of delaying proxy requests.

The authenticated APIs are `GET/PUT /api/settings/statistics` and
`GET/DELETE /api/history`. History accepts `hours`, `limit` (1–200), `before`
(the previous response's `next_before` cursor), and `blocked=true|false`.
Pagination and the blocked filter affect request rows, not the window's totals.

## Screenshots

<div align="center">
<img width="912" alt="dashboard" src="./images/dashboard.png">
<img width="912" alt="requests" src="./images/requests.png">
<img width="912" alt="filters" src="./images/filters.png">
<img width="912" alt="filterlists" src="./images/filterlist.png">
<img width="912" alt="general" src="./images/general.png">
<img alt="addfilter" src="./images/addfilter.png">
</div>

## Acknowledgements

Privaxy was originally created by [Pierre Barre](https://github.com/Barre)
([Barre/privaxy](https://github.com/Barre/privaxy)). This fork stands on top of
that work, full credit for the original design and implementation goes to him.

Thanks also to:

- [uBlock Origin](https://github.com/gorhill/uBlock) and [Raymond Hill](https://github.com/gorhill).
  Privaxy bundles uBlock Origin's scriptlets and web-accessible resources for filter compatibility.
- [filterlists.com](https://filterlists.com) — for the filter-list directory
  that powers in-app filter discovery.
