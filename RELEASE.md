# v0.8.2

Privaxy can now remove ad data from a response while keeping the content you
want. This release also fixes tracking parameter removal and lets you hide
repetitive log messages.

## Remove ads from page data

Some sites send articles and ads together. A `$jsonprune` rule can remove a
field like `adSlots` from the site's JSON response and leave the articles
intact. A `$replace` rule can change specific text before it reaches your
browser.

Any filter list can use `$jsonprune`. Only trusted uBlock Origin lists and
rules you add under **Settings → Custom filters** can use `$replace`.
Privaxy skips these edits if the response exceeds 1 MiB or processing takes
too long. See the [filter examples](https://github.com/joshrmcdaniel/privaxy/blob/v0.8.2/README.md#response-body-filters)
for supported formats and limits.

If you see **Response filter limit exceeded**, Privaxy has paused the named
filter type across all sites. Follow the links in the warning to reduce the
total for that type to 256 distinct rules or fewer, including exceptions.
Privaxy re-enables that filter type when the updated rules load.

## Hide repetitive log messages

Open **Settings → Debug** and enter a hostname pattern such as
`*.example.com` or a recurring phrase from a log message, one per line.
Choose **Save log exclusions** to remove matches from recent logs and
suppress them in Live logs and server output. Exclusions survive restarts.
They leave site filtering, statistics, and existing log files unchanged.

## Fixes

- **Cleaner links.** Privaxy now removes tracking parameters matched by
  `$removeparam` before sending the request to the site. For example, a rule
  targeting `track` turns `/search?q=coffee&track=123` into `/search?q=coffee`.
- **More reliable filtering.** Rules and exceptions can now distinguish
  between requests such as `GET` and `POST`. Filtering stays active even if
  the browser sends an invalid referring address. Each request uses one
  consistent set of rules during a filter list refresh.
- **Accurate statistics.** The Dashboard counts a modified response once,
  even when Privaxy both edits its contents and adds scripts or styles.

## Upgrading

- Your existing settings and password continue to work. To get the latest
  rules, open **Settings → Filters**, choose **Refresh enabled lists**, and
  reload any open pages.
- To manage Privaxy, use Safari 16.4+, Chrome 111+, or Firefox 128+.
  Other browsers can still send traffic through the proxy.
- To pin this version in Docker, use `ghcr.io/joshrmcdaniel/privaxy:0.8.2`.

[Full changelog](https://github.com/joshrmcdaniel/privaxy/blob/v0.8.2/CHANGELOG.md) · [Setup guide](https://github.com/joshrmcdaniel/privaxy/blob/v0.8.2/README.md#setup)
