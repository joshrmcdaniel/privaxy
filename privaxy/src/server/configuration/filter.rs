use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};
use tokio::fs;
use url::Url;

use crate::filter_list::{for_each_active_line, is_trusted_source, parse_options, FilterList};

mod download;

use serde_with::{serde_as, DisplayFromStr};
pub(crate) const FILTERS_DIRECTORY_NAME: &str = "filters";
/// Maximum size of an expanded subscription or a local diagnostic input.
pub const MAX_FILTER_LIST_BYTES: usize = 64 * 1024 * 1024;

pub use privaxy_types::filters::FilterGroup;

#[serde_as]
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DefaultFilter {
    enabled_by_default: bool,
    file_name: String,
    group: String,
    title: String,
    #[serde_as(as = "DisplayFromStr")]
    url: Url,
}

#[serde_as]
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Filter {
    /// If the filter is enabled
    pub enabled: bool,
    /// Title of the filter
    pub title: String,
    /// Group of the filter
    pub group: FilterGroup,
    /// Local file name of the filter
    pub file_name: String,
    #[serde_as(as = "DisplayFromStr")]
    /// Remote URL of the filter
    pub url: Url,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DefaultFilters(Vec<DefaultFilter>);

impl Default for DefaultFilters {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultFilters {
    pub fn new() -> Self {
        let mut filters = Vec::new();
        filters.extend(Self::get_default_filters());
        filters.extend(Self::get_ads_filters());
        filters.extend(Self::get_privacy_filters());
        filters.extend(Self::get_malware_filters());
        filters.extend(Self::get_social_filters());
        filters.extend(Self::get_regional_filters());
        DefaultFilters(filters)
    }

    pub fn list(&self) -> Vec<DefaultFilter> {
        self.0.clone()
    }

    /// File names (derived from the URLs) of the filter lists shipped with
    /// the package. Configuration entries matching one of these are built-in:
    /// they can be enabled or disabled, but not edited or removed.
    pub fn file_names(&self) -> BTreeSet<String> {
        self.0
            .iter()
            .map(|filter| filter.file_name.clone())
            .collect()
    }

    fn parse_filter(
        url: &'static str,
        title: &'static str,
        group: FilterGroup,
        enabled_by_default: bool,
    ) -> Option<DefaultFilter> {
        match Url::parse(url) {
            Ok(parsed_url) => {
                let file_name = calc_filter_filename(url);
                Some(DefaultFilter {
                    enabled_by_default,
                    file_name,
                    group: group.to_string(),
                    title: title.to_string(),
                    url: parsed_url,
                })
            }
            Err(e) => {
                log::warn!("Failed to parse URL {}: {}", url, e);
                None
            }
        }
    }

    fn get_default_filters() -> Vec<DefaultFilter> {
        vec![
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/filters.min.txt", "uBlock Origin filters - Ads", FilterGroup::Default, true),
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-mobile.txt", "uBlock mobile filters", FilterGroup::Default, true),
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/badware.min.txt", "uBlock Origin filters - Badware risks", FilterGroup::Default, true),
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/privacy.min.txt", "uBlock Origin filters - Privacy", FilterGroup::Default, true),
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt", "uBlock filters - Resource abuse", FilterGroup::Default, true),
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/unbreak.min.txt", "uBlock Origin filters - Unbreak", FilterGroup::Default, true),
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/quick-fixes.min.txt", "uBlock Origin filters - Quick fixes", FilterGroup::Default, true),
        ]
        .into_iter()
        .filter_map(|(url, title, group, enabled_by_default)| Self::parse_filter(url, title, group, enabled_by_default))
        .collect()
    }

    fn get_ads_filters() -> Vec<DefaultFilter> {
        vec![
            (
                "https://filters.adtidy.org/extension/ublock/filters/2_without_easylist.txt",
                "AdGuard Base",
                FilterGroup::Ads,
                false,
            ),
            (
                "https://filters.adtidy.org/extension/ublock/filters/11.txt",
                "AdGuard Mobile Ads",
                FilterGroup::Ads,
                false,
            ),
            (
                "https://easylist.to/easylist/easylist.txt",
                "EasyList",
                FilterGroup::Ads,
                true,
            ),
        ]
        .into_iter()
        .filter_map(|(url, title, group, enabled_by_default)| {
            Self::parse_filter(url, title, group, enabled_by_default)
        })
        .collect()
    }

    fn get_privacy_filters() -> Vec<DefaultFilter> {
        vec![
            ("https://filters.adtidy.org/extension/ublock/filters/3.txt", "AdGuard Tracking Protection", FilterGroup::Privacy, false),
            ("https://filters.adtidy.org/extension/ublock/filters/17.txt", "AdGuard URL Tracking Protection", FilterGroup::Privacy, false),
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/lan-block.txt", "Block Outsider Intrusion into LAN", FilterGroup::Privacy, false),
            ("https://easylist.to/easylist/easyprivacy.txt", "EasyPrivacy", FilterGroup::Privacy, true),
        ]
        .into_iter()
        .filter_map(|(url, title, group, enabled_by_default)| Self::parse_filter(url, title, group, enabled_by_default))
        .collect()
    }

    fn get_malware_filters() -> Vec<DefaultFilter> {
        vec![
            (
                "https://malware-filter.gitlab.io/malware-filter/phishing-filter.txt",
                "Phishing URL Blocklist",
                FilterGroup::Malware,
                false,
            ),
            (
                "https://malware-filter.gitlab.io/pup-filter/pup-filter.txt",
                "PUP Domains Blocklist",
                FilterGroup::Malware,
                false,
            ),
        ]
        .into_iter()
        .filter_map(|(url, title, group, enabled_by_default)| {
            Self::parse_filter(url, title, group, enabled_by_default)
        })
        .collect()
    }

    fn get_social_filters() -> Vec<DefaultFilter> {
        vec![
            ("https://filters.adtidy.org/extension/ublock/filters/14.txt", "AdGuard Annoyances", FilterGroup::Social, false),
            ("https://filters.adtidy.org/extension/ublock/filters/4.txt", "AdGuard Social Media", FilterGroup::Social, false),
            ("https://secure.fanboy.co.nz/fanboy-antifacebook.txt", "Anti-Facebook", FilterGroup::Social, false),
            ("https://secure.fanboy.co.nz/fanboy-annoyance.txt", "Fanboy's Annoyance", FilterGroup::Social, false),
            ("https://secure.fanboy.co.nz/fanboy-cookiemonster.txt", "EasyList Cookie", FilterGroup::Social, false),
            ("https://easylist.to/easylist/fanboy-social.txt", "Fanboy's Social", FilterGroup::Social, false),
            ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/annoyances-others.txt", "uBlock filters - Annoyances", FilterGroup::Social, false),
        ]
        .into_iter()
        .filter_map(|(url, title, group, enabled_by_default)| Self::parse_filter(url, title, group, enabled_by_default))
        .collect()
    }

    fn get_regional_filters() -> Vec<DefaultFilter> {
        vec![
            ("https://easylist-downloads.adblockplus.org/Liste_AR.txt", "ara: Liste AR", FilterGroup::Regional, false),
            ("https://stanev.org/abp/adblock_bg.txt", "BGR: Bulgarian Adblock list", FilterGroup::Regional, false),
            ("https://filters.adtidy.org/extension/ublock/filters/224.txt", "CHN: AdGuard Chinese (中文)", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/tomasko126/easylistczechandslovak/master/filters.txt", "CZE, SVK: EasyList Czech and Slovak", FilterGroup::Regional, false),
            ("https://easylist.to/easylistgermany/easylistgermany.txt", "DEU: EasyList Germany", FilterGroup::Regional, false),
            ("https://adblock.ee/list.php", "EST: Eesti saitidele kohandatud filter", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/finnish-easylist-addition/finnish-easylist-addition/master/Finland_adb.txt", "FIN: Adblock List for Finland", FilterGroup::Regional, false),
            ("https://filters.adtidy.org/extension/ublock/filters/16.txt", "FRA: AdGuard Français", FilterGroup::Regional, false),
            ("https://www.void.gr/kargig/void-gr-filters.txt", "GRC: Greek AdBlock Filter", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/hufilter/hufilter/master/hufilter-ublock.txt", "HUN: hufilter", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/ABPindo/indonesianadblockrules/master/subscriptions/abpindo.txt", "IDN, MYS: ABPindo", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/farrokhi/adblock-iran/master/filter.txt", "IRN: Adblock-Iran", FilterGroup::Regional, false),
            ("https://adblock.gardar.net/is.abp.txt", "ISL: Icelandic ABP List", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/easylist/EasyListHebrew/master/EasyListHebrew.txt", "ISR: EasyList Hebrew", FilterGroup::Regional, false),
            ("https://easylist-downloads.adblockplus.org/easylistitaly.txt", "ITA: EasyList Italy", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/gioxx/xfiles/master/filtri.txt", "ITA: ABP X Files", FilterGroup::Regional, false),
            ("https://filters.adtidy.org/extension/ublock/filters/7.txt", "JPN: AdGuard Japanese", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/yous/YousList/master/youslist.txt", "KOR: YousList", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/EasyList-Lithuania/easylist_lithuania/master/easylistlithuania.txt", "LTU: EasyList Lithuania", FilterGroup::Regional, false),
            ("https://notabug.org/latvian-list/adblock-latvian/raw/master/lists/latvian-list.txt", "LVA: Latvian List", FilterGroup::Regional, false),
            ("https://easylist-downloads.adblockplus.org/easylistdutch.txt", "NLD: EasyList Dutch", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianList.txt", "NOR, DNK, ISL: Dandelion Sprouts nordiske filtre", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-adblock-filters/adblock.txt", "POL: Oficjalne Polskie Filtry do AdBlocka, uBlocka Origin i AdGuarda", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/olegwukr/polish-privacy-filters/master/anti-adblock.txt", "POL: Oficjalne polskie filtry przeciwko alertom o Adblocku", FilterGroup::Regional, false),
            ("https://road.adblock.ro/lista.txt", "ROU: Romanian Ad (ROad) Block List Light", FilterGroup::Regional, false),
            ("https://easylist-downloads.adblockplus.org/advblock+cssfixes.txt", "RUS: RU AdList", FilterGroup::Regional, false),
            ("https://easylist-downloads.adblockplus.org/easylistspanish.txt", "spa: EasyList Spanish", FilterGroup::Regional, false),
            ("https://filters.adtidy.org/extension/ublock/filters/9.txt", "spa, por: AdGuard Spanish/Portuguese", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/betterwebleon/slovenian-list/master/filters.txt", "SVN: Slovenian List", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/lassekongo83/Frellwits-filter-lists/master/Frellwits-Swedish-Filter.txt", "SWE: Frellwit's Swedish Filter", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/easylist-thailand/easylist-thailand/master/subscription/easylist-thailand.txt", "THA: EasyList Thailand", FilterGroup::Regional, false),
            ("https://filters.adtidy.org/extension/ublock/filters/13.txt", "TUR: AdGuard Turkish", FilterGroup::Regional, false),
            ("https://raw.githubusercontent.com/abpvn/abpvn/master/filter/abpvn_ublock.txt", "VIE: ABPVN List", FilterGroup::Regional, false),
        ]
        .into_iter()
        .filter_map(|(url, title, group, enabled_by_default)| Self::parse_filter(url, title, group, enabled_by_default))
        .collect()
    }
}

pub(crate) fn calculate_sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

/// Upgrade only the five known source subscriptions. Existing CDN entries take
/// precedence, including their enabled state; unrelated lists are untouched.
/// A new filename forces a download of the complete bundle instead of reusing
/// the old source fragment. Old cache files remain available for rollback.
pub(crate) fn migrate_ublock_sources(filters: &mut Vec<Filter>) -> bool {
    let mut changed = false;
    let defaults = DefaultFilters::new();
    for name in ["filters", "badware", "privacy", "quick-fixes", "unbreak"] {
        let legacy = format!(
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/{name}.txt"
        );
        let legacy_ref = format!("https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/{name}.txt");
        let canonical = format!(
            "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/{name}.min.txt"
        );
        let is_legacy =
            |filter: &Filter| filter.url.as_str() == legacy || filter.url.as_str() == legacy_ref;
        if !filters.iter().any(is_legacy) {
            continue;
        }
        if filters
            .iter()
            .any(|filter| filter.url.as_str() == canonical)
        {
            filters.retain(|filter| !is_legacy(filter));
        } else {
            let replacement = defaults
                .0
                .iter()
                .find(|filter| filter.url.as_str() == canonical)
                .unwrap();
            // Both spellings may be present. Keep the first entry's settings.
            let mut migrated = false;
            filters.retain_mut(|filter| {
                if !is_legacy(filter) {
                    return true;
                }
                if migrated {
                    return false;
                }
                filter.url = replacement.url.clone();
                filter.file_name = replacement.file_name.clone();
                filter.title = replacement.title.clone();
                migrated = true;
                true
            });
        }
        changed = true;
    }
    changed
}

pub(crate) fn calc_filter_filename(filename: &str) -> String {
    format!("{}.txt", calculate_sha256_hex(filename))
}

/// The web form can use the original URL as a title. It can differ from the
/// parsed URL, or still contain a private link after the URL was edited.
pub fn filter_diagnostic_title<'a>(title: &'a str, source: &str) -> &'a str {
    if title.len() > 128
        || title.chars().any(char::is_control)
        || title.contains("://")
        || (!source.is_empty() && title.contains(source))
        || Url::parse(title).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
    {
        "[redacted]"
    } else {
        title
    }
}

impl Filter {
    pub(super) fn diagnostic_title(&self) -> &str {
        filter_diagnostic_title(&self.title, self.url.as_str())
    }

    /// Keep the validated download private until its rebuild reaches the worker.
    pub(crate) async fn stage_download(
        &self,
        contents: String,
    ) -> super::ConfigurationResult<FilterDownload> {
        let directory = get_filter_directory()?;
        fs::create_dir_all(&directory).await?;
        let file = super::StagedFile::write(directory.join(&self.file_name), contents).await?;
        Ok(FilterDownload {
            filter: self.clone(),
            file,
        })
    }

    pub(super) async fn update(
        &mut self,
        http_client: &reqwest::Client,
    ) -> super::ConfigurationResult<String> {
        self.update_in_directory(http_client, &get_filter_directory()?)
            .await
    }

    async fn update_in_directory(
        &mut self,
        http_client: &reqwest::Client,
        filters_directory: &Path,
    ) -> super::ConfigurationResult<String> {
        log::debug!("Updating filter: {}", self.diagnostic_title());

        fs::create_dir_all(filters_directory).await?;

        // `get_filter` rejects responses that are not served as a filter list (see its
        // Content-Type check), so an invalid URL never reaches disk.
        let filter = get_filter(self, http_client).await?;

        let filter_path = filters_directory.join(&self.file_name);
        write_filter_cache(&filter_path, &filter).await?;

        Ok(filter)
    }

    pub async fn get_contents(
        &mut self,
        http_client: &reqwest::Client,
    ) -> super::ConfigurationResult<String> {
        self.load_contents(http_client, None).await
    }

    async fn load_contents(
        &mut self,
        http_client: &reqwest::Client,
        failures: Option<&super::FilterFailureStore>,
    ) -> super::ConfigurationResult<String> {
        self.get_contents_in_directory(http_client, &get_filter_directory()?, failures)
            .await
    }

    async fn get_contents_in_directory(
        &mut self,
        http_client: &reqwest::Client,
        filters_directory: &Path,
        failures: Option<&super::FilterFailureStore>,
    ) -> super::ConfigurationResult<String> {
        let filter_path = filters_directory.join(&self.file_name);
        if let Some(contents) = self.read_valid_cache(&filter_path).await? {
            return Ok(contents);
        }

        // Recover installations with an empty/missing <hash>.txt alongside a
        // populated <hash>. Only consider the exact hash-named sibling, and
        // preserve it while repairing the configured cache filename.
        if let Some(hash) = self
            .file_name
            .strip_suffix(".txt")
            .filter(|hash| hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            let alternate_path = filters_directory.join(hash);
            if let Some(contents) = self.read_valid_cache(&alternate_path).await? {
                log::warn!(
                    "Recovering filter '{}' from {}",
                    self.diagnostic_title(),
                    alternate_path.display()
                );
                // A read-only cache must not stop us using the recovered rules.
                if let Err(err) = write_filter_cache(&filter_path, &contents).await {
                    log::warn!(
                        "Unable to repair filter cache {}: {err}",
                        filter_path.display()
                    );
                }
                return Ok(contents);
            }
        }

        // Only a successful download proves the source recovered. Reading
        // either cached copy above must preserve the last refresh error.
        let contents = self
            .update_in_directory(http_client, filters_directory)
            .await?;
        if let Some(failures) = failures {
            failures.clear(&self.file_name);
        }
        Ok(contents)
    }

    async fn read_valid_cache(&self, path: &Path) -> super::ConfigurationResult<Option<String>> {
        let bytes = match fs::read(path).await {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let contents = match String::from_utf8(bytes) {
            Ok(contents) => validated_filter(self, contents).await,
            Err(err) => Err(err.utf8_error().into()),
        };
        match contents {
            Ok(contents) => Ok(Some(contents)),
            Err(err) => {
                log::warn!("Ignoring invalid filter cache {}: {err}", path.display());
                Ok(None)
            }
        }
    }
}

pub(crate) struct FilterDownload {
    pub filter: Filter,
    file: super::StagedFile,
}

impl FilterDownload {
    pub async fn read(&self) -> std::io::Result<String> {
        self.file.read().await
    }

    pub async fn publish(self, failures: &super::FilterFailureStore) -> Result<(), String> {
        if let Err(err) = self.file.publish().await {
            failures.record(&self.filter, &err.to_string());
            return Err(format!(
                "Unable to cache '{}': {err}",
                self.filter.diagnostic_title()
            ));
        }
        failures.clear(&self.filter.file_name);
        Ok(())
    }
}

async fn write_filter_cache(path: &Path, contents: &str) -> std::io::Result<()> {
    super::StagedFile::write(path.to_owned(), contents)
        .await?
        .publish()
        .await
}

impl std::fmt::Display for Filter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Filter {{ enabled: {}, title: {}, group: {}, file_name: {} }}",
            self.enabled,
            self.diagnostic_title(),
            self.group,
            self.file_name,
        )
    }
}

impl std::fmt::Debug for Filter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl From<DefaultFilter> for Filter {
    fn from(default_filter: DefaultFilter) -> Self {
        Self {
            enabled: default_filter.enabled_by_default,
            title: default_filter.title,
            group: match default_filter.group.as_str() {
                "default" => FilterGroup::Default,
                "regional" => FilterGroup::Regional,
                "ads" => FilterGroup::Ads,
                "privacy" => FilterGroup::Privacy,
                "malware" => FilterGroup::Malware,
                "social" => FilterGroup::Social,
                _ => unreachable!(),
            },
            file_name: default_filter.file_name,
            url: default_filter.url,
        }
    }
}

/// Returns `Ok(())` only when the response is served as a `text/plain` filter list.
///
/// A URL returning a `200` is not sufficient on its own: it may serve an HTML error page, a
/// redirect landing page or any other content. Filter lists are served as `text/plain`, so a
/// different Content-Type (most commonly `text/html`) means the URL does not point to a list.
fn validate_filter_content_type(
    filter: &Filter,
    response: &reqwest::Response,
) -> super::ConfigurationResult<()> {
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();

    // `starts_with` so that a charset suffix (e.g. `text/plain; charset=utf-8`) still matches.
    if content_type.starts_with("text/plain") {
        return Ok(());
    }

    Err(super::ConfigurationError::FilterValidationError(format!(
        "The URL for '{}' does not point to a filter list (expected a \"text/plain\" response, got \"{}\")",
        filter.diagnostic_title(),
        if content_type.is_empty() {
            "no Content-Type"
        } else {
            &content_type
        }
    )))
}

// Validation of response or query rules can itself compile regular expressions.
// Keep this off request workers for both downloads and cache hits.
async fn validated_filter(filter: &Filter, contents: String) -> super::ConfigurationResult<String> {
    let filter = filter.clone();
    tokio::task::spawn_blocking(move || {
        validate_filter_rules(&filter, &contents)?;
        Ok(contents)
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Verifies at least one rule is present.
fn validate_filter_rules(filter: &Filter, contents: &str) -> super::ConfigurationResult<()> {
    for_each_active_line(contents, |_, _| {}).map_err(|error| {
        super::ConfigurationError::FilterValidationError(format!(
            "{}: {error}",
            filter.diagnostic_title()
        ))
    })?;
    // Preserve the cache check across conditional branches. A valid list may
    // have no rules for this platform. Stop at the first usable rule.
    let options = parse_options(is_trusted_source(&filter.url));
    let mut parser = adblock::lists::FilterParser::default();
    let mut response_error = None;
    let has_rule = contents.lines().any(|line| {
        let line = line.trim().trim_start_matches('\u{feff}');
        match parser
            .parse(line, false, options)
            .map_err(|failure| failure.error)
        {
            Ok(_) => true,
            Err(adblock::lists::FilterParseError::Network(
                adblock::filters::network::NetworkFilterError::Response(reason),
            )) => {
                response_error = Some(reason);
                false
            }
            Err(_) => false,
        }
    });
    if !has_rule {
        let reason = response_error
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        return Err(super::ConfigurationError::FilterValidationError(format!(
            "Filter '{}' contains no parseable filter rules{reason}",
            filter.diagnostic_title()
        )));
    }

    Ok(())
}

pub(crate) async fn get_filter(
    filter: &mut Filter,
    http_client: &reqwest::Client,
) -> super::ConfigurationResult<String> {
    download::get_filter(filter, http_client).await
}

fn get_filter_directory() -> super::ConfigurationResult<PathBuf> {
    let filter_dir: PathBuf = match env::var("PRIVAXY_FILTER_PATH") {
        Ok(val) => PathBuf::from(&val),
        // Assume home directory
        Err(_) => PathBuf::from(FILTERS_DIRECTORY_NAME),
    };
    Ok(super::get_base_directory()?.join(filter_dir))
}

pub(crate) async fn get_filters_content(
    configuration: &mut super::Configuration,
    http_client: &reqwest::Client,
    filter_failure_store: &super::FilterFailureStore,
    mut refreshed: BTreeMap<String, String>,
) -> Vec<FilterList> {
    let mut filters = Vec::new();
    let enabled_count = configuration
        .filters
        .iter()
        .filter(|filter| filter.enabled)
        .count();
    log::info!("Loading {enabled_count} enabled filter lists");

    let duplicates = &configuration.duplicate_filter_names();
    let futures = configuration.get_enabled_filters().map(|filter| {
        // A receipt must cover the downloaded bytes even if the on-disk
        // cache changes while other subscriptions are still loading.
        let contents = refreshed.remove(&filter.file_name);
        async move {
            // A shared cache cannot be attributed to either source or its
            // permissions. Report the conflict like other unusable lists.
            if duplicates.contains(&filter.file_name) {
                return (
                    filter,
                    Err(super::ConfigurationError::DuplicateFilterFileName),
                );
            }
            let result = match contents {
                Some(contents) => Ok(contents),
                None => {
                    filter
                        .load_contents(http_client, Some(filter_failure_store))
                        .await
                }
            };
            (filter, result)
        }
    });

    let results = futures::future::join_all(futures).await;
    for (filter, result) in results {
        match result {
            Ok(filter_content) => {
                log::debug!(
                    "Loaded filter '{}': {} bytes",
                    filter.diagnostic_title(),
                    filter_content.len()
                );
                filters.push(FilterList {
                    custom: false,
                    name: filter.diagnostic_title().to_owned(),
                    contents: filter_content,
                    trusted: is_trusted_source(&filter.url),
                });
            }
            // A fetch failure here includes a filter whose URL has stopped serving a
            // `text/plain` list (see `validate_filter_content_type`); we record it for the
            // web UI and drop it from the engine rather than aborting the whole rebuild.
            Err(err) => {
                log::warn!(
                    "Unable to load filter '{}': {err}",
                    filter.diagnostic_title()
                );
                if !matches!(err, super::ConfigurationError::DuplicateFilterFileName) {
                    filter_failure_store.record(filter, &err.to_string());
                }
            }
        }
    }

    log::info!(
        "Loaded {} of {enabled_count} enabled filter lists; {} custom rules",
        filters.len(),
        configuration.custom_filters.len()
    );
    if enabled_count > 0 && filters.is_empty() {
        log::error!("No enabled filter lists could be loaded; only custom rules are available");
    }

    // Custom rules are explicitly supplied by the operator. Keep their order
    // and scope together so conditional blocks can span multiple lines.
    if !configuration.custom_filters.is_empty() {
        filters.push(FilterList {
            custom: true,
            name: "Custom filters".to_owned(),
            contents: configuration.custom_filters.join("\n"),
            trusted: true,
        });
    }
    filters
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn test_client() -> reqwest::Client {
        crate::install_tls_provider();
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    pub(super) fn subscription(url: &str, enabled: bool) -> Filter {
        Filter {
            enabled,
            title: "Existing subscription".to_owned(),
            group: FilterGroup::Default,
            file_name: calc_filter_filename(url),
            url: Url::parse(url).unwrap(),
        }
    }

    #[test]
    fn source_migration_preserves_settings_and_uses_new_cache_names() {
        let mut filters: Vec<_> = ["filters", "badware", "privacy", "quick-fixes", "unbreak"]
            .iter().enumerate().map(|(index, name)| subscription(
                &format!("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/{name}.txt"),
                index % 2 == 0,
            )).collect();
        let unchanged = subscription("https://example.test/custom.txt", false);
        let mobile = subscription("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-mobile.txt", false);
        filters.extend([unchanged.clone(), mobile.clone()]);
        let old = filters.clone();
        assert!(migrate_ublock_sources(&mut filters));
        assert_eq!(filters.len(), old.len());
        for (before, after) in old[..5].iter().zip(&filters[..5]) {
            assert_eq!(before.enabled, after.enabled);
            assert_eq!(before.group, after.group);
            assert_ne!(before.file_name, after.file_name);
            assert_eq!(after.file_name, calc_filter_filename(after.url.as_str()));
            assert!(DefaultFilters::new()
                .file_names()
                .contains(&after.file_name));
        }
        assert_eq!(filters[5..], [unchanged, mobile]);
        let migrated = filters.clone();
        assert!(!migrate_ublock_sources(&mut filters));
        assert_eq!(filters, migrated);
    }

    #[test]
    fn existing_cdn_subscription_wins_over_legacy_duplicates() {
        let cdn = "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/filters.min.txt";
        for enabled in [true, false] {
            let mut canonical = subscription(cdn, enabled);
            canonical.title = "My CDN subscription".to_owned();
            let mut filters = vec![
                subscription("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt", !enabled),
                canonical.clone(),
                subscription("https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/filters.txt", !enabled),
            ];
            assert!(migrate_ublock_sources(&mut filters));
            assert_eq!(filters, [canonical]);
        }
    }

    #[test]
    fn migration_recognizes_explicit_branch_refs_without_adding_absent_lists() {
        let mut filters = vec![subscription("https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/privacy.txt", false)];
        assert!(migrate_ublock_sources(&mut filters));
        assert_eq!(filters.len(), 1);
        assert!(!filters[0].enabled);
        assert!(filters[0]
            .url
            .as_str()
            .ends_with("uAssetsCDN/main/filters/privacy.min.txt"));
        let mut empty = Vec::new();
        assert!(!migrate_ublock_sources(&mut empty));
        assert!(empty.is_empty());
    }

    #[test]
    fn diagnostic_titles_are_bounded_and_single_line() {
        assert_eq!(filter_diagnostic_title("Local", ""), "Local");
        for title in [
            "a\nb",
            "a\x1bb",
            &"x".repeat(129),
            "https://private.test/key",
        ] {
            assert_eq!(filter_diagnostic_title(title, ""), "[redacted]");
        }
    }

    #[test]
    fn subscriptions_can_contain_only_response_filters() {
        let ordinary = cached_filter();
        let trusted = subscription(
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt",
            true,
        );
        let replace = r#"||example.test/api?$replace=/"adSlots"/"no_ads"/"#;
        assert!(
            validate_filter_rules(&ordinary, "||example.test/api?$jsonprune=$..[adSlots]").is_ok()
        );
        assert!(validate_filter_rules(&trusted, replace).is_ok());
        assert!(validate_filter_rules(&ordinary, replace)
            .unwrap_err()
            .to_string()
            .contains("trusted"));
        assert!(validate_filter_rules(&trusted, "*$replace=/bad/good/q")
            .unwrap_err()
            .to_string()
            .contains("flag"));
    }

    #[test]
    fn subscription_validation_skips_repeated_invalid_selectors_until_a_usable_rule() {
        let filter = cached_filter();
        let invalid = "*$removeparam=/[a-z]{1,32}extraflag=|^$/\n".repeat(64);
        assert!(validate_filter_rules(&filter, &format!("{invalid}/blocked.js")).is_ok());
        assert!(validate_filter_rules(&filter, &format!("/blocked.js\n{invalid}")).is_ok());
        let failure = validate_filter_rules(&filter, &invalid).unwrap_err();
        assert!(failure.to_string().contains("no parseable filter rules"));
    }

    #[test]
    fn malformed_conditional_lists_are_not_accepted_into_the_cache() {
        let filter = cached_filter();
        assert!(validate_filter_rules(&filter, "!#if false\n||ads.example.com^").is_err());
        assert!(validate_filter_rules(&filter, "!#if false\n||ads.example.com^\n!#endif").is_ok());
    }

    pub(super) struct TestCache(pub(super) PathBuf);

    impl TestCache {
        pub(super) fn new() -> Self {
            let directory = std::env::temp_dir().join(format!(
                "privaxy-filter-cache-{}",
                super::super::generate_random_hex(8)
            ));
            std::fs::create_dir(&directory).unwrap();
            Self(directory)
        }
    }

    impl Drop for TestCache {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn cached_filter() -> Filter {
        // An unsupported download scheme makes unintended network fallbacks
        // fail immediately, without a listener or a process-global env override.
        let url = Url::parse("file:///filter-cache-test.txt").unwrap();
        Filter {
            enabled: true,
            title: "Cache fixture".into(),
            group: FilterGroup::Ads,
            file_name: calc_filter_filename(url.as_str()),
            url,
        }
    }

    #[tokio::test]
    async fn missing_or_invalid_cache_recovers_matching_extensionless_rules() {
        let cache = TestCache::new();
        let mut filter = cached_filter();
        let path = cache.0.join(&filter.file_name);
        let alternate = path.with_extension("");
        let rules = "||ads.example.com^\nexample.com##.banner\n";
        fs::write(&alternate, rules).await.unwrap();
        let client = test_client();

        for invalid in [
            None,
            Some(b"".as_slice()),
            Some(b" \r\n\t".as_slice()),
            Some(b"[Adblock Plus 2.0]\n! No rules\n".as_slice()),
            Some(b"\xff\xfe".as_slice()),
        ] {
            if let Some(bytes) = invalid {
                fs::write(&path, bytes).await.unwrap();
            }
            let contents = filter
                .get_contents_in_directory(&client, &cache.0, None)
                .await
                .unwrap();
            assert_eq!(contents, rules);
            assert_eq!(fs::read_to_string(&path).await.unwrap(), rules);
            assert_eq!(fs::read_to_string(&alternate).await.unwrap(), rules);
        }
    }

    #[tokio::test]
    async fn valid_configured_cache_takes_precedence_over_extensionless_copy() {
        let cache = TestCache::new();
        let mut filter = cached_filter();
        let path = cache.0.join(&filter.file_name);
        let rules = "||current.example.com^\n";
        fs::write(&path, rules).await.unwrap();
        fs::write(path.with_extension(""), "||old.example.com^\n")
            .await
            .unwrap();
        assert_eq!(
            filter
                .get_contents_in_directory(&test_client(), &cache.0, None)
                .await
                .unwrap(),
            rules
        );
    }

    #[tokio::test]
    async fn unusable_caches_trigger_download_and_surface_its_failure() {
        let cache = TestCache::new();
        let mut filter = cached_filter();
        let path = cache.0.join(&filter.file_name);
        fs::write(&path, "").await.unwrap();
        fs::write(path.with_extension(""), "! Also has no rules\n")
            .await
            .unwrap();
        let error = filter
            .get_contents_in_directory(&test_client(), &cache.0, None)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            super::super::ConfigurationError::UnableToRetrieveDefaultFilters(_)
        ));
    }

    #[tokio::test]
    async fn rejected_download_keeps_the_previous_cache_and_cleans_up() {
        let cache = TestCache::new();
        let filter = cached_filter();
        let path = cache.0.join(&filter.file_name);
        fs::write(&path, "/previous.js").await.unwrap();
        let file = super::super::StagedFile::write(path.clone(), "/fresh.js")
            .await
            .unwrap();
        assert_eq!(file.read().await.unwrap(), "/fresh.js");
        assert_eq!(fs::read_to_string(&path).await.unwrap(), "/previous.js");
        drop(file);
        assert_eq!(fs::read_to_string(&path).await.unwrap(), "/previous.js");
        assert_eq!(std::fs::read_dir(&cache.0).unwrap().count(), 1);

        let failures = super::super::FilterFailureStore::new();
        let directory = cache.0.join("directory");
        fs::create_dir(&directory).await.unwrap();
        let file = super::super::StagedFile::write(directory, "/fresh.js")
            .await
            .unwrap();
        let download = FilterDownload {
            file,
            filter: filter.clone(),
        };
        assert!(download.publish(&failures).await.is_err());
        assert_eq!(failures.entries()[0].file_name, filter.file_name);
        assert_eq!(std::fs::read_dir(&cache.0).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn cache_replacement_preserves_the_complete_file_for_existing_readers() {
        use std::io::Read;

        let cache = TestCache::new();
        let path = cache.0.join("filter.txt");
        let old_rules = "||old.example.com^\n";
        let new_rules = "||new.example.com^\n";
        fs::write(&path, old_rules).await.unwrap();
        let mut reader = std::fs::File::open(&path).unwrap();

        write_filter_cache(&path, new_rules).await.unwrap();

        let mut contents = String::new();
        reader.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, old_rules);
        assert_eq!(fs::read_to_string(&path).await.unwrap(), new_rules);
        assert_eq!(std::fs::read_dir(&cache.0).unwrap().count(), 1);
    }

    /// The `is_default` API check identifies built-in lists by file name, so
    /// every default filter's file name must stay derived from its URL and
    /// the set must not silently collapse through duplicates.
    #[test]
    fn default_filter_file_names_are_derived_from_urls() {
        let defaults = DefaultFilters::new();
        let list = defaults.list();
        let file_names = defaults.file_names();

        assert!(!list.is_empty());
        assert_eq!(file_names.len(), list.len());
        for filter in list {
            assert_eq!(filter.file_name, calc_filter_filename(filter.url.as_str()));
        }
    }
}
