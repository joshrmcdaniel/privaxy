use serde::{Deserialize, Serialize};
use serde_with::{As, DisplayFromStr};
use url::Url;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub enum FilterGroup {
    Default,
    Regional,
    Ads,
    Privacy,
    Malware,
    Social,
}

// Derived filenames use lowercase names. JSON and the UI use the enum names.
impl std::fmt::Display for FilterGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            FilterGroup::Default => "default",
            FilterGroup::Regional => "regional",
            FilterGroup::Ads => "ads",
            FilterGroup::Privacy => "privacy",
            FilterGroup::Malware => "malware",
            FilterGroup::Social => "social",
        };
        write!(f, "{name}")
    }
}

impl FilterGroup {
    pub fn as_str(self) -> &'static str {
        match self {
            FilterGroup::Default => "Default",
            FilterGroup::Regional => "Regional",
            FilterGroup::Ads => "Ads",
            FilterGroup::Privacy => "Privacy",
            FilterGroup::Malware => "Malware",
            FilterGroup::Social => "Social",
        }
    }

    pub const fn values() -> [Self; 6] {
        [
            FilterGroup::Default,
            FilterGroup::Regional,
            FilterGroup::Ads,
            FilterGroup::Privacy,
            FilterGroup::Malware,
            FilterGroup::Social,
        ]
    }
}

/// Both POST and DELETE on `/api/filters` take this body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRequest {
    pub enabled: bool,
    pub title: String,
    pub group: FilterGroup,
    // Keep URL input out of errors that Warp may log. Url's built-in
    // deserializer includes the submitted string on a parse failure.
    #[serde(with = "As::<DisplayFromStr>")]
    pub url: Url,
}

impl FilterRequest {
    pub fn new(title: String, group: FilterGroup, url: Url) -> Self {
        Self {
            enabled: true,
            title,
            group,
            url,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFilterRequest {
    /// A URL change can also change the derived filename.
    pub old_file_name: String,
    pub title: String,
    pub group: FilterGroup,
    #[serde(with = "As::<DisplayFromStr>")]
    pub url: Url,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFilterStatusRequest {
    pub enabled: bool,
    pub file_name: String,
}

/// One item from `GET /api/filters`. The server derives `is_default` from
/// the list of built-in filenames when it builds the response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterResponse {
    pub enabled: bool,
    pub title: String,
    pub group: FilterGroup,
    pub file_name: String,
    pub url: String,
    /// Built-in lists can only be enabled or disabled.
    pub is_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterFailureResponse<T = String> {
    pub file_name: String,
    pub title: String,
    pub url: String,
    pub group: FilterGroup,
    pub last_error: String,
    pub last_seen: T,
    pub count: u64,
    pub is_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterStatusResponse {
    pub response_rule_limit: usize,
    pub disabled_response_modifiers: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct RefreshFiltersResponse {
    pub updated: usize,
    pub failed: usize,
}
