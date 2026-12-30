//! Validate each daemon payload before either output mode sees it. Keep the
//! original JSON so additional fields from newer daemons survive printing.
use filterlists_api as catalog;
use privaxy_types::{
    auth::ApiKeyResponse,
    control::{self, Operation},
    filters::{
        FilterFailureResponse, FilterResponse, FilterStatusResponse, RefreshFiltersResponse,
    },
    settings,
    statistics::{HistoryEvent, HistoryResponse, StatisticsEvent, StatisticsSettingsResponse},
    userscripts::{RefreshUserScriptResponse, UserScriptsResponse},
    version::{UpdateCheckResponse, VersionResponse},
    AddExclusionResponse, InclusionSettings, LogEvent, RequestEvent, TlsFailureResponse,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;

fn object<T: DeserializeOwned>(value: &Value) -> bool {
    value.is_object() && T::deserialize(value).is_ok()
}

// Avoid allocating a second copy of an entire log or catalog response.
fn rows<T: DeserializeOwned>(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|rows| rows.iter().all(object::<T>))
}

pub(super) fn validator(operation: &Operation) -> fn(&Value) -> bool {
    use Operation::*;
    match operation {
        Status => |v| {
            v.is_object()
                && control::Status::deserialize(v)
                    .is_ok_and(|s| s.proxy_ready == s.proxy_address.is_some())
        },
        Version => object::<VersionResponse>,
        CheckUpdates => object::<UpdateCheckResponse>,
        Reload | SetNetworkSettings(_) => |v| v == "reload_requested",
        BlockingEnabled | SetBlockingEnabled(_) => Value::is_boolean,
        WatchRequests => object::<RequestEvent>,
        RecentLogs => rows::<LogEvent>,
        WatchLogs => object::<LogEvent>,
        Statistics | WatchStatistics => object::<StatisticsEvent>,
        History(_) => object::<HistoryResponse>,
        WatchHistory(_) => object::<HistoryEvent>,
        StatisticsSettings | SetStatisticsSettings(_) => object::<StatisticsSettingsResponse>,
        Filters => rows::<FilterResponse>,
        FilterStatus => object::<FilterStatusResponse>,
        FilterFailures => rows::<FilterFailureResponse>,
        RefreshFilters => object::<RefreshFiltersResponse>,
        CustomFilters | Exclusions | DefaultExclusions | UserscriptBody(_) | CaCertificate
        | ExportPac => Value::is_string,
        CatalogFilters => rows::<catalog::Filter>,
        CatalogFilter(_) => object::<catalog::FilterDetails>,
        CatalogLanguages => rows::<catalog::FilterLanguage>,
        CatalogLicenses => rows::<catalog::FilterLicense>,
        CatalogSyntaxes => rows::<catalog::FilterListSyntax>,
        CatalogTags => rows::<catalog::FilterTag>,
        AddExclusion(_) => object::<AddExclusionResponse>,
        Inclusions => object::<InclusionSettings>,
        TlsFailures => rows::<TlsFailureResponse>,
        Userscripts => object::<UserScriptsResponse>,
        RefreshUserscripts(_) => rows::<RefreshUserScriptResponse>,
        NetworkSettings => object::<settings::NetworkResponse>,
        PacSettings => object::<settings::PacSettings>,
        PacStatus => object::<settings::PacStatus>,
        DebugSettings => |v| {
            // Defaults are for configuration input. The daemon reports all four.
            object::<settings::DebugSettings>(v)
                && super::DEBUG_FIELDS.iter().all(|key| v.get(key).is_some())
        },
        SetDebugSettings(_) => |v| v == "applied" || v == "reload_requested",
        Account => object::<control::AccountStatus>,
        ApiKey | RotateApiKey => object::<ApiKeyResponse>,
        ClearHistory
        | SetFilterStatus(_)
        | AddFilter(_)
        | UpdateFilter(_)
        | DeleteFilter(_)
        | DeleteFilterByName(_)
        | SetCustomFilters(_)
        | SetExclusions(_)
        | SetInclusions(_)
        | IgnoreTlsFailure(_)
        | SetUserscriptEngine(_)
        | SetUserscriptStatus(_)
        | AddUserscript(_)
        | UpdateUserscript(_)
        | DeleteUserscript(_)
        | ValidateCa(_)
        | ReplaceCa(_)
        | SetPacSettings(_)
        | SetupAccount(_)
        | ChangePassword(_) => Value::is_null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn streams_validate_each_event_against_the_requested_feed() {
        let log = json!({"now":"now","level":"INFO","target":"test","message":"ok","extra":1});
        assert!(validator(&Operation::WatchLogs)(&log));
        assert!(!validator(&Operation::WatchRequests)(&log));
        assert!(!validator(&Operation::WatchStatistics)(&json!({})));
        let history = validator(&Operation::WatchHistory(Default::default()));
        assert!(history(&json!({"type":"error","error":"unavailable"})));
        assert!(!history(&json!({"type":"snapshot","snapshot":{}})));
    }

    #[test]
    fn settings_replies_require_reported_fields_and_known_outcomes() {
        let debug = validator(&Operation::DebugSettings);
        assert!(!debug(&json!({})));
        assert!(debug(&json!(settings::DebugSettings::default())));
        let reload = validator(&Operation::Reload);
        assert!(reload(&json!("reload_requested")));
        assert!(!reload(&json!("applied")));
    }
}
