//! Local administration protocol. Send one newline-terminated JSON request
//! per connection. No Debug implementation on requests containing credentials.
use crate::{
    auth::{ChangePasswordRequest, SetupRequest},
    filters::{FilterRequest, UpdateFilterRequest, UpdateFilterStatusRequest},
    settings::{CaRequest, DebugSettings, UpdateNetworkRequest, UpdatePacRequest},
    statistics::{HistoryQuery, StatisticsSettings},
    userscripts::{
        AddUserScriptRequest, DeleteUserScriptRequest, RefreshUserScriptRequest,
        UpdateUserScriptEngineRequest, UpdateUserScriptRequest, UpdateUserScriptStatusRequest,
    },
    InclusionSettings,
};
use serde::{Deserialize, Serialize};

pub const VERSION: u32 = 1;
/// Includes the final newline and accommodates escaped 2 MiB script bodies.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub version: u32,
    #[serde(flatten)]
    pub operation: Operation,
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "op",
    content = "args",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Operation {
    Status,
    Version,
    CheckUpdates,
    Reload,
    BlockingEnabled,
    SetBlockingEnabled(bool),
    WatchRequests,
    RecentLogs,
    WatchLogs,
    Statistics,
    WatchStatistics,
    History(HistoryQuery),
    WatchHistory(HistoryQuery),
    ClearHistory,
    StatisticsSettings,
    SetStatisticsSettings(StatisticsSettings),
    Filters,
    FilterStatus,
    FilterFailures,
    SetFilterStatus(Vec<UpdateFilterStatusRequest>),
    AddFilter(FilterRequest),
    UpdateFilter(UpdateFilterRequest),
    /// Legacy URL-based operation retained for v1 clients.
    DeleteFilter(FilterRequest),
    /// Resolve the exact entry under the daemon's configuration lock.
    DeleteFilterByName(String),
    RefreshFilters,
    CustomFilters,
    SetCustomFilters(String),
    CatalogFilters,
    CatalogFilter(u32),
    CatalogLanguages,
    CatalogLicenses,
    CatalogSyntaxes,
    CatalogTags,
    Exclusions,
    DefaultExclusions,
    SetExclusions(String),
    AddExclusion(String),
    Inclusions,
    SetInclusions(InclusionSettings),
    TlsFailures,
    IgnoreTlsFailure(String),
    Userscripts,
    UserscriptBody(String),
    SetUserscriptEngine(UpdateUserScriptEngineRequest),
    SetUserscriptStatus(Vec<UpdateUserScriptStatusRequest>),
    AddUserscript(AddUserScriptRequest),
    UpdateUserscript(UpdateUserScriptRequest),
    DeleteUserscript(DeleteUserScriptRequest),
    RefreshUserscripts(RefreshUserScriptRequest),
    NetworkSettings,
    SetNetworkSettings(UpdateNetworkRequest),
    CaCertificate,
    ValidateCa(CaRequest),
    ReplaceCa(CaRequest),
    PacSettings,
    SetPacSettings(UpdatePacRequest),
    PacStatus,
    ExportPac,
    DebugSettings,
    SetDebugSettings(DebugSettings),
    Account,
    SetupAccount(SetupRequest),
    ChangePassword(ChangePasswordRequest),
    ApiKey,
    RotateApiKey,
}

#[derive(Serialize, Deserialize)]
pub struct Response<T> {
    pub version: u32,
    #[serde(flatten)]
    pub reply: Reply<T>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Reply<T> {
    Ok(T),
    Error { code: String, message: String },
    Ready,
    Event(T),
    Dropped { count: u64 },
}

#[derive(Serialize, Deserialize)]
pub struct Status {
    pub headless: bool,
    pub proxy_ready: bool,
    pub proxy_address: Option<std::net::SocketAddr>,
    pub failed_lists: usize,
    pub blocking_enabled: bool,
}

#[derive(Serialize, Deserialize)]
pub struct AccountStatus {
    pub setup_required: bool,
    pub username: Option<String>,
}
