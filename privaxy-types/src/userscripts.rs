use serde::{Deserialize, Serialize};

/// Engine settings and all installed scripts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct UserScriptsResponse {
    pub enabled: bool,
    #[serde(default)]
    pub allow_private_network_requests: bool,
    pub scripts: Vec<UserScriptResponse>,
}

/// An installed script, annotated with what its metadata block declares so the
/// UI can show where it runs without parsing JavaScript itself.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct UserScriptResponse {
    pub enabled: bool,
    pub title: String,
    pub file_name: String,
    pub url: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
    pub run_at: Option<String>,
    pub matches: Vec<String>,
    pub grants: Vec<String>,
    pub no_frames: bool,
    /// Set when the stored body could not be read or no longer parses. Such a
    /// script is skipped at injection time, so the UI must be able to say so.
    pub error: Option<String>,
    /// Non-fatal compile problems, e.g. a `@require` library that could not be
    /// fetched. The script still runs, degraded.
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub struct UpdateUserScriptStatusRequest {
    pub file_name: String,
    pub enabled: bool,
}

/// `PUT /api/userscripts/enabled` — the engine-level switches. Both fields are
/// optional so a client may change one without knowing the other's value.
#[derive(Default, Deserialize, Serialize)]
pub struct UpdateUserScriptEngineRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_private_network_requests: Option<bool>,
}

/// Install a script, either from pasted source or by fetching a URL.
#[derive(Deserialize, Serialize)]
pub struct AddUserScriptRequest {
    /// Script source, pasted directly into the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// URL to fetch the script from, for installing from e.g. Greasyfork.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
}

fn enabled_by_default() -> bool {
    true
}

#[derive(Deserialize, Serialize)]
pub struct UpdateUserScriptRequest {
    pub file_name: String,
    pub body: String,
}

#[derive(Deserialize, Serialize)]
pub struct DeleteUserScriptRequest {
    pub file_name: String,
}

/// On-demand refresh via `POST /api/userscripts/update`.
#[derive(Deserialize, Serialize)]
pub struct RefreshUserScriptRequest {
    /// One URL-installed script (even if disabled), or all enabled URL-installed scripts when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
}

/// What happened to one script during a refresh, for reporting to the web UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshUserScriptResponse {
    pub file_name: String,
    pub title: String,
    #[serde(flatten)]
    pub outcome: RefreshOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RefreshOutcome {
    Updated { version: Option<String> },
    AlreadyCurrent,
    Failed { error: String },
}
