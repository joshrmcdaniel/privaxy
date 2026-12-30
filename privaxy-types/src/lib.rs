//! API contracts shared by the native server and browser client.
//! Storage formats, runtime handles and browser form state stay with their owners.
//!
//! Request bodies end in `Request`, query parameters in `Query`, and replies
//! or individual items in a response list in `Response`. Use `Settings` when
//! the same fields are read and written, and `Event` for live stream messages.
//! Nested values and enums keep their domain names.

use serde::{Deserialize, Serialize};

pub mod auth;
pub mod control;
pub mod filters;
pub mod settings;
pub mod statistics;
pub mod userscripts;
pub mod version;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionSettings {
    pub include_only: bool,
    pub inclusions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddExclusionResponse {
    pub added: bool,
}

// Timestamp fields are RFC 3339 strings on the wire. Producers can keep
// native UTC timestamps until serialization. Clients need no clock library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEvent<T = String> {
    pub now: T,
    pub method: String,
    pub url: String,
    pub is_request_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEvent<T = String> {
    pub now: T,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFailureResponse<T = String> {
    pub host: String,
    pub last_seen: T,
    pub count: u64,
    pub likely_pinning: bool,
    pub last_error: String,
}
