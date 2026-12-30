use serde::{Deserialize, Serialize};

// Keep credentials confined to the dedicated inputs and key response.
// Deliberately omit Debug for types carrying secrets.
#[derive(Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

pub type SetupRequest = LoginRequest;

#[derive(Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Serialize, Deserialize)]
pub struct ApiKeyResponse {
    pub api_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthStatusResponse {
    pub authenticated: bool,
    pub setup_required: bool,
    pub username: Option<String>,
}
