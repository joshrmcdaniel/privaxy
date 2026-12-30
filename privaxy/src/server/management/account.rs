use super::{ManagementError, PrivaxyHandle, Result};
use crate::configuration::{generate_random_hex, hash_password, Configuration};
#[cfg(feature = "web")]
use privaxy_types::auth::LoginRequest;
use privaxy_types::auth::{ApiKeyResponse, ChangePasswordRequest, SetupRequest};

/// Internal view for transport authentication. Never serialize or log it.
/// No password hash or CA data is needed to verify or issue a session.
pub(crate) struct Account {
    pub username: Option<String>,
    #[cfg(feature = "web")]
    pub secure: bool,
    #[cfg(feature = "web")]
    pub signing_key: String,
    #[cfg(feature = "web")]
    api_key: String,
}

impl Account {
    fn from_config(config: &Configuration) -> Self {
        Self {
            username: config
                .auth
                .username
                .clone()
                .filter(|_| config.auth.is_set_up()),
            #[cfg(feature = "web")]
            secure: config.network.tls,
            #[cfg(feature = "web")]
            signing_key: config.auth.session_signing_key.clone(),
            #[cfg(feature = "web")]
            api_key: config.auth.api_key.clone(),
        }
    }

    #[cfg(feature = "web")]
    pub fn matches_key(&self, provided: &str) -> bool {
        if provided.is_empty() || provided.len() != self.api_key.len() {
            return false;
        }
        let mut diff = 0;
        for (x, y) in provided.bytes().zip(self.api_key.bytes()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

fn unauthorized() -> ManagementError {
    ManagementError::Unauthorized("Unauthenticated".into())
}

fn password_hash(password: &str) -> Result<String> {
    hash_password(password).map_err(|_| ManagementError::Apply("Failed to hash password".into()))
}

impl PrivaxyHandle {
    pub(crate) async fn account(&self) -> Result<Account> {
        Ok(Account::from_config(&self.read().await?))
    }

    pub async fn setup_account(&self, request: SetupRequest) -> Result<()> {
        self.setup(request).await.map(drop)
    }

    pub(crate) async fn setup(&self, request: SetupRequest) -> Result<Account> {
        if request.username.trim().is_empty() {
            return Err(ManagementError::Invalid("Username is required".into()));
        }
        if request.password.len() < 8 {
            return Err(ManagementError::Invalid(
                "Password must be at least 8 characters".into(),
            ));
        }
        let mut edit = self.edit().await?;
        if edit.config.auth.is_set_up() {
            return Err(ManagementError::Conflict(
                "Account is already set up".into(),
            ));
        }
        // The configuration loader initializes both keys, including for
        // installations upgraded from versions without an account.
        edit.config.auth.username = Some(request.username.trim().to_owned());
        edit.config.auth.password_hash = Some(password_hash(&request.password)?);
        edit.save().await?;
        Ok(Account::from_config(&edit.config))
    }

    #[cfg(feature = "web")]
    pub(crate) async fn login(&self, request: LoginRequest) -> Result<Account> {
        let config = self.read().await?;
        if !config.auth.is_set_up() {
            return Err(ManagementError::Conflict(
                "Account is not yet set up".into(),
            ));
        }
        if !config
            .auth
            .verify_credentials(&request.username, &request.password)
        {
            return Err(ManagementError::Unauthorized("Invalid credentials".into()));
        }
        Ok(Account::from_config(&config))
    }

    pub async fn change_password(&self, request: ChangePasswordRequest) -> Result<()> {
        self.change_password_if(request, |account| account.username.clone())
            .await
            .map(drop)
    }

    /// Check authorization against the same snapshot that will be saved.
    /// A concurrent key rotation must invalidate the old key before the next write.
    pub(crate) async fn change_password_if(
        &self,
        request: ChangePasswordRequest,
        authorize: impl FnOnce(&Account) -> Option<String>,
    ) -> Result<Account> {
        let mut edit = self.edit().await?;
        let account = Account::from_config(&edit.config);
        let username = authorize(&account).ok_or_else(unauthorized)?;
        if !edit
            .config
            .auth
            .verify_credentials(&username, &request.current_password)
        {
            return Err(ManagementError::Unauthorized(
                "Current password is incorrect".into(),
            ));
        }
        if request.new_password.len() < 8 {
            return Err(ManagementError::Invalid(
                "New password must be at least 8 characters".into(),
            ));
        }
        edit.config.auth.password_hash = Some(password_hash(&request.new_password)?);
        edit.save().await?;
        Ok(account)
    }

    pub async fn api_key(&self) -> Result<ApiKeyResponse> {
        self.api_key_if(false, |account| account.username.is_some())
            .await
    }

    pub async fn rotate_api_key(&self) -> Result<ApiKeyResponse> {
        self.api_key_if(true, |account| account.username.is_some())
            .await
    }

    pub(crate) async fn api_key_if(
        &self,
        rotate: bool,
        authorize: impl FnOnce(&Account) -> bool,
    ) -> Result<ApiKeyResponse> {
        let mut edit = self.edit().await?;
        if !authorize(&Account::from_config(&edit.config)) {
            return Err(unauthorized());
        }
        if rotate {
            edit.config.auth.api_key = generate_random_hex(32);
            edit.save().await?;
        }
        Ok(ApiKeyResponse {
            api_key: edit.config.auth.api_key,
        })
    }
}
