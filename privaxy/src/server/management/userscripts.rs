use super::{ManagementError, PrivaxyHandle, Result};
use crate::configuration::{
    calc_local_userscript_filename, calc_userscript_filename, fetch_userscript, Configuration,
    ConfigurationError, UserScript, UserScriptMetadata,
};
use crate::proxy::userscripts::{reload_userscripts, UserScriptStore};
use privaxy_types::userscripts::{
    AddUserScriptRequest, DeleteUserScriptRequest, RefreshUserScriptRequest,
    RefreshUserScriptResponse, UpdateUserScriptEngineRequest, UpdateUserScriptRequest,
    UpdateUserScriptStatusRequest, UserScriptResponse, UserScriptsResponse,
};
use url::Url;

fn missing_script() -> ManagementError {
    ManagementError::Invalid("No such userscript".into())
}

fn script_error(err: ConfigurationError) -> ManagementError {
    match err {
        ConfigurationError::UserScript(err) => ManagementError::Invalid(err.to_string()),
        ConfigurationError::UserScriptFetchError(message) => ManagementError::Invalid(message),
        ConfigurationError::UserScriptNotFound(_) => missing_script(),
        ConfigurationError::DuplicateUserscriptFileName => {
            ManagementError::Conflict(err.to_string())
        }
        ConfigurationError::UnableToRetrieveDefaultFilters(err) => ManagementError::Upstream(
            format!("Could not download userscript: {}", err.without_url()),
        ),
        err => ManagementError::Save(err),
    }
}

/// Turn a stored script plus its on-disk body into the UI representation,
/// reporting rather than hiding a body that cannot be read or parsed.
///
/// Compile warnings (an unreachable `@require`, say) are read from the live
/// store rather than recomputed, so the UI reports exactly what the injection
/// path is actually working with. A disabled script is absent from the store and
/// therefore has no warnings — it isn't being injected at all.
async fn describe_script(
    script: &UserScript,
    user_script_store: &UserScriptStore,
) -> UserScriptResponse {
    let mut response = UserScriptResponse {
        enabled: script.enabled,
        title: script.title.clone(),
        file_name: script.file_name.clone(),
        url: script.url.as_ref().map(|url| url.to_string()),
        version: None,
        description: None,
        run_at: None,
        matches: Vec::new(),
        grants: Vec::new(),
        no_frames: false,
        error: None,
        warnings: user_script_store
            .find(&script.file_name)
            .map(|compiled| compiled.warnings.clone())
            .unwrap_or_default(),
    };

    let body = match script.read_body().await {
        Ok(body) => body,
        Err(err) => {
            response.error = Some(format!("Unable to read the script body: {err}"));
            return response;
        }
    };

    match UserScriptMetadata::parse(&body) {
        Ok(metadata) => {
            response.version = metadata.version.clone();
            response.description = metadata.description.clone();
            response.run_at = Some(metadata.run_at.as_token().to_string());
            response.no_frames = metadata.no_frames;
            response.grants = metadata.grants.clone();
            response.matches = metadata
                .matches
                .iter()
                .map(|pattern| pattern.as_str().to_string())
                .chain(
                    metadata
                        .includes
                        .iter()
                        .map(|pattern| pattern.as_str().to_string()),
                )
                .collect();
        }
        Err(err) => response.error = Some(err.to_string()),
    }

    response
}

impl PrivaxyHandle {
    pub async fn userscripts(&self) -> Result<UserScriptsResponse> {
        let config = self.read().await?.userscripts;
        let mut scripts = Vec::with_capacity(config.scripts.len());
        for script in &config.scripts {
            scripts.push(describe_script(script, &self.0.server.user_script_store).await);
        }
        Ok(UserScriptsResponse {
            enabled: config.enabled,
            allow_private_network_requests: config.allow_private_network_requests,
            scripts,
        })
    }

    pub async fn userscript_body(&self, file_name: &str) -> Result<String> {
        let config = self.read().await?;
        let index = config.userscripts.index(file_name).map_err(script_error)?;
        let script = &config.userscripts.scripts[index];
        script.read_body().await.map_err(ManagementError::Read)
    }

    // All writers take the script lock first, including SIGHUP and the daily
    // refresh. Release the configuration lock before fetching external assets.
    async fn apply_userscripts(&self, config: Configuration) {
        reload_userscripts(
            &self.0.server.user_script_store,
            &config,
            &self.0.management_client,
        )
        .await;
    }

    pub async fn set_userscript_engine(
        &self,
        request: UpdateUserScriptEngineRequest,
    ) -> Result<()> {
        let _scripts = self.0.script_lock.lock().await;
        let config = {
            let mut edit = self.edit().await?;
            if let Some(enabled) = request.enabled {
                edit.config.userscripts.enabled = enabled;
            }
            if let Some(allowed) = request.allow_private_network_requests {
                edit.config.userscripts.allow_private_network_requests = allowed;
            }
            edit.save().await?;
            self.0
                .private_network_access
                .set(edit.config.userscripts.allow_private_network_requests);
            edit.config
        };
        self.apply_userscripts(config).await;
        Ok(())
    }

    pub async fn set_userscript_status(
        &self,
        changes: Vec<UpdateUserScriptStatusRequest>,
    ) -> Result<()> {
        let _scripts = self.0.script_lock.lock().await;
        let config = {
            let mut edit = self.edit().await?;
            // Validate the whole batch before saving any of it.
            for change in changes {
                let scripts = &mut edit.config.userscripts;
                let index = scripts.index(&change.file_name).map_err(script_error)?;
                scripts.scripts[index].enabled = change.enabled;
            }
            edit.save().await?;
            edit.config
        };
        self.apply_userscripts(config).await;
        Ok(())
    }

    pub async fn add_userscript(&self, request: AddUserScriptRequest) -> Result<()> {
        let (body, url) = match (request.body, request.url) {
            (_, Some(url)) => {
                let url = Url::parse(url.trim())
                    .map_err(|_| ManagementError::Invalid("The script URL is not valid".into()))?;
                let body = fetch_userscript(&url, &self.0.management_client)
                    .await
                    .map_err(script_error)?;
                (body, Some(url))
            }
            (Some(body), None) => (body, None),
            (None, None) => {
                return Err(ManagementError::Invalid(
                    "Provide either a script body or a URL to install from".into(),
                ))
            }
        };
        let file_name = match &url {
            Some(url) => calc_userscript_filename(url.as_str()),
            None => calc_local_userscript_filename(),
        };
        let _scripts = self.0.script_lock.lock().await;
        let config = {
            let mut edit = self.edit().await?;
            if edit.config.userscripts.find(&file_name).is_some() {
                return Err(ManagementError::Conflict(
                    "This userscript is already installed".into(),
                ));
            }
            let script = UserScript {
                enabled: request.enabled,
                title: String::new(),
                file_name,
                url,
            };
            edit.config
                .add_userscript(script, &body)
                .await
                .map_err(script_error)?;
            edit.config
        };
        self.apply_userscripts(config).await;
        Ok(())
    }

    pub async fn update_userscript(&self, request: UpdateUserScriptRequest) -> Result<()> {
        let _scripts = self.0.script_lock.lock().await;
        let config = {
            let mut edit = self.edit().await?;
            edit.config
                .replace_userscript_body(&request.file_name, &request.body)
                .await
                .map_err(script_error)?;
            edit.config
        };
        self.apply_userscripts(config).await;
        Ok(())
    }

    pub async fn delete_userscript(&self, request: DeleteUserScriptRequest) -> Result<()> {
        let _scripts = self.0.script_lock.lock().await;
        let config = {
            let mut edit = self.edit().await?;
            edit.config
                .remove_userscript(&request.file_name)
                .await
                .map_err(script_error)?;
            self.0.server.gm_storage.forget(&request.file_name);
            edit.config
        };
        self.apply_userscripts(config).await;
        Ok(())
    }

    pub async fn refresh_userscripts(
        &self,
        request: RefreshUserScriptRequest,
    ) -> Result<Vec<RefreshUserScriptResponse>> {
        let original = self.read().await?.userscripts;
        let only = request.file_name.as_deref();
        if let Some(file) = only {
            let index = original.index(file).map_err(script_error)?;
            let script = &original.scripts[index];
            if script.url.is_none() {
                return Err(ManagementError::Invalid(
                    "This userscript was pasted rather than installed from a URL, so there is nothing to refresh.".into(),
                ));
            }
        }

        // Never hold either lock over remote requests. A rejected refresh
        // must leave every installed body untouched, including on SIGHUP.
        let updates = original
            .stage_updates(&self.0.management_client, only)
            .await;
        let _scripts = self.0.script_lock.lock().await;
        let (config, outcomes) = {
            let mut edit = self.edit().await?;
            let scripts = &mut edit.config.userscripts;
            if *scripts != original
                || !updates
                    .bodies_unchanged(scripts)
                    .await
                    .map_err(ManagementError::Read)?
            {
                return Err(ManagementError::Conflict(
                    "Userscripts changed during the refresh".into(),
                ));
            }
            let outcomes = updates.publish(scripts).await;
            edit.save().await?;
            (edit.config, outcomes)
        };
        self.apply_userscripts(config).await;
        Ok(outcomes)
    }
}
