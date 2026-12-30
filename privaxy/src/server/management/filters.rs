use super::{Edit, ManagementError, PrivaxyHandle, Result};
use crate::configuration::{
    calc_filter_filename, get_filter, Configuration, ConfigurationError, DefaultFilters, Filter,
    FilterDownload, Rebuild, RebuildPermit,
};
use chrono::{DateTime, Utc};
use privaxy_types::filters::{
    FilterFailureResponse, FilterRequest, FilterResponse, FilterStatusResponse,
    RefreshFiltersResponse, UpdateFilterRequest, UpdateFilterStatusRequest,
};
use tokio::sync::oneshot;

/// A receipt for one specific engine swap, independent of earlier and later edits.
#[derive(Debug)]
pub struct PendingRebuild(oneshot::Receiver<std::result::Result<(), String>>);

impl PendingRebuild {
    pub async fn wait(self) -> Result<()> {
        self.0
            .await
            .map_err(|_| {
                ManagementError::Apply("Filter updater stopped before installing the rules".into())
            })?
            .map_err(ManagementError::Apply)
    }
}

#[derive(Debug)]
pub struct FilterRefresh {
    pub summary: RefreshFiltersResponse,
    pub rebuild: PendingRebuild,
}

struct FilterEdit<'a> {
    edit: Edit<'a>,
    permit: RebuildPermit<'a>,
}

impl FilterEdit<'_> {
    // Submit before dropping the save lock. Queue capacity was reserved
    // before locking, so publication cannot block other settings operations.
    fn queue(
        self,
        downloads: Vec<FilterDownload>,
        refresh: Option<tokio::sync::OwnedMutexGuard<()>>,
    ) -> Result<PendingRebuild> {
        let (applied, receiver) = oneshot::channel();
        self.permit
            .send(Rebuild {
                config: self.edit.config,
                downloads,
                applied: Some(applied),
                refresh,
            })
            .map_err(ManagementError::Apply)?;
        Ok(PendingRebuild(receiver))
    }

    async fn commit(self) -> Result<PendingRebuild> {
        self.edit.save().await?;
        self.queue(Vec::new(), None)
    }
}

fn check_url(config: &Configuration, url: &url::Url, replacing: Option<&str>) -> Result<()> {
    if config
        .filters
        .iter()
        .any(|f| &f.url == url && Some(f.file_name.as_str()) != replacing)
    {
        return Err(ManagementError::Conflict(format!(
            "Filter with URL {url} already exists"
        )));
    }
    Ok(())
}

fn filter_error(err: ConfigurationError) -> ManagementError {
    match err {
        ConfigurationError::FilterValidationError(message)
        | ConfigurationError::FilterError(message) => ManagementError::Invalid(message),
        ConfigurationError::UnableToRetrieveDefaultFilters(err) => {
            ManagementError::Invalid(format!("Failed to fetch the filter list: {err}"))
        }
        err => ManagementError::Save(err),
    }
}

impl PrivaxyHandle {
    async fn filter_edit(&self) -> Result<FilterEdit<'_>> {
        let permit =
            self.0.filter_updates.reserve().await.ok_or_else(|| {
                ManagementError::Apply("The filter updater is unavailable".into())
            })?;
        let edit = self.edit().await?;
        Ok(FilterEdit { edit, permit })
    }

    /// Request the same reload as SIGHUP. Each listener reads under the save
    /// lock and can recover independently of slow or failed filter downloads.
    /// The receipt covers only the filter engine.
    pub async fn reload(&self) -> Result<PendingRebuild> {
        // Resolve the CA once for both listeners. A failed edit must not
        // prevent other settings and filters from reloading.
        let ca = self.reload_ca().await;
        self.0.reload.send_replace(());
        let rebuild = self.filter_edit().await?.queue(Vec::new(), None)?;
        ca?;
        Ok(rebuild)
    }

    pub async fn custom_filters(&self) -> Result<String> {
        Ok(self.read().await?.custom_filters.join("\n"))
    }

    pub async fn set_custom_filters(&self, rules: String) -> Result<PendingRebuild> {
        let mut work = self.filter_edit().await?;
        work.edit.config.custom_filters = Configuration::deserialize_lines(&rules);
        work.commit().await
    }

    pub async fn filters(&self) -> Result<Vec<FilterResponse>> {
        let defaults = DefaultFilters::new().file_names();
        Ok(self
            .read()
            .await?
            .filters
            .into_iter()
            .map(|filter| FilterResponse {
                enabled: filter.enabled,
                title: filter.title,
                group: filter.group,
                is_default: defaults.contains(&filter.file_name),
                file_name: filter.file_name,
                url: filter.url.to_string(),
            })
            .collect())
    }

    pub async fn set_filter_status(
        &self,
        changes: Vec<UpdateFilterStatusRequest>,
    ) -> Result<PendingRebuild> {
        let mut work = self.filter_edit().await?;
        for change in changes {
            if let Some(filter) = work
                .edit
                .config
                .filters
                .iter_mut()
                .find(|f| f.file_name == change.file_name)
            {
                filter.enabled = change.enabled;
            }
        }
        work.commit().await
    }

    pub async fn add_filter(&self, request: FilterRequest) -> Result<PendingRebuild> {
        check_url(&self.read().await?, &request.url, None)?;
        let mut filter = Filter {
            enabled: request.enabled,
            title: request.title,
            group: request.group,
            file_name: calc_filter_filename(request.url.as_ref()),
            url: request.url,
        };
        // Download before taking the lock, then merge into a fresh snapshot.
        // Preserve POST's 422 for invalid lists and 500 for fetch failures.
        let contents = get_filter(&mut filter, &self.0.management_client)
            .await
            .map_err(|err| match err {
                ConfigurationError::FilterValidationError(message) => {
                    ManagementError::Invalid(message)
                }
                ConfigurationError::FileSystemError(_) => ManagementError::Save(err),
                _ => ManagementError::Upstream("Unable to add filter".into()),
            })?;
        let download = filter
            .stage_download(contents)
            .await
            .map_err(ManagementError::Save)?;
        let mut work = self.filter_edit().await?;
        check_url(&work.edit.config, &filter.url, None)?;
        work.edit.config.filters.push(filter);
        work.edit.save().await?;
        work.queue(vec![download], None)
    }

    pub async fn update_filter(&self, request: UpdateFilterRequest) -> Result<PendingRebuild> {
        let old = request.old_file_name;
        if DefaultFilters::new().file_names().contains(&old) {
            return Err(ManagementError::Forbidden(
                "Built-in filter lists cannot be edited. Disable them instead.".into(),
            ));
        }
        let before = self.read().await?;
        check_url(&before, &request.url, Some(&old))?;
        if !before.filters.iter().any(|f| f.file_name == old) {
            return Err(ManagementError::Invalid(format!(
                "no filter with file name {old}"
            )));
        }
        let mut filter = Filter {
            enabled: true,
            title: request.title,
            group: request.group,
            file_name: calc_filter_filename(request.url.as_ref()),
            url: request.url,
        };
        let contents = get_filter(&mut filter, &self.0.management_client)
            .await
            .map_err(filter_error)?;
        let download = filter
            .stage_download(contents)
            .await
            .map_err(ManagementError::Save)?;
        let mut work = self.filter_edit().await?;
        check_url(&work.edit.config, &filter.url, Some(&old))?;
        let current = work
            .edit
            .config
            .filters
            .iter_mut()
            .find(|f| f.file_name == old)
            .ok_or_else(|| ManagementError::Invalid(format!("no filter with file name {old}")))?;
        filter.enabled = current.enabled;
        *current = filter;
        work.edit.save().await?;
        self.0.server.filter_failure_store.clear(&old);
        work.queue(vec![download], None)
    }

    pub async fn delete_filter(&self, request: FilterRequest) -> Result<PendingRebuild> {
        let mut work = self.filter_edit().await?;
        let defaults = DefaultFilters::new().file_names();
        let filters = &mut work.edit.config.filters;
        if filters
            .iter()
            .any(|f| f.url == request.url && defaults.contains(&f.file_name))
        {
            return Err(ManagementError::Forbidden(
                "Built-in filter lists cannot be removed. Disable them instead.".into(),
            ));
        }
        filters.retain(|f| f.url != request.url);
        work.edit.save().await?;
        self.0
            .server
            .filter_failure_store
            .sync_with_filters(&work.edit.config.filters);
        work.queue(Vec::new(), None)
    }

    pub fn filter_status(&self) -> FilterStatusResponse {
        FilterStatusResponse {
            response_rule_limit: adblock::filters::response::MAX_RESPONSE_RULES,
            disabled_response_modifiers: self
                .0
                .blocker
                .disabled_response_modifiers()
                .into_iter()
                .map(str::to_owned)
                .collect(),
        }
    }

    pub fn filter_failures(&self) -> Vec<FilterFailureResponse<DateTime<Utc>>> {
        let defaults = DefaultFilters::new().file_names();
        self.0
            .server
            .filter_failure_store
            .entries()
            .into_iter()
            .map(|entry| FilterFailureResponse {
                is_default: defaults.contains(&entry.file_name),
                file_name: entry.file_name,
                title: entry.title,
                url: entry.url,
                group: entry.group,
                last_error: entry.last_error,
                last_seen: entry.last_seen,
                count: entry.count,
            })
            .collect()
    }

    /// Finish downloading even if the initiating client disconnects. The
    /// summary describes the download. The receipt tracks the subsequent swap.
    pub async fn refresh_filters(&self) -> Result<FilterRefresh> {
        let guard =
            self.0.refresh_lock.clone().try_lock_owned().map_err(|_| {
                ManagementError::Conflict("A filter refresh is already running".into())
            })?;
        let handle = self.clone();
        tokio::spawn(async move {
            let mut config = handle.read().await?;
            let failures = &handle.0.server.filter_failure_store;
            log::info!("Manually refreshing enabled filter lists");
            let (summary, downloads) = config
                .stage_filters(&handle.0.management_client, failures)
                .await;
            let work = handle.filter_edit().await?;
            failures.sync_with_filters(&work.edit.config.filters);
            let rebuild = work.queue(downloads, Some(guard))?;
            log::info!(
                "Manual filter refresh downloaded {} lists; {} failed",
                summary.updated,
                summary.failed
            );
            Ok(FilterRefresh { summary, rebuild })
        })
        .await
        .map_err(|err| ManagementError::Apply(err.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stopped_worker_cannot_acknowledge_a_rebuild() {
        let (applied, receiver) = oneshot::channel();
        drop(applied);
        assert!(matches!(
            PendingRebuild(receiver).wait().await,
            Err(ManagementError::Apply(_))
        ));
    }
}
