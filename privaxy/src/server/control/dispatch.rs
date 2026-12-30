use super::protocol::{self, success, Failure};
use crate::{ManagementError, PrivaxyHandle};
use futures::{stream::BoxStream, Stream, StreamExt};
use privaxy_types::control::{AccountStatus, Operation, Reply};
use serde::Serialize;

pub(super) enum Output {
    Once(Vec<u8>),
    Follow(BoxStream<'static, Result<Vec<u8>, Failure>>),
}

fn follow<T: Serialize>(events: impl Stream<Item = Result<T, u64>> + Send + 'static) -> Output {
    Output::Follow(
        events
            .map(|event| {
                protocol::stream(match event {
                    Ok(data) => Reply::Event(data),
                    Err(count) => Reply::Dropped { count },
                })
            })
            .boxed(),
    )
}

pub(super) fn error(err: ManagementError) -> Vec<u8> {
    use ManagementError::*;
    let code = match err {
        Invalid(_) => "invalid",
        Conflict(_) => "conflict",
        Forbidden(_) => "forbidden",
        Unauthorized(_) => "unauthorized",
        Read(_) => "read",
        Save(_) => "save",
        Apply(_) => "apply",
        Upstream(_) => "upstream",
    };
    protocol::error(code, &err.to_string())
}

/// A request owns its filter rebuild receipt. The reply cannot be satisfied
/// by completion of an older rebuild or by the currently active engine.
pub(super) async fn dispatch(h: &PrivaxyHandle, op: Operation) -> Result<Output, ManagementError> {
    use Operation::*;
    let data = match op {
        Status => success(h.status()),
        Version => success(h.version()),
        CheckUpdates => success(h.check_updates().await?),
        Reload => {
            h.reload().await?.wait().await?;
            success(crate::SettingsChange::ReloadRequested)
        }
        BlockingEnabled => success(h.blocking_enabled()),
        SetBlockingEnabled(enabled) => {
            h.set_blocking_enabled(enabled);
            success(h.blocking_enabled())
        }
        WatchRequests => return Ok(follow(h.request_events())),
        RecentLogs => success(h.recent_logs()),
        WatchLogs => return Ok(follow(h.log_events())),
        Statistics => success(h.statistics()),
        WatchStatistics => return Ok(follow(h.watch_statistics().map(Ok))),
        History(query) => success(h.history(query).await?),
        WatchHistory(query) => return Ok(follow(h.watch_history(query)?.map(Ok))),
        ClearHistory => {
            h.clear_history().await?;
            success(())
        }
        StatisticsSettings => success(h.statistics_settings().await?),
        SetStatisticsSettings(settings) => success(h.set_statistics_settings(settings).await?),
        Filters => success(h.filters().await?),
        FilterStatus => success(h.filter_status()),
        FilterFailures => success(h.filter_failures()),
        SetFilterStatus(changes) => {
            h.apply_filter_status(changes, true).await?.wait().await?;
            success(())
        }
        AddFilter(request) => {
            h.add_filter(request).await?.wait().await?;
            success(())
        }
        UpdateFilter(request) => {
            h.update_filter(request).await?.wait().await?;
            success(())
        }
        DeleteFilter(request) => {
            h.delete_filter(request).await?.wait().await?;
            success(())
        }
        DeleteFilterByName(name) => {
            h.delete_filter_by_name(&name).await?.wait().await?;
            success(())
        }
        RefreshFilters => {
            let refresh = h.refresh_filters().await?;
            refresh.rebuild.wait().await?;
            success(refresh.summary)
        }
        CustomFilters => success(h.custom_filters().await?),
        SetCustomFilters(rules) => {
            h.set_custom_filters(rules).await?.wait().await?;
            success(())
        }
        CatalogFilters => success(h.catalog_filters().await?),
        CatalogFilter(id) => success(h.catalog_filter(id).await?),
        CatalogLanguages => success(h.catalog_languages().await?),
        CatalogLicenses => success(h.catalog_licenses().await?),
        CatalogSyntaxes => success(h.catalog_syntaxes().await?),
        CatalogTags => success(h.catalog_tags().await?),
        Exclusions => success(h.exclusions().await?),
        DefaultExclusions => success(h.default_exclusions()),
        SetExclusions(entries) => {
            h.set_exclusions(entries).await?;
            success(())
        }
        AddExclusion(host) => success(h.add_exclusion(host).await?),
        Inclusions => success(h.inclusions().await?),
        SetInclusions(settings) => {
            h.set_inclusions(settings).await?;
            success(())
        }
        TlsFailures => success(h.tls_failures()),
        IgnoreTlsFailure(host) => {
            h.ignore_tls_failure(host).await?;
            success(())
        }
        Userscripts => success(h.userscripts().await?),
        UserscriptBody(file) => success(h.userscript_body(&file).await?),
        SetUserscriptEngine(settings) => {
            h.set_userscript_engine(settings).await?;
            success(())
        }
        SetUserscriptStatus(changes) => {
            h.set_userscript_status(changes).await?;
            success(())
        }
        AddUserscript(request) => {
            h.add_userscript(request).await?;
            success(())
        }
        UpdateUserscript(request) => {
            h.update_userscript(request).await?;
            success(())
        }
        DeleteUserscript(request) => {
            h.delete_userscript(request).await?;
            success(())
        }
        RefreshUserscripts(request) => success(h.refresh_userscripts(request).await?),
        NetworkSettings => success(h.network_settings().await?),
        SetNetworkSettings(settings) => success(h.set_network_settings(settings).await?),
        CaCertificate => success(
            String::from_utf8(h.ca_certificate().await?)
                .map_err(|_| ManagementError::Apply("Cannot encode CA certificate".into()))?,
        ),
        ValidateCa(request) => {
            h.validate_ca(request).await?;
            success(())
        }
        ReplaceCa(request) => {
            h.replace_ca(request).await?;
            success(())
        }
        PacSettings => success(h.pac_settings().await?),
        SetPacSettings(request) => {
            h.update_pac_settings(request).await?;
            success(())
        }
        PacStatus => success(h.pac_status()),
        ExportPac => success(h.export_pac().await?),
        DebugSettings => success(h.debug_settings().await?),
        SetDebugSettings(settings) => success(h.set_debug_settings(settings).await?),
        Account => {
            let username = h.account().await?.username;
            success(AccountStatus {
                setup_required: username.is_none(),
                username,
            })
        }
        SetupAccount(request) => {
            h.setup_account(request).await?;
            success(())
        }
        ChangePassword(request) => {
            h.change_password(request).await?;
            success(())
        }
        ApiKey => success(h.api_key().await?),
        RotateApiKey => success(h.rotate_api_key().await?),
    };
    Ok(Output::Once(data))
}
